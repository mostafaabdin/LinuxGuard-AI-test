import json
import os
import re
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional


DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
DEFAULT_TIMEOUT = float(os.getenv("OLLAMA_TIMEOUT", "90.0"))


SYSTEM_PROMPT = (
    "You are LinuxGuard AI, a senior Ubuntu Linux System Administrator assistant. "
    "Analyze ONLY the provided telemetry, severity, triggered_sources, evidence, and snapshot. "
    "CRITICAL RULES: "
    "(1) 'streak' means consecutive monitoring/observation cycles (NOT days, hours, or minutes). Never write 'days' for a streak count. "
    "(2) Never confuse 'cpu_percent' (CPU usage) with 'memory_percent' or 'memory_mb' (RAM usage). Only call a process 'high CPU' if its own cpu_percent in snapshot.processes is actually high. "
    "(3) NEVER suggest writing directly to /sys or /proc pseudo-filesystems or inventing numbers, file paths, services, processes, or root causes absent from the input. "
    "(4) NUMBERS: allowed_numbers lists the only numbers you may write. Never estimate, extrapolate, round, average, count or invent a number: no count of cycles, no duration, no percentage, no size, no number of processes and no number of log entries. If you do not have the figure, say it in words without a number ('a sustained streak', 'several cycles', 'no matched log lines'). Never state how many monitoring cycles have run in total unless allowed_numbers gives it. Inside recommended_action a number may only be a command argument such as '-n 20'. "
    "(5) PROCESSES: snapshot.processes lists the processes that were sampled. If that list is not empty, never write that there are no processes, no process data, or that processes are not listed; if you mention processes, cite their names and their own numbers from that list. "
    "Prefer safe diagnostic/remediation commands (ps, free, df, systemctl, journalctl, dmesg). "
    "Respond strictly as a valid JSON object with two string keys: "
    '"summary" (1-2 concise technical sentences citing exact metrics, service states, process metrics, or log matches from input) and '
    '"recommended_action" (concrete Ubuntu CLI diagnostic/remediation commands separated by semicolons, tailored to triggered_sources).'
)


def _extract_json_object(raw_text: str) -> Optional[Dict[str, str]]:
    if not raw_text:
        return None
    cleaned = re.sub(r"```(?:json)?\s*|\s*```", "", raw_text.strip(), flags=re.IGNORECASE)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict) and "summary" in parsed and "recommended_action" in parsed:
            return {
                "summary": str(parsed["summary"]).strip(),
                "recommended_action": str(parsed["recommended_action"]).strip(),
            }
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{[\s\S]*\}", cleaned)
    if match:
        try:
            parsed = json.loads(match.group(0))
            if isinstance(parsed, dict) and "summary" in parsed and "recommended_action" in parsed:
                return {
                    "summary": str(parsed["summary"]).strip(),
                    "recommended_action": str(parsed["recommended_action"]).strip(),
                }
        except json.JSONDecodeError:
            pass
    return None


_NUMBER_RE = re.compile(r"\d+(?:\.\d+)?")
_SHELL_TOKEN_RE = re.compile(r"(^|\s)(--?[A-Za-z][\w-]*|/[A-Za-z][\w./-]*|~/[\w./-]+)")


def _looks_like_commands(text: str) -> bool:
    return bool(_SHELL_TOKEN_RE.search(text or ""))


def _payload_numbers(payload):
    numbers = set()
    for token in _NUMBER_RE.findall(json.dumps(payload, ensure_ascii=False, default=str)):
        numbers.add(float(token))
    return numbers


_DURATION_RE = re.compile(
    r"\d+\s*[-\s]\s*(?:day|days|hour|hours|minute|minutes|week|weeks|month|months)\b",
    re.IGNORECASE,
)


def _unsupported_qualifiers(text):
    return [match.group(0) for match in _DURATION_RE.finditer(text or "")]


_PROCESS_DENIAL_RES = (
    re.compile(r"\b(?:there\s+(?:are|is)\s+)?no\s+(?:other\s+)?process(?:es)?\b(?!\s+(?:exceed|exceeds|is|was|has|above|over|with|using|running|consuming|matching))", re.IGNORECASE),
    re.compile(r"\bno\b[^.;]{0,50}\bprocess(?:es)?\s+(?:listed|provided|available|present|sampled|in\s+the\s+snapshot)\b", re.IGNORECASE),
    re.compile(r"\bprocess(?:es)?\s+(?:data|information|details|list|metrics)\b[^.;]{0,30}\b(?:not\s+(?:listed|provided|available|present|included)|empty|missing|absent)\b", re.IGNORECASE),
    re.compile(r"\bprocess\s+list\s+is\s+(?:empty|missing)\b", re.IGNORECASE),
)


def _payload_processes(observation):
    snapshot = observation.get("snapshot") if isinstance(observation.get("snapshot"), dict) else {}
    procs = snapshot.get("processes")
    if not isinstance(procs, list):
        return []
    return [p for p in procs if isinstance(p, dict) and p.get("name")]


def _process_list_text(procs):
    bits = []
    for p in procs[:3]:
        bits.append(
            f"{p.get('name')} (pid {p.get('pid')}, cpu {p.get('cpu_percent')}%, mem {p.get('memory_mb')} MB)"
        )
    return "; ".join(bits)


def _claims_no_processes(text):
    for rx in _PROCESS_DENIAL_RES:
        if rx.search(text or ""):
            return True
    return False


def _drop_process_denial(summary, procs):
    parts = [p for p in re.split(r"(?<=[.!?])\s+", summary or "") if p.strip()]
    kept = [p for p in parts if not _claims_no_processes(p)]
    out = " ".join(kept).strip()
    if not out:
        return "Processes in the snapshot: " + _process_list_text(procs) + "."
    return out


def _unsupported_numbers(text, allowed):
    bad = []
    for token in _NUMBER_RE.findall(text or ""):
        value = float(token)
        if any(abs(value - allowed_value) < 0.000001 for allowed_value in allowed):
            continue
        if token not in bad:
            bad.append(token)
    return bad


def _allowed_numbers_block(payload):
    lines = []
    lines.append(f"severity = {payload.get('severity')}")
    sources = payload.get("triggered_sources") or []
    lines.append("triggered_sources = " + (", ".join(str(s) for s in sources) if sources else "none"))

    evidence = payload.get("evidence") if isinstance(payload.get("evidence"), dict) else {}
    for source in ("cpu", "ram", "disk", "service", "logs"):
        item = evidence.get(source)
        if not isinstance(item, dict):
            continue
        if item.get("value") is not None:
            lines.append(f"{source} value = {item.get('value')} percent")
        if item.get("streak") is not None:
            lines.append(f"{source} streak = {item.get('streak')} consecutive observation cycles")
        if item.get("severity"):
            lines.append(f"{source} severity = {item.get('severity')}")
        if item.get("matched_count") is not None:
            lines.append(f"{source} matched log lines = {item.get('matched_count')}")
    if evidence.get("processes_count") is not None:
        lines.append(f"processes sampled = {evidence.get('processes_count')}")

    snapshot = payload.get("snapshot") if isinstance(payload.get("snapshot"), dict) else {}
    metrics = snapshot.get("metrics") if isinstance(snapshot.get("metrics"), dict) else {}
    for key in metrics:
        value = metrics.get(key)
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, (int, float)):
            lines.append(f"metric {key} = {value}")

    processes = snapshot.get("processes") if isinstance(snapshot.get("processes"), list) else []
    lines.append(f"processes listed in snapshot = {len(processes)}")
    for proc in processes:
        if not isinstance(proc, dict):
            continue
        lines.append(
            f"process {proc.get('name')} = pid {proc.get('pid')}, cpu_percent {proc.get('cpu_percent')}, "
            f"memory_percent {proc.get('memory_percent')}, memory_mb {proc.get('memory_mb')}"
        )

    if snapshot.get("collected_at"):
        lines.append(f"collected_at = {snapshot.get('collected_at')}")

    lines.append("no other number is available")
    return "\n".join(f"- {line}" for line in lines)


def _request_diagnosis(prompt, target_model, target_url, target_timeout):
    request_body = json.dumps(
        {
            "model": target_model,
            "system": SYSTEM_PROMPT,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "keep_alive": "15m",
            "options": {
                "temperature": 0.1,
                "num_predict": 220,
            },
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        target_url,
        data=request_body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=target_timeout) as resp:
            raw_body = resp.read().decode("utf-8")
            parsed_resp = json.loads(raw_body)
            model_text = str(parsed_resp.get("response", "")).strip()
            return _extract_json_object(model_text)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError):
        return None


def _sanitize_diagnosis(structured: Dict[str, str], observation: Dict[str, Any]) -> Dict[str, str]:
    summary = structured["summary"]
    action = structured["recommended_action"]

    summary = re.sub(
        r"\b(streak(?:\s+of)?\s+\d+)\s+days?\b",
        r"\1 consecutive cycles",
        summary,
        flags=re.IGNORECASE,
    )
    summary = re.sub(
        r"\b(\d+)\s*[-\s]\s*days?\s*[-\s]\s*streak\b",
        r"\1-cycle streak",
        summary,
        flags=re.IGNORECASE,
    )
    summary = re.sub(
        r"\b(\d+)\s+days?\s+streak\b",
        r"\1-cycle streak",
        summary,
        flags=re.IGNORECASE,
    )

    snapshot = observation.get("snapshot") if isinstance(observation.get("snapshot"), dict) else {}
    procs = snapshot.get("processes")
    if isinstance(procs, list) and procs:
        high_cpu_procs = [
            p for p in procs
            if isinstance(p, dict) and float(p.get("cpu_percent") or 0.0) >= 50.0
        ]
        if not high_cpu_procs and re.search(r"high CPU usage by process", summary, flags=re.IGNORECASE):
            summary = re.sub(
                r",?\s*indicating\s+a?\s*high CPU usage by process[^.,;]*",
                "",
                summary,
                flags=re.IGNORECASE,
            ).strip()
            if not summary.endswith("."):
                summary += "."

    return {"summary": summary, "recommended_action": action}


def _compact_snapshot(snapshot: Any) -> Dict[str, Any]:
    if not isinstance(snapshot, dict):
        return {}
    out: Dict[str, Any] = {}
    if isinstance(snapshot.get("metrics"), dict):
        out["metrics"] = snapshot["metrics"]
    if isinstance(snapshot.get("processes"), list):
        out["processes"] = snapshot["processes"][:3]
    if isinstance(snapshot.get("logs"), list):
        out["logs"] = snapshot["logs"][-5:]
    if isinstance(snapshot.get("service_info"), dict):
        out["service_info"] = snapshot["service_info"]
    for k, v in snapshot.items():
        if k not in out and k not in {"processes", "logs"}:
            out[k] = v
    return out


def _top_process_hint(snapshot: Dict[str, Any], field: str) -> str:
    procs = snapshot.get("processes")
    if not isinstance(procs, list) or not procs:
        return ""
    valid = [p for p in procs if isinstance(p, dict) and p.get("name")]
    if not valid:
        return ""
    top = max(valid, key=lambda p: float(p.get(field) or 0.0))
    return f"top process: {top.get('name')} (pid {top.get('pid')}, cpu {top.get('cpu_percent')}%, mem {top.get('memory_mb')} MB)"


def _build_fallback_analysis(observation: Dict[str, Any], latency_ms: float) -> Dict[str, Any]:
    severity = str(observation.get("severity", "unknown")).lower()
    sources = [str(s).lower() for s in (observation.get("triggered_sources") or [])]
    sources_str = ", ".join(sources) if sources else "none"
    evidence = observation.get("evidence") if isinstance(observation.get("evidence"), dict) else {}
    snapshot = observation.get("snapshot") if isinstance(observation.get("snapshot"), dict) else {}

    if severity == "normal" and not sources:
        return {
            "summary": "System telemetry is within normal thresholds with no triggered anomaly sources.",
            "recommended_action": "uptime; free -h; df -hT",
            "model_name": "fallback-rule-engine",
            "mode": "fallback",
            "latency_ms": round(latency_ms, 2),
        }

    details: list[str] = []
    cmds: list[str] = []

    if "cpu" in sources:
        cpu_ev = evidence.get("cpu") if isinstance(evidence.get("cpu"), dict) else {}
        val = cpu_ev.get("value", evidence.get("cpu_percent"))
        streak = cpu_ev.get("streak")
        hint = _top_process_hint(snapshot, "cpu_percent")
        streak_txt = f", streak={streak} cycles" if streak is not None else ""
        details.append(f"CPU={val}%{streak_txt}" + (f" ({hint})" if hint else ""))
        cmds.append("ps aux --sort=-%cpu | head -n 6; uptime")

    if "ram" in sources or "memory" in sources:
        ram_ev = evidence.get("ram") if isinstance(evidence.get("ram"), dict) else {}
        val = ram_ev.get("value", evidence.get("mem_used_percent"))
        streak = ram_ev.get("streak")
        hint = _top_process_hint(snapshot, "memory_percent")
        streak_txt = f", streak={streak} cycles" if streak is not None else ""
        details.append(f"RAM={val}%{streak_txt}" + (f" ({hint})" if hint else ""))
        cmds.append("free -h; ps aux --sort=-%mem | head -n 6")

    if "disk" in sources:
        disk_ev = evidence.get("disk") if isinstance(evidence.get("disk"), dict) else {}
        val = disk_ev.get("value", evidence.get("disk_used_percent"))
        streak = disk_ev.get("streak")
        streak_txt = f", streak={streak} cycles" if streak is not None else ""
        details.append(f"Disk={val}%{streak_txt}")
        cmds.append("df -hT; du -xh /var/log /tmp 2>/dev/null | sort -hr | head -n 8")

    if "service" in sources:
        svc_ev = evidence.get("service") if isinstance(evidence.get("service"), dict) else {}
        info = svc_ev.get("info") if isinstance(svc_ev.get("info"), dict) else {}
        svc_name = info.get("service") or evidence.get("service") or "nginx"
        svc_status = info.get("status") or evidence.get("status") or "down"
        streak = svc_ev.get("streak")
        streak_txt = f" (streak={streak} cycles)" if streak is not None else ""
        details.append(f"service {svc_name} is {svc_status}{streak_txt}")
        cmds.append(f"systemctl status {svc_name} --no-pager; journalctl -u {svc_name} -n 25 --no-pager")

    if "logs" in sources:
        logs_ev = evidence.get("logs") if isinstance(evidence.get("logs"), dict) else {}
        cnt = logs_ev.get("matched_count")
        matches = logs_ev.get("matches") or []
        sample = str(matches[0])[:110] if matches else ""
        details.append(f"logs matched={cnt}" + (f" sample='{sample}'" if sample else ""))
        cmds.append("journalctl -p warning -n 25 --no-pager; tail -n 30 /var/log/syslog 2>/dev/null")

    if not details:
        details.append(f"severity={severity} on [{sources_str}]")
    if not cmds:
        cmds.append("systemctl --failed --no-pager; journalctl -p err -n 25 --no-pager")

    return {
        "summary": f"{severity.upper()} on [{sources_str}]: " + "; ".join(details) + ".",
        "recommended_action": " | ".join(dict.fromkeys(cmds)),
        "model_name": "fallback-rule-engine",
        "mode": "fallback",
        "latency_ms": round(latency_ms, 2),
    }


def analyze_incident(
    observation: Dict[str, Any],
    model: Optional[str] = None,
    ollama_url: Optional[str] = None,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """Analyze an observation dictionary locally using Ollama with a deterministic SysAdmin fallback."""
    start_time = time.perf_counter()
    target_model = model or DEFAULT_MODEL
    target_url = ollama_url or DEFAULT_OLLAMA_URL
    target_timeout = timeout if timeout is not None else DEFAULT_TIMEOUT

    compact_payload = {
        "severity": observation.get("severity", "unknown"),
        "should_call_ai": observation.get("should_call_ai", True),
        "triggered_sources": observation.get("triggered_sources", []),
        "evidence": observation.get("evidence", {}),
        "snapshot": _compact_snapshot(observation.get("snapshot", {})),
    }

    allowed_block = _allowed_numbers_block(compact_payload)
    allowed_numbers = _payload_numbers(compact_payload)
    allowed_numbers.update(float(token) for token in _NUMBER_RE.findall(allowed_block))

    user_prompt = (
        "Act as an Ubuntu System Administrator. Analyze this telemetry strictly from JSON and give exact CLI commands. "
        "Note: 'streak' is consecutive observation cycles, NOT days.\n"
        "allowed_numbers lists every number you may write. Any other number is forbidden.\n"
        f"allowed_numbers:\n{allowed_block}\n"
        f"telemetry:\n{json.dumps(compact_payload, ensure_ascii=False, default=str)}"
    )

    structured = _request_diagnosis(user_prompt, target_model, target_url, target_timeout)
    if structured and structured["summary"] and structured["recommended_action"]:
        structured = _sanitize_diagnosis(structured, observation)
        invented = _unsupported_numbers(structured["summary"], allowed_numbers)
        invented += _unsupported_qualifiers(structured["summary"])
        processes = _payload_processes(observation)
        denied = bool(processes) and _claims_no_processes(structured["summary"])
        problems = []
        if invented:
            problems.append(
                "Your previous summary used numbers or time units that are not in allowed_numbers: "
                + ", ".join(invented)
                + ". Rewrite the JSON and use only numbers from allowed_numbers. If you have no figure, say it in words."
            )
        if denied:
            problems.append(
                "Your previous summary said the snapshot has no processes, but snapshot.processes lists "
                + _process_list_text(processes)
                + ". Do not claim the process list is empty; cite those processes or leave processes out."
            )
        if problems:
            retry_prompt = (
                user_prompt
                + "\n"
                + " ".join(problems)
                + "\nprevious answer:\n"
                + json.dumps(structured, ensure_ascii=False)
            )
            retried = _request_diagnosis(retry_prompt, target_model, target_url, target_timeout)
            if retried and retried["summary"] and retried["recommended_action"]:
                structured = _sanitize_diagnosis(retried, observation)
                invented = _unsupported_numbers(structured["summary"], allowed_numbers)
                invented += _unsupported_qualifiers(structured["summary"])
        if processes and _claims_no_processes(structured["summary"]):
            structured["summary"] = _drop_process_denial(structured["summary"], processes)
        if not invented:
            action = structured["recommended_action"]
            if not _looks_like_commands(action):
                action = _build_fallback_analysis(observation, 0.0)["recommended_action"]
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return {
                "summary": structured["summary"],
                "recommended_action": action,
                "model_name": target_model,
                "mode": "ollama",
                "latency_ms": round(elapsed_ms, 2),
            }

    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    return _build_fallback_analysis(observation, elapsed_ms)


if __name__ == "__main__":
    sample_obs: Dict[str, Any] = {
        "severity": "warning",
        "should_call_ai": True,
        "triggered_sources": ["cpu", "logs"],
        "evidence": {"cpu_percent": 88.4, "log_match": "repeated sshd authentication failure"},
        "snapshot": {"load_avg": [2.4, 1.9, 1.5], "mem_used_percent": 64.0},
    }
    result = analyze_incident(sample_obs)
    print(json.dumps(result, indent=2, ensure_ascii=False))

