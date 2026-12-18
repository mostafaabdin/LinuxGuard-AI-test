from importlib import import_module
import json
from pathlib import Path
import sys
import time
from typing import Any


def _setup_paths() -> Path:
    backend_dir = Path(__file__).resolve().parent
    apps_dir = backend_dir.parent
    observator_dir = apps_dir / "observator"
    for path_str in (str(apps_dir), str(observator_dir)):
        if path_str not in sys.path:
            sys.path.insert(0, path_str)
    return apps_dir


_APPS_DIR = _setup_paths()

from final_obs import observe_once  # noqa: E402

_AI_CACHE: dict[str, Any] = {
    "key": None,
    "expires_at": 0.0,
    "result": None,
}
AI_CACHE_TTL_SEC = 60.0
RUNNING_RECENT_SEC = 60.0

_SHARED_RUNNER: Any = None


def _get_shared_runner() -> Any:
    global _SHARED_RUNNER
    if _SHARED_RUNNER is None:
        runner_mod = import_module("runner")
        runner_cls = getattr(runner_mod, "GuardRunner", None)
        if callable(runner_cls):
            _SHARED_RUNNER = runner_cls()
    return _SHARED_RUNNER


def _build_obs_cache_key(obs: dict[str, Any], severity: str, sources: list[str]) -> str:
    ev = obs.get("evidence") if isinstance(obs.get("evidence"), dict) else {}
    snap = obs.get("snapshot") if isinstance(obs.get("snapshot"), dict) else {}
    key_obj = {
        "severity": severity,
        "sources": sorted(str(s) for s in sources),
        "evidence": ev,
        "service_info": snap.get("service_info") or {},
    }
    return json.dumps(key_obj, sort_keys=True, ensure_ascii=False, default=str)


def get_current_observation() -> dict[str, Any]:
    runner = _get_shared_runner()
    observer = getattr(runner, "observer", None)
    if callable(getattr(observer, "run_once", None)):
        return observer.run_once()
    return observe_once()


def _run_external_ai_if_present(observation: dict[str, Any]) -> dict[str, Any] | None:
    """
    Hook for external AI analyzer modules when added or pulled into the repository.
    """
    candidates = [
        ("ai_analyzer", "analyze_incident"),
        ("ai.analyzer", "analyze_incident"),
        ("ai_engine", "run_analysis"),
    ]
    for module_name, func_name in candidates:
        try:
            mod = import_module(module_name)
            fn = getattr(mod, func_name, None)
            if callable(fn):
                result = fn(observation)
                if isinstance(result, dict):
                    return result
        except Exception:
            continue
    return None


def analyze_if_needed(observation: dict[str, Any] | None = None) -> dict[str, Any]:
    obs = observation or get_current_observation()
    should_call_ai = bool(obs.get("should_call_ai"))
    severity = str(obs.get("severity") or "normal")
    sources = list(obs.get("triggered_sources") or [])

    if not should_call_ai:
        return {
            "triggered": False,
            "reason": "should_call_ai_is_false",
            "severity": severity,
            "triggered_sources": sources,
            "summary": "System is normal; no AI analysis required.",
            "recommended_action": "uptime; free -h; df -hT",
            "model_name": "none",
            "mode": "skipped",
            "latency_ms": 0.0,
        }

    cache_key = _build_obs_cache_key(obs, severity, sources)
    now_mono = time.monotonic()
    if _AI_CACHE["key"] == cache_key and now_mono < float(_AI_CACHE["expires_at"] or 0.0) and isinstance(_AI_CACHE["result"], dict):
        cached = dict(_AI_CACHE["result"])
        cached["reason"] = f"{cached.get('reason', 'ai_analyzed')}_cached"
        cached["latency_ms"] = 0.0
        return cached

    external = _run_external_ai_if_present(obs)
    if external:
        lat = external.get("latency_ms")
        out = {
            "triggered": True,
            "reason": str(external.get("reason") or "ai_analyzed"),
            "severity": str(external.get("severity") or severity),
            "triggered_sources": list(external.get("triggered_sources") or sources),
            "summary": str(
                external.get("summary")
                or f"Incident analyzed ({severity}) via AI module."
            ),
            "recommended_action": str(
                external.get("recommended_action")
                or "systemctl --failed --no-pager; journalctl -p err -n 25 --no-pager"
            ),
            "model_name": str(external.get("model_name") or ""),
            "mode": str(external.get("mode") or ""),
            "latency_ms": float(lat) if isinstance(lat, (int, float)) else None,
        }
        _AI_CACHE["key"] = cache_key
        _AI_CACHE["expires_at"] = now_mono + AI_CACHE_TTL_SEC
        _AI_CACHE["result"] = dict(out)
        return out

    return {
        "triggered": True,
        "reason": "condition_met_for_ai",
        "severity": severity,
        "triggered_sources": sources,
        "summary": f"Alert detected with severity ({severity}) on sources: {', '.join(sources) or 'none'}.",
        "recommended_action": "systemctl --failed --no-pager; journalctl -p err -n 25 --no-pager",
        "model_name": "none",
        "mode": "rule-only",
        "latency_ms": None,
    }


def run_single_step() -> dict[str, Any]:
    runner = _get_shared_runner()
    if runner is None or not callable(getattr(runner, "step", None)):
        obs = get_current_observation()
        ai = analyze_if_needed(obs)
        return {
            "ok": False,
            "note": "GuardRunner unavailable; ran observation + AI fallback.",
            "cycle": None,
            "ai_invoked": ai.get("triggered", False),
            "archived_path": None,
            "payload": obs,
            "ai_report": ai,
        }

    step_res = runner.step()
    payload = step_res.get("payload") if isinstance(step_res.get("payload"), dict) else {}
    ai_report = step_res.get("ai_report") if isinstance(step_res.get("ai_report"), dict) else None
    ai_suppressed = step_res.get("ai_suppressed")

    if ai_report is None and not ai_suppressed:
        ai_report = analyze_if_needed(payload)

    return {
        "ok": True,
        "note": "Executed coordinated GuardRunner step (observe -> AI -> archive).",
        "cycle": step_res.get("cycle"),
        "ai_invoked": bool(step_res.get("ai_invoked", False)),
        "ai_suppressed": ai_suppressed,
        "archived_path": step_res.get("archived_path"),
        "payload": payload,
        "ai_report": ai_report,
    }


def get_archive_records(limit: int = 20) -> dict[str, Any]:
    safe_limit = max(1, min(int(limit), 200))
    try:
        archive_mod = import_module("archive_manager")
    except Exception as exc:
        return {
            "available": False,
            "count": 0,
            "items": [],
            "note": f"Failed to import archive_manager: {exc}",
        }

    for fn_name in ("list_archives", "get_archives", "read_archives", "get_records"):
        fn = getattr(archive_mod, fn_name, None)
        if callable(fn):
            data = fn(limit=safe_limit)
            items = list(data) if isinstance(data, (list, tuple)) else [data]
            sliced = items[:safe_limit]
            return {
                "available": True,
                "count": len(sliced),
                "items": sliced,
                "note": f"Loaded records via {fn_name}",
            }

    return {
        "available": True,
        "count": 0,
        "items": [],
        "note": "archive_manager imported cleanly; no read helper function matched yet.",
    }


def get_health() -> dict[str, Any]:
    runner = _get_shared_runner()
    if runner is None:
        return {
            "status": "ok",
            "severity": "normal",
            "running": False,
            "total_cycles": 0,
            "last_cycle_at": None,
            "dedup_cooldown_sec": None,
        }

    last_ts = float(getattr(runner, "_last_cycle_ts", 0.0) or 0.0)
    loop_up = bool(getattr(runner, "_running", False))
    cycle_recent = last_ts > 0.0 and (time.time() - last_ts) <= RUNNING_RECENT_SEC
    return {
        "status": "ok",
        "severity": str(getattr(runner, "_last_severity", "normal")),
        "running": loop_up or cycle_recent,
        "total_cycles": int(getattr(runner, "_total_cycles", 0) or 0),
        "last_cycle_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_ts)) if last_ts else None,
        "dedup_cooldown_sec": float(getattr(runner, "cooldown_sec", 0.0) or 0.0),
    }


def get_runner_status() -> dict[str, Any]:
    runner_file = _APPS_DIR / "runner.py"
    try:
        runner_mod = import_module("runner")
    except Exception as exc:
        return {
            "available": False,
            "module_path": str(runner_file),
            "functions": [],
            "status": {},
            "note": f"Failed to import runner.py: {exc}",
        }

    public_callables = sorted(
        name
        for name, obj in vars(runner_mod).items()
        if not name.startswith("_") and callable(obj)
    )

    shared = _get_shared_runner()
    runner_metrics = {}
    if shared is not None:
        runner_metrics = {
            "total_cycles": getattr(shared, "_total_cycles", 0),
            "total_ai_calls": getattr(shared, "_total_ai_calls", 0),
            "calm_streak": getattr(shared, "_calm_streak", 0),
        }

    for fn_name in ("get_runner_status", "get_status", "runner_status", "status"):
        fn = getattr(runner_mod, fn_name, None)
        if callable(fn):
            raw = fn()
            status_dict = raw if isinstance(raw, dict) else {"value": raw}
            status_dict.update(runner_metrics)
            return {
                "available": True,
                "module_path": str(runner_file),
                "functions": public_callables,
                "status": status_dict,
                "note": f"Fetched status via {fn_name}",
            }

    return {
        "available": True,
        "module_path": str(runner_file),
        "functions": public_callables,
        "status": {
            "file_exists": runner_file.exists(),
            "file_size_bytes": runner_file.stat().st_size if runner_file.exists() else 0,
            **runner_metrics,
        },
        "note": "runner.py imported cleanly and coordinated via GuardRunner.",
    }

