import json
from pathlib import Path
import re
import time
from typing import Any


APPS_DIR = Path(__file__).resolve().parent
DEFAULT_ARCHIVE_DIR = APPS_DIR / "reports"
MAX_FILENAME_LEN = 15


def _sanitize_slug(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", text.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    return cleaned.lower() or "none"


def _build_short_filename(now_struct: time.struct_time, severity: str, sources: list[Any], counter: int = 0) -> str:
    # Format: lg_<HHMMSS>_<sev1><src1>.txt -> total length = 3 + 1 + 6 + 1 + 2 + 4 = 17?
    # Keep total length <= 15 chars: l<HHMMSS>_<s1><c1>.txt -> 1 + 6 + 1 + 2 + 4 = 15 chars exact!
    hhmmss = time.strftime("%H%M%S", now_struct)
    sev_char = (severity.strip()[:1] or "u").lower()
    src_joined = "".join(_sanitize_slug(str(s))[:1] for s in sources) if sources else "n"
    src_char = (src_joined[:1] or "n").lower()

    if counter <= 0:
        base = f"l{hhmmss}_{sev_char}{src_char}"
    else:
        suffix = str(counter)[-1]
        base = f"l{hhmmss}_{sev_char}{suffix}"

    name = f"{base[:11]}.txt"
    return name[:MAX_FILENAME_LEN]


def build_incident_report_text(
    payload: dict[str, Any],
    ai_report: dict[str, Any] | str | None = None,
    recorded_at: str | None = None,
) -> str:
    timestamp_str = recorded_at or time.strftime("%Y-%m-%d %H:%M:%S %Z")
    severity = str(payload.get("severity", "unknown"))
    should_call_ai = bool(payload.get("should_call_ai", False))
    sources = payload.get("triggered_sources") or []
    sources_str = ", ".join(str(s) for s in sources) if sources else "none"

    evidence = payload.get("evidence") or {}
    snapshot = payload.get("snapshot") or {}

    report_lines = [
        "=" * 70,
        "UBUNTU GUARD - INCIDENT ARCHIVE REPORT",
        "=" * 70,
        f"Recorded At       : {timestamp_str}",
        f"Should Call AI    : {should_call_ai}",
        f"Severity          : {severity}",
        f"Triggered Sources : {sources_str}",
        "",
        "-" * 70,
        "EVIDENCE SUMMARY",
        "-" * 70,
        json.dumps(evidence, indent=2, ensure_ascii=False, default=str),
        "",
        "-" * 70,
        "SYSTEM SNAPSHOT",
        "-" * 70,
        json.dumps(snapshot, indent=2, ensure_ascii=False, default=str),
        "",
        "-" * 70,
        "AI ANALYSIS REPORT",
        "-" * 70,
        (
            f"Summary            : {ai_report.get('summary', '')}\n"
            f"Recommended Action : {ai_report.get('recommended_action', '')}\n"
            f"Model Name         : {ai_report.get('model_name', 'n/a')}\n"
            f"Mode               : {ai_report.get('mode', 'n/a')}\n"
     
            f"Latency (ms)       : {ai_report.get('latency_ms', 'n/a')}"
            if isinstance(ai_report, dict)
            else (ai_report.strip() if isinstance(ai_report, str) and ai_report.strip() else "Pending AI layer integration.")
        ),
        "=" * 70,
        "",
    ]
    return "\n".join(report_lines)


def save_incident_report(
    payload: dict[str, Any],
    ai_report: dict[str, Any] | str | None = None,
    archive_root: Path = DEFAULT_ARCHIVE_DIR,
    group_by_date: bool = True,
) -> Path:
    now_struct = time.localtime()
    date_folder = time.strftime("%Y-%m-%d", now_struct)

    target_dir = (archive_root / date_folder) if group_by_date else archive_root
    target_dir.mkdir(parents=True, exist_ok=True)

    severity = str(payload.get("severity", "unknown"))
    sources = payload.get("triggered_sources") or []

    counter = 0
    file_path = target_dir / _build_short_filename(now_struct, severity, sources, counter=counter)
    while file_path.exists() and counter < 9:
        counter += 1
        file_path = target_dir / _build_short_filename(now_struct, severity, sources, counter=counter)

    report_content = build_incident_report_text(
        payload=payload,
        ai_report=ai_report,
        recorded_at=time.strftime("%Y-%m-%d %H:%M:%S", now_struct),
    )
    file_path.write_text(report_content, encoding="utf-8")
    return file_path


def list_archives(limit: int = 20, archive_root: Path = DEFAULT_ARCHIVE_DIR) -> list[dict[str, Any]]:
    safe_limit = max(1, min(int(limit), 200))
    if not archive_root.exists():
        return []

    files = sorted(
        (p for p in archive_root.rglob("*.txt") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )[:safe_limit]

    records: list[dict[str, Any]] = []
    for path in files:
        content = path.read_text(encoding="utf-8", errors="ignore")
        records.append(
            {
                "filename": path.name,
                "date": path.parent.name,
                "path": str(path),
                "size_bytes": path.stat().st_size,
                "content": content,
            }
        )
    return records
