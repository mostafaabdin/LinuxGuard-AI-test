import logging
from pathlib import Path
import re
import subprocess


logger = logging.getLogger(__name__)

MAX_LINES = 200
DEFAULT_TIMEOUT_SECONDS = 5
ALLOWED_PRIORITIES = {"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}
FALLBACK_LOG_FILES = (
    Path("/var/log/syslog"),
    Path("/var/log/kern.log"),
    Path("/var/log/messages"),
    Path("/var/log/auth.log"),
)

SENSITIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(password|passwd|pwd|secret|token|api_key|apikey|authorization)\s*[:=]\s*\S+"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)\S+"), r"\1[REDACTED]"),
]


def _sanitize_line(line: str) -> str:
    cleaned = line.strip()
    for pattern, replacement in SENSITIVE_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def _read_fallback_log_files(safe_lines: int) -> list[str]:
    for log_path in FALLBACK_LOG_FILES:
        if not log_path.exists() or not log_path.is_file():
            continue
        try:
            content = log_path.read_text(encoding="utf-8", errors="ignore")
        except Exception as exc:
            logger.debug("Cannot read fallback log file %s: %s", log_path, exc)
            continue
        raw_lines = content.splitlines()
        sanitized = [_sanitize_line(line) for line in raw_lines if line.strip()]
        if sanitized:
            return sanitized[-safe_lines:]
    return []


def read_system_logs(lines: int = 20, priority: str = "warning") -> list[str]:
    if lines <= 0:
        return []

    safe_lines = min(int(lines), MAX_LINES)
    safe_priority = priority.lower().strip()
    if safe_priority not in ALLOWED_PRIORITIES:
        safe_priority = "warning"

    cmd = [
        "journalctl",
        "-n",
        str(safe_lines),
        "-p",
        safe_priority,
        "--no-pager",
        "-o",
        "short-iso",
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=DEFAULT_TIMEOUT_SECONDS,
            check=False,
        )
        if result.returncode == 0:
            raw_lines = result.stdout.splitlines()
            sanitized_entries = [_sanitize_line(line) for line in raw_lines if line.strip()]
            if sanitized_entries:
                return sanitized_entries[-safe_lines:]
        else:
            stderr_clean = _sanitize_line(result.stderr or "")
            logger.debug("journalctl exited with code %s: %s", result.returncode, stderr_clean)
    except FileNotFoundError:
        logger.debug("journalctl command is not available on this system.")
    except subprocess.TimeoutExpired:
        logger.debug("journalctl timed out after %s seconds.", DEFAULT_TIMEOUT_SECONDS)
    except Exception as exc:
        logger.debug("Failed to read system logs via journalctl: %s", exc)

    return _read_fallback_log_files(safe_lines)

