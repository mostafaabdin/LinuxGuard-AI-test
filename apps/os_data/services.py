import logging
import shutil
import subprocess
from typing import Any


logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_SECONDS = 5
ALLOWED_SERVICE_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")


def _sanitize_service_name(service_name: str) -> str:
    cleaned = "".join(ch for ch in (service_name or "").strip() if ch in ALLOWED_SERVICE_CHARS)
    return cleaned or "nginx"


def _run_cmd(args: list[str]) -> tuple[int, str, str] | None:
    try:
        res = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=DEFAULT_TIMEOUT_SECONDS,
            check=False,
        )
        return res.returncode, (res.stdout or "").strip(), (res.stderr or "").strip()
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        logger.warning("Command timed out: %s", " ".join(args))
        return None
    except Exception as exc:
        logger.error("Failed running command %s: %s", args, exc)
        return None


def get_service_status(service_name: str = "nginx") -> dict[str, Any]:
    svc = _sanitize_service_name(service_name)
    saw_not_found = False

    if shutil.which("systemctl"):
        out = _run_cmd(["systemctl", "is-active", svc])
        if out is not None:
            _, stdout, _ = out
            state = stdout.splitlines()[-1].strip().lower() if stdout else ""
            if state == "active":
                return {"service": svc, "status": "active", "is_running": True}
            if state in {"inactive", "failed", "deactivating", "reloading"}:
                return {"service": svc, "status": state, "is_running": False}
            unit_check = _run_cmd(["systemctl", "status", svc])
            if unit_check is not None and "could not be found" in (unit_check[1] + " " + unit_check[2]).lower():
                saw_not_found = True

    if shutil.which("service"):
        out = _run_cmd(["service", svc, "status"])
        if out is not None:
            rc, stdout, stderr = out
            combined = f"{stdout} {stderr}".lower()
            if "unrecognized service" in combined or "not-found" in combined:
                saw_not_found = True
            elif rc == 0 and ("is running" in combined or "active (running)" in combined):
                return {"service": svc, "status": "active", "is_running": True}
            elif "is not running" in combined or "inactive" in combined or "stopped" in combined:
                return {"service": svc, "status": "inactive", "is_running": False}

    pgrep_out = _run_cmd(["pgrep", "-x", svc])
    if pgrep_out is not None and pgrep_out[0] == 0:
        return {"service": svc, "status": "active", "is_running": True}

    if saw_not_found and shutil.which(svc) is None:
        return {"service": svc, "status": "not_found", "is_running": False}

    return {"service": svc, "status": "inactive", "is_running": False}


def get_nginx_status() -> dict[str, Any]:
    return get_service_status("nginx")

