from dataclasses import dataclass
import shutil
import subprocess
from typing import Any


@dataclass
class ServiceMonitor:
    service_name: str = "nginx"

    def check_service(self, name: str | None = None) -> dict[str, Any]:
        target = name or self.service_name
        if shutil.which("systemctl"):
            try:
                res = subprocess.run(
                    ["systemctl", "is-active", target],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                status = (res.stdout or "").strip() or "unknown"
                return {
                    "service": target,
                    "status": status,
                    "is_running": res.returncode == 0 and status == "active",
                }
            except Exception:
                pass

        return {
            "service": target,
            "status": "unknown",
            "is_running": False,
        }

    def check_nginx(self) -> dict[str, Any]:
        return self.check_service("nginx")

