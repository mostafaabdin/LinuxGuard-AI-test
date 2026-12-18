from dataclasses import dataclass
import platform
import shutil
import subprocess
from typing import Any

import psutil


@dataclass
class SystemCollector:
    def collect_metrics(self) -> dict[str, Any]:
        cpu_pct = float(psutil.cpu_percent(interval=0.2))
        vm = psutil.virtual_memory()
        ram_pct = float(vm.percent)
        ram_total_mb = round(vm.total / (1024 * 1024), 2)
        ram_avail_mb = round(vm.available / (1024 * 1024), 2)

        disk = psutil.disk_usage("/")
        disk_pct = float(disk.percent)
        disk_total_gb = round(disk.total / (1024 ** 3), 2)
        disk_free_gb = round(disk.free / (1024 ** 3), 2)

        return {
            "hostname": platform.node(),
            "cpu_percent": cpu_pct,
            "ram_percent": ram_pct,
            "ram_total": ram_total_mb,
            "ram_available": ram_avail_mb,
            "disk_percent": disk_pct,
            "disk_total": disk_total_gb,
            "disk_free": disk_free_gb,
        }

    def collect_processes(self, limit: int = 5) -> list[dict[str, Any]]:
        procs: list[dict[str, Any]] = []
        for p in psutil.process_iter(attrs=["pid", "name", "cpu_percent", "memory_percent", "memory_info"]):
            try:
                info = p.info
                mem_info = info.get("memory_info")
                mem_mb = round(mem_info.rss / (1024 * 1024), 2) if mem_info else 0.0
                procs.append(
                    {
                        "pid": info.get("pid"),
                        "name": str(info.get("name") or "unknown"),
                        "cpu_percent": float(info.get("cpu_percent") or 0.0),
                        "memory_percent": float(info.get("memory_percent") or 0.0),
                        "memory_mb": mem_mb,
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        procs.sort(key=lambda x: (x["cpu_percent"], x["memory_mb"]), reverse=True)
        return procs[: max(1, int(limit))]

    def collect_logs(self, max_lines: int = 20) -> list[str]:
        n = max(1, min(int(max_lines), 100))
        if shutil.which("journalctl"):
            try:
                out = subprocess.check_output(
                    ["journalctl", "-n", str(n), "--no-pager", "-o", "short-iso"],
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=3,
                )
                lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
                if lines:
                    return lines[-n:]
            except Exception:
                pass

        for log_path in ("/var/log/syslog", "/var/log/messages"):
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = [ln.strip() for ln in f.readlines()[-n:] if ln.strip()]
                    if lines:
                        return lines
            except OSError:
                continue

        return []

