from datetime import datetime, timezone
import logging
import socket
from typing import Any
import psutil


logger = logging.getLogger(__name__)

BYTES_PER_MB = 1024 ** 2
BYTES_PER_GB = 1024 ** 3


def collect_system_metrics(disk_path: str = "/") -> dict[str, Any]:
    timestamp = datetime.now(timezone.utc).isoformat()

    try:
        hostname = socket.gethostname()
    except OSError as exc:
        logger.warning("Failed to read hostname: %s", exc)
        hostname = "unknown"

    cpu_usage: float | None = None
    try:
        cpu_usage = float(psutil.cpu_percent(interval=0.1))
    except Exception as exc:
        logger.error("Failed to collect CPU usage: %s", exc)

    ram_usage: float | None = None
    ram_total: float | None = None
    ram_available: float | None = None
    try:
        mem = psutil.virtual_memory()
        ram_usage = float(mem.percent)
        ram_total = round(mem.total / BYTES_PER_MB, 2)
        ram_available = round(mem.available / BYTES_PER_MB, 2)
    except Exception as exc:
        logger.error("Failed to collect RAM metrics: %s", exc)

    disk_usage: float | None = None
    disk_total: float | None = None
    disk_free: float | None = None
    try:
        disk = psutil.disk_usage(disk_path)
        disk_usage = float(disk.percent)
        disk_total = round(disk.total / BYTES_PER_GB, 2)
        disk_free = round(disk.free / BYTES_PER_GB, 2)
    except Exception as exc:
        logger.error("Failed to collect Disk metrics for '%s': %s", disk_path, exc)

    return {
        "timestamp": timestamp,
        "hostname": hostname,
        "cpu_usage": cpu_usage,
        "ram_usage": ram_usage,
        "ram_total": ram_total,
        "ram_available": ram_available,
        "disk_usage": disk_usage,
        "disk_total": disk_total,
        "disk_free": disk_free,
    }

