import logging
from typing import Any
import psutil


logger = logging.getLogger(__name__)

BYTES_PER_MB = 1024 ** 2


def get_top_processes(limit: int = 5, min_cpu_percent: float = 0.5) -> list[dict[str, Any]]:
    if limit <= 0:
        return []

    candidates: list[tuple[int, str, float, float, float | None]] = []

    try:
        procs = list(psutil.process_iter(attrs=["pid", "name"]))
    except Exception as exc:
        logger.error("Failed to iterate processes: %s", exc)
        return []

    for proc in procs:
        try:
            proc.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
        except Exception as exc:
            logger.debug("Error priming CPU percent: %s", exc)

    for proc in procs:
        try:
            pid = int(proc.pid)
            name = proc.name() or "unknown"
            cpu_pct = float(proc.cpu_percent(interval=None))
            if cpu_pct < min_cpu_percent:
                continue
            mem_pct = float(proc.memory_percent())
            mem_info = proc.memory_info()
            mem_mb = round(mem_info.rss / BYTES_PER_MB, 2) if mem_info is not None else None
            candidates.append((pid, name, cpu_pct, mem_pct, mem_mb))
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        except psutil.AccessDenied:
            continue
        except Exception as exc:
            logger.warning("Unexpected error reading process info: %s", exc)
            continue

    candidates.sort(key=lambda item: item[2], reverse=True)

    return [
        {
            "pid": pid,
            "name": name,
            "cpu_percent": cpu_pct,
            "memory_percent": mem_pct,
            "memory_mb": mem_mb,
        }
        for pid, name, cpu_pct, mem_pct, mem_mb in candidates[:limit]
    ]

