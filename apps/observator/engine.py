from dataclasses import dataclass, field
import time
from typing import Any

from rules import DetectionRules


@dataclass
class DetectionEngine:
    rules: DetectionRules = field(default_factory=DetectionRules)
    _cpu_streaks: int = field(default=0, init=False, repr=False)
    _ram_streaks: int = field(default=0, init=False, repr=False)
    _disk_streaks: int = field(default=0, init=False, repr=False)
    _service_down_streaks: int = field(default=0, init=False, repr=False)
    _log_error_streaks: int = field(default=0, init=False, repr=False)
    _last_cpu_ts: float | None = field(default=None, init=False, repr=False)
    _last_ram_ts: float | None = field(default=None, init=False, repr=False)
    _last_disk_ts: float | None = field(default=None, init=False, repr=False)
    _last_service_ts: float | None = field(default=None, init=False, repr=False)
    _last_log_ts: float | None = field(default=None, init=False, repr=False)

    def reset_streaks(self) -> None:
        self._cpu_streaks = 0
        self._ram_streaks = 0
        self._disk_streaks = 0
        self._service_down_streaks = 0
        self._log_error_streaks = 0
        self._last_cpu_ts = None
        self._last_ram_ts = None
        self._last_disk_ts = None
        self._last_service_ts = None
        self._last_log_ts = None

    def _extract_metric_pct(self, metrics: dict[str, Any], keys: tuple[str, ...]) -> float | None:
        for key in keys:
            if key in metrics and metrics[key] is not None:
                try:
                    return float(metrics[key])
                except (TypeError, ValueError):
                    continue
        return None

    def _can_advance(self, last_ts: float | None, interval_sec: float, now: float) -> tuple[bool, float]:
        min_interval = max(0.0, float(interval_sec))
        if min_interval <= 0.0 or last_ts is None:
            return True, now
        elapsed = now - last_ts
        if elapsed >= min_interval:
            return True, now
        return False, last_ts

    def _evaluate_resource(
        self,
        value: float | None,
        warning_pct: float,
        critical_pct: float,
        persistence_count: int,
        interval_sec: float,
        current_streak: int,
        last_ts: float | None,
        now: float,
    ) -> tuple[str, int, float | None, bool]:
        if value is None:
            return "normal", 0, None, False

        if value < warning_pct:
            return "normal", 0, None, False

        severity = "critical" if value >= critical_pct else "warning"
        can_step, next_ts = self._can_advance(last_ts, interval_sec, now)
        if not can_step:
            triggered = current_streak >= persistence_count
            return severity, current_streak, last_ts, triggered

        next_streak = current_streak + 1
        return severity, next_streak, next_ts, next_streak >= persistence_count

    def _extract_log_matches(self, logs: Any) -> list[str]:
        if not logs:
            return []
        entries: list[str] = []
        if isinstance(logs, dict):
            for key in ("entries", "logs", "lines", "records", "messages"):
                if key in logs and isinstance(logs[key], list):
                    entries.extend(str(item) for item in logs[key])
            if not entries:
                entries.append(str(logs))
        elif isinstance(logs, list):
            entries.extend(str(item) for item in logs)
        else:
            entries.append(str(logs))

        ignored_patterns = tuple(p.lower() for p in (self.rules.wsl_ignored_log_patterns or ()) if p)
        keywords = tuple(k.lower() for k in (self.rules.log_keywords or ()) if k)

        matched: list[str] = []
        for entry in entries:
            lowered = entry.lower()
            if ignored_patterns and any(pat in lowered for pat in ignored_patterns):
                continue
            if any(keyword in lowered for keyword in keywords):
                matched.append(entry)
        return matched

    def _evaluate_service(
        self,
        service_info: dict[str, Any] | None,
        now: float,
    ) -> tuple[str, bool, bool]:
        if not self.rules.monitor_nginx_service:
            self._service_down_streaks = 0
            self._last_service_ts = None
            return "ignored", False, False
        if not isinstance(service_info, dict):
            return "unknown", False, False

        status = str(service_info.get("status", "unknown")).lower()
        if status in ("unknown", "not_checked"):
            self._service_down_streaks = 0
            self._last_service_ts = None
            return "unknown", False, False

        is_running = bool(service_info.get("is_running", False))
        if is_running or status == "active":
            self._service_down_streaks = 0
            self._last_service_ts = None
            return "active", False, False

        can_step, next_ts = self._can_advance(
            self._last_service_ts,
            self.rules.service_check_interval_sec,
            now,
        )
        if can_step:
            self._service_down_streaks += 1
            self._last_service_ts = next_ts

        triggered = self._service_down_streaks >= self.rules.service_down_persistence_count
        severity = "critical" if triggered else "warning"
        return severity, True, triggered

    def evaluate(
        self,
        metrics: dict[str, Any] | None = None,
        processes: Any = None,
        logs: Any = None,
        service_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = time.monotonic()
        metrics_data = metrics if isinstance(metrics, dict) else {}

        cpu_val = self._extract_metric_pct(metrics_data, ("cpu_percent", "cpu_pct", "cpu"))
        ram_val = self._extract_metric_pct(metrics_data, ("ram_percent", "memory_percent", "ram_pct", "ram", "memory"))
        disk_val = self._extract_metric_pct(metrics_data, ("disk_percent", "disk_pct", "disk"))

        cpu_sev, self._cpu_streaks, self._last_cpu_ts, cpu_triggered = self._evaluate_resource(
            cpu_val,
            self.rules.cpu_warning_pct,
            self.rules.cpu_critical_pct,
            self.rules.cpu_persistence_count,
            self.rules.cpu_check_interval_sec,
            self._cpu_streaks,
            self._last_cpu_ts,
            now,
        )
        ram_sev, self._ram_streaks, self._last_ram_ts, ram_triggered = self._evaluate_resource(
            ram_val,
            self.rules.ram_warning_pct,
            self.rules.ram_critical_pct,
            self.rules.ram_persistence_count,
            self.rules.ram_check_interval_sec,
            self._ram_streaks,
            self._last_ram_ts,
            now,
        )
        disk_sev, self._disk_streaks, self._last_disk_ts, disk_triggered = self._evaluate_resource(
            disk_val,
            self.rules.disk_warning_pct,
            self.rules.disk_critical_pct,
            self.rules.disk_persistence_count,
            self.rules.disk_check_interval_sec,
            self._disk_streaks,
            self._last_disk_ts,
            now,
        )

        service_sev, service_is_down, service_triggered = self._evaluate_service(service_info, now)

        log_matches = self._extract_log_matches(logs)
        if log_matches:
            can_step, next_ts = self._can_advance(
                self._last_log_ts,
                self.rules.log_check_interval_sec,
                now,
            )
            if can_step:
                self._log_error_streaks += 1
                self._last_log_ts = next_ts
        else:
            self._log_error_streaks = 0
            self._last_log_ts = None

        logs_triggered = bool(log_matches) and (self._log_error_streaks >= self.rules.log_error_persistence_count)
        logs_sev = "warning" if logs_triggered else "normal"

        triggered_sources: list[str] = []
        severities: list[str] = []

        if cpu_triggered:
            triggered_sources.append("cpu")
            severities.append(cpu_sev)
        if ram_triggered:
            triggered_sources.append("ram")
            severities.append(ram_sev)
        if disk_triggered:
            triggered_sources.append("disk")
            severities.append(disk_sev)
        if service_triggered and self.rules.alert_on_nginx_down:
            triggered_sources.append("service")
            severities.append(service_sev)
        if logs_triggered:
            triggered_sources.append("logs")
            severities.append(logs_sev)

        should_call_ai = len(triggered_sources) > 0

        if "critical" in severities:
            overall_severity = "critical"
        elif "warning" in severities:
            overall_severity = "warning"
        else:
            overall_severity = "normal"

        evidence: dict[str, Any] = {
            "cpu": {"value": cpu_val, "severity": cpu_sev, "streak": self._cpu_streaks, "triggered": cpu_triggered},
            "ram": {"value": ram_val, "severity": ram_sev, "streak": self._ram_streaks, "triggered": ram_triggered},
            "disk": {"value": disk_val, "severity": disk_sev, "streak": self._disk_streaks, "triggered": disk_triggered},
            "service": {
                "is_down": service_is_down,
                "severity": service_sev,
                "streak": self._service_down_streaks,
                "triggered": service_triggered,
                "info": service_info or {},
            },
            "logs": {
                "matched_count": len(log_matches),
                "matches": log_matches[:5],
                "severity": logs_sev,
                "streak": self._log_error_streaks,
                "triggered": logs_triggered,
            },
            "processes_count": len(processes) if isinstance(processes, (list, tuple, dict)) else 0,
        }

        return {
            "should_call_ai": should_call_ai,
            "severity": overall_severity,
            "triggered_sources": triggered_sources,
            "evidence": evidence,
        }

