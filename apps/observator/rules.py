from dataclasses import dataclass, field

from config import count, flag, items, num

# --- Availabl To Change Value ---

CPU_WARNING_PCT: float = num("CPU_WARNING_PCT", 75.0)  # <--- CPU warning limit.
CPU_CRITICAL_PCT: float = num("CPU_CRITICAL_PCT", 90.0)  # <--- CPU critical limit.
CPU_PERSISTENCE_COUNT: int = count("CPU_PERSISTENCE_COUNT", 3)  # <--- Times read needed for CPU alert.
CPU_CHECK_INTERVAL_SEC: float = num("CPU_CHECK_INTERVAL_SEC", 2.0)  # <--- Min seconds between CPU reads (0 for none)

RAM_WARNING_PCT: float = num("RAM_WARNING_PCT", 80.0)  # <--- RAM warning limit.
RAM_CRITICAL_PCT: float = num("RAM_CRITICAL_PCT", 92.0)  # <--- RAM critical limit.
RAM_PERSISTENCE_COUNT: int = count("RAM_PERSISTENCE_COUNT", 3)  # <--- Times read needed for RAM alert.
RAM_CHECK_INTERVAL_SEC: float = num("RAM_CHECK_INTERVAL_SEC", 2.0)  # <--- Min seconds between RAM reads (0 for none)

DISK_WARNING_PCT: float = num("DISK_WARNING_PCT", 80.0)  # <--- Disk warnning limit.
DISK_CRITICAL_PCT: float = num("DISK_CRITICAL_PCT", 92.0)  # <--- Disk crtical limit.
DISK_PERSISTENCE_COUNT: int = count("DISK_PERSISTENCE_COUNT", 2)  # <--- Times read needed for Disk alert.
DISK_CHECK_INTERVAL_SEC: float = num("DISK_CHECK_INTERVAL_SEC", 5.0)  # <--- Min seconds between Disk reads (0 for none)

SERVICE_DOWN_PERSISTENCE_COUNT: int = count("SERVICE_DOWN_PERSISTENCE_COUNT", 2)  # <--- num checks before service is down
SERVICE_CHECK_INTERVAL_SEC: float = num("SERVICE_CHECK_INTERVAL_SEC", 2.0)  # <--- Min seconds between service checks (0 for none)
MONITOR_NGINX_SERVICE: bool = flag("MONITOR_NGINX_SERVICE", False)  # <--- Enable or disable nginx check
ALERT_ON_NGINX_DOWN: bool = flag("ALERT_ON_NGINX_DOWN", False)  # <--- Raise alert if nginx is down

LOG_ERROR_PERSISTENCE_COUNT: int = count("LOG_ERROR_PERSISTENCE_COUNT", 1)  # <--- Log error cycles needed to alert
LOG_CHECK_INTERVAL_SEC: float = num("LOG_CHECK_INTERVAL_SEC", 2.0)  # <---- Min seconds between log checks (0 for none)
LOG_KEYWORDS: tuple[str, ...] = items(  # <--- Error words to look for in logs
    "LOG_KEYWORDS",
    (
        "error",
        "failed",
        "fatal",
        "panic",
        "out of memory",
        "oom",
        "segfault",
        "permission denied",
    ),
)

# Common WSL/WSL2 routine log noise to ignore unless disabled or customized
WSL_IGNORED_LOG_PATTERNS: tuple[str, ...] = items(
    "WSL_IGNORED_LOG_PATTERNS",
    (
        "dxgkio_query_adapter_info",
        "apparmor_restrict_unprivileged_userns",
        "snap auto-import",
        "pam_lastlog.so",
        "failed unmounting init.mount",
    ),
)


@dataclass(frozen=True)
class DetectionRules:
    cpu_warning_pct: float = CPU_WARNING_PCT
    cpu_critical_pct: float = CPU_CRITICAL_PCT
    cpu_persistence_count: int = CPU_PERSISTENCE_COUNT
    cpu_check_interval_sec: float = CPU_CHECK_INTERVAL_SEC

    ram_warning_pct: float = RAM_WARNING_PCT
    ram_critical_pct: float = RAM_CRITICAL_PCT
    ram_persistence_count: int = RAM_PERSISTENCE_COUNT
    ram_check_interval_sec: float = RAM_CHECK_INTERVAL_SEC

    disk_warning_pct: float = DISK_WARNING_PCT
    disk_critical_pct: float = DISK_CRITICAL_PCT
    disk_persistence_count: int = DISK_PERSISTENCE_COUNT
    disk_check_interval_sec: float = DISK_CHECK_INTERVAL_SEC

    service_down_persistence_count: int = SERVICE_DOWN_PERSISTENCE_COUNT
    service_check_interval_sec: float = SERVICE_CHECK_INTERVAL_SEC
    monitor_nginx_service: bool = MONITOR_NGINX_SERVICE
    alert_on_nginx_down: bool = ALERT_ON_NGINX_DOWN

    log_error_persistence_count: int = LOG_ERROR_PERSISTENCE_COUNT
    log_check_interval_sec: float = LOG_CHECK_INTERVAL_SEC
    log_keywords: tuple[str, ...] = field(default_factory=lambda: LOG_KEYWORDS)
    wsl_ignored_log_patterns: tuple[str, ...] = field(default_factory=lambda: WSL_IGNORED_LOG_PATTERNS)
