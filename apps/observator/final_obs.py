from dataclasses import dataclass, field
import importlib.util
import json
from pathlib import Path
import sys
import time
from typing import Any

_OBS_DIR = Path(__file__).resolve().parent
if str(_OBS_DIR) not in sys.path:
    sys.path.insert(0, str(_OBS_DIR))


def _load_local_module(module_name: str):
    if module_name in sys.modules:
        return sys.modules[module_name]
    mod_path = _OBS_DIR / f"{module_name}.py"
    spec = importlib.util.spec_from_file_location(module_name, str(mod_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {module_name} from {mod_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


SystemCollector = _load_local_module("collector").SystemCollector
DetectionEngine = _load_local_module("engine").DetectionEngine
DetectionRules = _load_local_module("rules").DetectionRules
ServiceMonitor = _load_local_module("services").ServiceMonitor

SIM_SCENARIO_FILE = Path("/tmp/lg_sim_scenario.json")


def _read_sim_override() -> dict[str, Any] | None:
    try:
        if not SIM_SCENARIO_FILE.exists():
            return None
        raw = SIM_SCENARIO_FILE.read_text(encoding="utf-8").strip()
        if not raw:
            return None
        data = json.loads(raw)
        if isinstance(data, dict) and data.get("enabled") is True:
            return data
    except Exception:
        return None
    return None


@dataclass
class FinalObserver:
    rules: DetectionRules = field(default_factory=DetectionRules)
    collector: SystemCollector = field(default_factory=SystemCollector)
    service_monitor: ServiceMonitor = field(default_factory=ServiceMonitor)
    engine: DetectionEngine = field(init=False)
    last_snapshot: dict[str, Any] = field(default_factory=dict, init=False)
    last_result: dict[str, Any] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.engine = DetectionEngine(rules=self.rules)

    def run_once(self) -> dict[str, Any]:
        override = _read_sim_override()

        metrics = self.collector.collect_metrics()
        processes = self.collector.collect_processes(limit=5)
        logs = self.collector.collect_logs(max_lines=20)
        service_info = (
            self.service_monitor.check_nginx()
            if self.rules.monitor_nginx_service
            else {"service": "nginx", "status": "ignored", "is_running": True}
        )

        if override:
            if isinstance(override.get("metrics"), dict):
                metrics = {**metrics, **override["metrics"]}
            if isinstance(override.get("processes"), list):
                processes = override["processes"]
            if isinstance(override.get("logs"), list):
                logs = override["logs"]
            if isinstance(override.get("service_info"), dict):
                service_info = {**service_info, **override["service_info"]}

        snapshot = {
            "collected_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "metrics": metrics,
            "processes": processes,
            "logs": logs,
            "service_info": service_info,
        }
        self.last_snapshot = snapshot

        evaluation = self.engine.evaluate(
            metrics=metrics,
            processes=processes,
            logs=logs,
            service_info=service_info,
        )

        result = {
            "should_call_ai": evaluation["should_call_ai"],
            "severity": evaluation["severity"],
            "triggered_sources": evaluation["triggered_sources"],
            "evidence": evaluation["evidence"],
            "snapshot": snapshot,
        }
        self.last_result = result
        return result


_DEFAULT_OBSERVER = FinalObserver()


def observe_once() -> dict[str, Any]:
    return _DEFAULT_OBSERVER.run_once()


if __name__ == "__main__":
    print(json.dumps(observe_once(), indent=2, default=str))

