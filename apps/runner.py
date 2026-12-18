import logging
from pathlib import Path
import sys
import time
from typing import Any, Callable


APPS_DIR = Path(__file__).resolve().parent
OBSERVATOR_DIR = APPS_DIR / "observator"
DEFAULT_REPORTS_DIR = APPS_DIR / "reports"

if str(APPS_DIR) not in sys.path:
    sys.path.insert(0, str(APPS_DIR))
if str(OBSERVATOR_DIR) not in sys.path:
    sys.path.insert(0, str(OBSERVATOR_DIR))

from ai_analyzer import analyze_incident
from archive_manager import DEFAULT_ARCHIVE_DIR, save_incident_report
from final_obs import FinalObserver


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger("runner")


class GuardRunner:
    def __init__(
        self,
        observer: FinalObserver | None = None,
        normal_interval_sec: float = 4.0,
        calm_interval_sec: float = 8.0,
        calm_cycles_threshold: int = 3,
        cooldown_sec: float = 60.0,
        on_ai_trigger: Callable[[dict[str, Any]], Any] | None = None,
        archive_root: Path = DEFAULT_ARCHIVE_DIR,
    ) -> None:
        self.observer = observer or FinalObserver()
        self.normal_interval_sec = normal_interval_sec
        self.calm_interval_sec = calm_interval_sec
        self.calm_cycles_threshold = calm_cycles_threshold
        self.cooldown_sec = cooldown_sec
        self.on_ai_trigger = on_ai_trigger if on_ai_trigger is not None else analyze_incident
        self.archive_root = archive_root

        self._calm_streak = 0
        self._last_signature: tuple[str, tuple[str, ...]] | None = None
        self._last_ai_call_ts: float = 0.0
        self._total_cycles = 0
        self._total_ai_calls = 0

    @staticmethod
    def _make_signature(payload: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
        sev = str(payload.get("severity", "normal"))
        sources = tuple(sorted(payload.get("triggered_sources") or []))
        return (sev, sources)

    def _compute_sleep_interval(self, payload: dict[str, Any]) -> float:
        sev = str(payload.get("severity", "normal"))
        sources = payload.get("triggered_sources") or []
        is_calm = (sev == "normal") and (len(sources) == 0)

        if is_calm:
            self._calm_streak += 1
        else:
            self._calm_streak = 0

        if self._calm_streak >= self.calm_cycles_threshold:
            return self.calm_interval_sec
        return self.normal_interval_sec

    def _should_invoke_ai_now(self, payload: dict[str, Any], now_ts: float) -> bool:
        if not payload.get("should_call_ai"):
            return False

        sig = self._make_signature(payload)
        elapsed = now_ts - self._last_ai_call_ts

        if sig == self._last_signature and elapsed < self.cooldown_sec:
            return False

        return True

    def step(self) -> dict[str, Any]:
        self._total_cycles += 1
        payload = self.observer.run_once()
        now_ts = time.time()
        sig = self._make_signature(payload)

        if sig == ("normal", ()):
            self._last_signature = None

        ai_invoked = False
        ai_report: Any = None
        archived_path: Path | None = None

        if payload.get("should_call_ai"):
            if self._should_invoke_ai_now(payload, now_ts):
                ai_invoked = True
                self._total_ai_calls += 1
                self._last_signature = sig
                self._last_ai_call_ts = now_ts

                ai_report = self.on_ai_trigger(payload) if callable(self.on_ai_trigger) else None
                archived_path = save_incident_report(
                    payload=payload,
                    ai_report=ai_report,
                    archive_root=self.archive_root,
                )
                logger.warning(
                    "cycle=%d | AI TRIGGERED | sev=%s | sources=%s | mode=%s | report=%s",
                    self._total_cycles,
                    payload.get("severity"),
                    payload.get("triggered_sources"),
                    ai_report.get("mode") if isinstance(ai_report, dict) else "n/a",
                    archived_path.name,
                )
            else:
                remaining = max(0.0, round(self.cooldown_sec - (now_ts - self._last_ai_call_ts), 1))
                logger.info(
                    "cycle=%d | ai=True (cooldown active: %.1fs left) | sev=%s | sources=%s",
                    self._total_cycles,
                    remaining,
                    payload.get("severity"),
                    payload.get("triggered_sources"),
                )
        else:
            logger.info(
                "cycle=%d | ai=False | sev=%s | sources=%s | calm_streak=%d",
                self._total_cycles,
                payload.get("severity"),
                payload.get("triggered_sources"),
                self._calm_streak,
            )

        sleep_sec = self._compute_sleep_interval(payload)
        return {
            "cycle": self._total_cycles,
            "ai_invoked": ai_invoked,
            "ai_report": ai_report,
            "archived_path": str(archived_path) if archived_path else None,
            "sleep_sec": sleep_sec,
            "payload": payload,
        }

    def run_forever(self) -> None:
        logger.info("GuardRunner started. Press Ctrl+C to stop.")
        try:
            while True:
                try:
                    info = self.step()
                    time.sleep(info["sleep_sec"])
                except Exception as exc:
                    logger.error("Error during cycle %d: %s", self._total_cycles, exc)
                    time.sleep(self.normal_interval_sec)
        except KeyboardInterrupt:
            logger.info(
                "GuardRunner stopped by user (Ctrl+C). total_cycles=%d, total_ai_calls=%d",
                self._total_cycles,
                self._total_ai_calls,
            )


if __name__ == "__main__":
    GuardRunner().run_forever()

