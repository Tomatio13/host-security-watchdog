from __future__ import annotations

import logging
import os
import shutil
import threading
from dataclasses import dataclass
from typing import Callable

from security_alert_agent.config import AppConfig

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class ResourceSnapshot:
    cpu_load_percent: float
    memory_percent: float
    disk_percent: float


class ResourceMonitor:
    def __init__(self, config: AppConfig, emit_records: Callable[[list[dict]], int]) -> None:
        self._config = config
        self._emit_records = emit_records
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._in_pressure_state = False

    def start(self) -> None:
        if not self._config.resource_monitor_enabled:
            return
        self._thread = threading.Thread(target=self._run, name="resource-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._poll_once()
            except Exception as exc:  # pragma: no cover
                logger.warning("Resource monitor error: %s", exc)
            self._stop_event.wait(self._config.resource_monitor_interval_seconds)

    def _poll_once(self) -> None:
        snapshot = self._collect_snapshot()
        issues = self._detect_issues(snapshot)
        if not issues:
            self._in_pressure_state = False
            return
        if self._in_pressure_state:
            return
        self._in_pressure_state = True
        message = " / ".join(issues)
        record = {
            "category": "host_resource_pressure",
            "severity": "high",
            "service": "resource-monitor",
            "hostname": os.uname().nodename,
            "message": f"Resource pressure detected: {message}",
            "cpu_load_percent": round(snapshot.cpu_load_percent, 1),
            "memory_percent": round(snapshot.memory_percent, 1),
            "disk_percent": round(snapshot.disk_percent, 1),
        }
        accepted = self._emit_records([record])
        logger.info("Resource monitor emitted incident (accepted_incidents=%s): %s", accepted, message)

    def _collect_snapshot(self) -> ResourceSnapshot:
        load1, _, _ = os.getloadavg()
        cpu_count = os.cpu_count() or 1
        cpu_load_percent = (load1 / cpu_count) * 100.0
        memory_percent = _read_memory_percent()
        disk_percent = _read_disk_percent("/")
        return ResourceSnapshot(
            cpu_load_percent=cpu_load_percent,
            memory_percent=memory_percent,
            disk_percent=disk_percent,
        )

    def _detect_issues(self, snapshot: ResourceSnapshot) -> list[str]:
        issues: list[str] = []
        if snapshot.cpu_load_percent >= self._config.cpu_load_percent_threshold:
            issues.append(f"CPU load {snapshot.cpu_load_percent:.1f}% >= {self._config.cpu_load_percent_threshold}%")
        if snapshot.memory_percent >= self._config.memory_percent_threshold:
            issues.append(f"Memory {snapshot.memory_percent:.1f}% >= {self._config.memory_percent_threshold}%")
        if snapshot.disk_percent >= self._config.disk_percent_threshold:
            issues.append(f"Disk / {snapshot.disk_percent:.1f}% >= {self._config.disk_percent_threshold}%")
        return issues


def _read_memory_percent() -> float:
    try:
        total = 0.0
        available = 0.0
        with open("/proc/meminfo", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    total = float(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    available = float(line.split()[1])
                if total and available:
                    break
        if total <= 0:
            return 0.0
        used = total - available
        return (used / total) * 100.0
    except Exception:
        return 0.0


def _read_disk_percent(path: str) -> float:
    usage = shutil.disk_usage(path)
    if usage.total <= 0:
        return 0.0
    return (usage.used / usage.total) * 100.0
