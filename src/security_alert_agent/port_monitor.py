from __future__ import annotations

import json
import logging
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from security_alert_agent.config import AppConfig

logger = logging.getLogger(__name__)

_PROCESS_RE = re.compile(r'users:\(\("([^"]+)"')
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


@dataclass(frozen=True, slots=True)
class ListeningPort:
    proto: str
    local: str
    port: int
    process: str | None

    def key(self) -> str:
        process = self.process or "-"
        return f"{self.proto}:{self.local}:{self.port}:{process}"

    def to_record(self) -> dict[str, object]:
        return {
            "category": "new_listen_port",
            "service": self.process or "unknown",
            "message": f"New listening port detected: {self.proto.upper()} {self.local}:{self.port} ({self.process or 'unknown'})",
            "port": self.port,
            "proto": self.proto,
            "listen_address": self.local,
            "severity": "high",
        }


class PortMonitor:
    def __init__(self, config: AppConfig, emit_records: Callable[[list[dict]], int]) -> None:
        self._config = config
        self._emit_records = emit_records
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._known_path = config.state_dir / "known_listen_ports.json"
        self._initialized_from_disk = self._known_path.exists()
        self._known: set[str] = self._load_known()

    def start(self) -> None:
        if not self._config.port_monitor_enabled:
            return
        self._thread = threading.Thread(target=self._run, name="port-monitor", daemon=True)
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
                logger.warning("Port monitor error: %s", exc)
            self._stop_event.wait(self._config.port_monitor_interval_seconds)

    def _poll_once(self) -> None:
        ports = self._collect_ports()
        current = {port.key() for port in ports}
        if not self._initialized_from_disk and not self._known:
            self._known = current
            self._save_known(self._known)
            self._initialized_from_disk = True
            logger.info("Port monitor baseline initialized with %s listening ports", len(current))
            return
        new_keys = current - self._known
        if new_keys:
            new_ports = [port for port in ports if port.key() in new_keys]
            accepted = self._emit_records([port.to_record() for port in new_ports])
            logger.info("Port monitor detected %s new listening ports (accepted_incidents=%s)", len(new_ports), accepted)
        self._known = current
        self._save_known(self._known)

    def _collect_ports(self) -> list[ListeningPort]:
        command = ["ss", "-tulpnH"]
        result = subprocess.run(command, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            logger.warning("Failed to run ss command: %s", result.stderr.strip())
            return []
        ports: list[ListeningPort] = []
        for line in result.stdout.splitlines():
            parsed = self._parse_ss_line(line)
            if parsed is None:
                continue
            ports.append(parsed)
        return ports

    def _parse_ss_line(self, line: str) -> ListeningPort | None:
        parts = line.split(None, 6)
        if len(parts) < 6:
            return None
        proto = parts[0].lower()
        state = parts[1].upper()
        if proto not in self._config.port_monitor_protocols:
            return None
        if proto == "tcp" and state != "LISTEN":
            return None
        local = parts[4]
        process_field = parts[6] if len(parts) == 7 else ""
        host, port = self._split_host_port(local)
        if port is None:
            return None
        if port in self._config.port_monitor_exclude_ports:
            return None
        if self._is_loopback_or_local(host):
            return None
        process = self._extract_process(process_field)
        return ListeningPort(proto=proto, local=host, port=port, process=process)

    def _split_host_port(self, local: str) -> tuple[str, int | None]:
        local = local.strip()
        if local.startswith("[") and "]:" in local:
            host, _, port_text = local[1:].partition("]:")
        else:
            host, _, port_text = local.rpartition(":")
        if not port_text.isdigit():
            return local, None
        return host, int(port_text)

    def _is_loopback_or_local(self, host: str) -> bool:
        host = host.strip()
        if host in {"127.0.0.1", "::1", "localhost"}:
            return True
        if host.startswith("127."):
            return True
        if host in {"127.0.0.53", "127.0.0.54"}:
            return True
        if host == "*":
            return False
        if host == "::":
            return False
        if host.startswith("224.") or host.startswith("239."):
            return True
        if host.lower().startswith("ff"):
            return True
        if _IPV4_RE.match(host):
            return False
        return False

    def _extract_process(self, process_field: str) -> str | None:
        match = _PROCESS_RE.search(process_field)
        if not match:
            return None
        return match.group(1)

    def _load_known(self) -> set[str]:
        if not self._known_path.exists():
            return set()
        try:
            data = json.loads(self._known_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return {str(item) for item in data}
        except Exception:  # pragma: no cover
            return set()
        return set()

    def _save_known(self, keys: set[str]) -> None:
        self._known_path.parent.mkdir(parents=True, exist_ok=True)
        self._known_path.write_text(json.dumps(sorted(keys), ensure_ascii=False, indent=2), encoding="utf-8")
