from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml

from security_alert_agent.models import DetectionRule


@dataclass(slots=True)
class AppConfig:
    bind_host: str
    bind_port: int
    rules_path: Path
    allowlist: set[str]
    state_dir: Path
    port_monitor_enabled: bool
    port_monitor_interval_seconds: int
    port_monitor_protocols: set[str]
    port_monitor_exclude_ports: set[int]
    resource_monitor_enabled: bool
    resource_monitor_interval_seconds: int
    cpu_load_percent_threshold: int
    memory_percent_threshold: int
    disk_percent_threshold: int
    model_provider: str
    model_id: str
    openai_api_key: str | None
    discord_webhook_url: str | None


def load_config() -> AppConfig:
    _load_dotenv()
    return AppConfig(
        bind_host=os.getenv("ALERT_BIND_HOST", "127.0.0.1"),
        bind_port=int(os.getenv("ALERT_BIND_PORT", "8088")),
        rules_path=Path(os.getenv("ALERT_RULES_PATH", "config/detection-rules.yaml")),
        allowlist=_parse_csv(os.getenv("ALERT_ALLOWLIST", "127.0.0.1,::1")),
        state_dir=Path(os.getenv("ALERT_STATE_DIR", ".state/host-security-watchdog")),
        port_monitor_enabled=_parse_bool(os.getenv("ALERT_PORT_MONITOR_ENABLED", "true")),
        port_monitor_interval_seconds=int(os.getenv("ALERT_PORT_MONITOR_INTERVAL_SECONDS", "60")),
        port_monitor_protocols=_parse_csv(os.getenv("ALERT_PORT_MONITOR_PROTOCOLS", "tcp")),
        port_monitor_exclude_ports=_parse_int_csv(os.getenv("ALERT_PORT_MONITOR_EXCLUDE_PORTS", "")),
        resource_monitor_enabled=_parse_bool(os.getenv("ALERT_RESOURCE_MONITOR_ENABLED", "true")),
        resource_monitor_interval_seconds=int(os.getenv("ALERT_RESOURCE_MONITOR_INTERVAL_SECONDS", "60")),
        cpu_load_percent_threshold=int(os.getenv("ALERT_CPU_LOAD_PERCENT_THRESHOLD", "85")),
        memory_percent_threshold=int(os.getenv("ALERT_MEMORY_PERCENT_THRESHOLD", "90")),
        disk_percent_threshold=int(os.getenv("ALERT_DISK_PERCENT_THRESHOLD", "90")),
        model_provider=os.getenv("ALERT_MODEL_PROVIDER", "openai"),
        model_id=os.getenv("ALERT_MODEL_ID", "gpt-4o-mini"),
        openai_api_key=os.getenv("OPENAI_API_KEY"),
        discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL"),
    )


def load_rules(path: Path) -> dict[str, DetectionRule]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules: dict[str, DetectionRule] = {}
    for item in data.get("rules", []):
        rule = DetectionRule(
            category=str(item["category"]),
            severity=str(item["severity"]),
            threshold=int(item["threshold"]),
            window_seconds=int(item["window_seconds"]),
            dedupe_seconds=int(item["dedupe_seconds"]),
            description=str(item.get("description") or item["category"]),
        )
        rules[rule.category] = rule
    return rules


def _parse_csv(value: str) -> set[str]:
    return {item.strip() for item in value.split(",") if item.strip()}


def _parse_int_csv(value: str) -> set[int]:
    numbers: set[int] = set()
    for item in _parse_csv(value):
        try:
            numbers.add(int(item))
        except ValueError:
            continue
    return numbers


def _parse_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv(path: str = ".env") -> None:
    env_file = os.getenv("ALERT_ENV_FILE")
    candidates: list[Path] = []
    if env_file:
        candidates.append(Path(env_file))
    candidates.append(Path(path))
    # Load .env from repository root when started outside project root.
    candidates.append(Path(__file__).resolve().parents[2] / ".env")

    for env_path in candidates:
        if not env_path.exists():
            continue
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())
