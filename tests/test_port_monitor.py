from pathlib import Path

from security_alert_agent.config import AppConfig
from security_alert_agent.port_monitor import PortMonitor


def _make_config() -> AppConfig:
    return AppConfig(
        bind_host="127.0.0.1",
        bind_port=8088,
        rules_path=Path("config/detection-rules.yaml"),
        allowlist=set(),
        state_dir=Path(".state/test"),
        port_monitor_enabled=True,
        port_monitor_interval_seconds=60,
        port_monitor_protocols={"tcp"},
        port_monitor_exclude_ports={22},
        resource_monitor_enabled=False,
        resource_monitor_interval_seconds=60,
        cpu_load_percent_threshold=85,
        memory_percent_threshold=90,
        disk_percent_threshold=90,
        model_provider="openai",
        model_id="gpt-4o-mini",
        openai_api_key=None,
        discord_webhook_url=None,
    )


def test_parse_ss_line_detects_public_tcp_listener() -> None:
    monitor = PortMonitor(_make_config(), emit_records=lambda records: len(records))
    line = 'tcp LISTEN 0 511 *:5001 *:* users:(("node",pid=4024061,fd=20))'
    parsed = monitor._parse_ss_line(line)  # noqa: SLF001

    assert parsed is not None
    assert parsed.proto == "tcp"
    assert parsed.port == 5001
    assert parsed.process == "node"


def test_parse_ss_line_ignores_loopback_listener() -> None:
    monitor = PortMonitor(_make_config(), emit_records=lambda records: len(records))
    line = 'tcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=1,fd=3))'
    parsed = monitor._parse_ss_line(line)  # noqa: SLF001

    assert parsed is None
