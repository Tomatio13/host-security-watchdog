from pathlib import Path

from security_alert_agent.config import AppConfig
from security_alert_agent.resource_monitor import ResourceMonitor, ResourceSnapshot


def _make_config() -> AppConfig:
    return AppConfig(
        bind_host="127.0.0.1",
        bind_port=8088,
        rules_path=Path("config/detection-rules.yaml"),
        allowlist=set(),
        state_dir=Path(".state/test"),
        port_monitor_enabled=False,
        port_monitor_interval_seconds=60,
        port_monitor_protocols={"tcp"},
        port_monitor_exclude_ports=set(),
        resource_monitor_enabled=True,
        resource_monitor_interval_seconds=60,
        cpu_load_percent_threshold=85,
        memory_percent_threshold=90,
        disk_percent_threshold=90,
        model_provider="openai",
        model_id="gpt-4o-mini",
        openai_api_key=None,
        discord_webhook_url=None,
    )


def test_detect_issues_returns_expected_items() -> None:
    monitor = ResourceMonitor(_make_config(), emit_records=lambda records: len(records))
    issues = monitor._detect_issues(  # noqa: SLF001
        ResourceSnapshot(cpu_load_percent=92.0, memory_percent=91.0, disk_percent=30.0)
    )

    assert len(issues) == 2
    assert "CPU load" in issues[0]
    assert "Memory" in issues[1]
