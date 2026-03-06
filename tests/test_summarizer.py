from datetime import datetime, timezone
from pathlib import Path

from security_alert_agent.config import AppConfig
from security_alert_agent.models import Incident
from security_alert_agent.summarizer import IncidentSummarizer


def test_summarizer_falls_back_without_api_key() -> None:
    summarizer = IncidentSummarizer(
        AppConfig(
            bind_host="127.0.0.1",
            bind_port=8088,
            rules_path=Path("config/detection-rules.yaml"),
            allowlist=set(),
            state_dir=Path(".state/test"),
            port_monitor_enabled=False,
            port_monitor_interval_seconds=60,
            port_monitor_protocols={"tcp"},
            port_monitor_exclude_ports=set(),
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
    )
    incident = Incident(
        category="auth_failure",
        severity="medium",
        description="Repeated SSH failures",
        count=5,
        window_seconds=300,
        first_seen=datetime(2026, 3, 6, 12, 0, tzinfo=timezone.utc),
        last_seen=datetime(2026, 3, 6, 12, 1, tzinfo=timezone.utc),
        src_ip="203.0.113.10",
        username="root",
        service="sshd",
        hostname="host1",
        message_samples=["Failed password for root from 203.0.113.10 port 22 ssh2"],
        raw_context=[{"message": "Failed password"}],
    )

    notification = summarizer.summarize(incident)

    assert notification.title
    assert "auth_failure" in notification.summary
    assert len(notification.recommended_actions) == 3
