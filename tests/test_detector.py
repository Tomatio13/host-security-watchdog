from datetime import datetime, timedelta, timezone

from security_alert_agent.detector import IncidentDetector, normalize_record
from security_alert_agent.models import DetectionRule, LogEvent


def test_detector_aggregates_threshold_events() -> None:
    rules = {
        "auth_failure": DetectionRule(
            category="auth_failure",
            severity="medium",
            threshold=3,
            window_seconds=300,
            dedupe_seconds=600,
            description="Repeated failures",
        )
    }
    detector = IncidentDetector(rules)
    base = datetime(2026, 3, 6, 12, 0, tzinfo=timezone.utc)

    incidents = []
    for offset in range(3):
        record = normalize_record(
            {
                "date": (base + timedelta(seconds=offset)).isoformat(),
                "message": f"Failed password for root from 203.0.113.10 port 42{offset} ssh2",
            }
        )
        event = LogEvent.from_record(record, default_severity="medium")
        incidents.extend(detector.ingest([event]))

    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.category == "auth_failure"
    assert incident.count == 3
    assert incident.src_ip == "203.0.113.10"


def test_allowlist_suppresses_incident() -> None:
    rules = {
        "auth_success": DetectionRule(
            category="auth_success",
            severity="high",
            threshold=1,
            window_seconds=60,
            dedupe_seconds=600,
            description="Successful login",
        )
    }
    detector = IncidentDetector(rules, allowlist={"192.0.2.5"})
    record = normalize_record(
        {
            "date": "2026-03-06T12:00:00Z",
            "message": "Accepted password for ops from 192.0.2.5 port 22 ssh2",
        }
    )
    event = LogEvent.from_record(record, default_severity="high")

    assert detector.ingest([event]) == []


def test_normalize_record_maps_sudo_auth_failure() -> None:
    record = normalize_record(
        {
            "date": "2026-03-06T12:00:00Z",
            "service": "sudo",
            "message": "pam_unix(sudo:auth): authentication failure; logname=masato uid=1000",
        }
    )

    assert record["category"] == "sudo_auth_failure"
