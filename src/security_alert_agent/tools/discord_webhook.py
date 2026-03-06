from __future__ import annotations

from typing import Any

import requests

from security_alert_agent.models import Incident, Notification


def build_payload(incident: Incident, notification: Notification) -> dict[str, Any]:
    color = {
        "critical": 0xE11D48,
        "high": 0xF97316,
        "medium": 0xF59E0B,
        "low": 0x22C55E,
    }.get(notification.risk_level.lower(), 0x64748B)
    fields = [
        {"name": "Category", "value": incident.category, "inline": True},
        {"name": "Severity", "value": incident.severity, "inline": True},
        {"name": "Count", "value": str(incident.count), "inline": True},
    ]
    if incident.src_ip:
        fields.append({"name": "Source IP", "value": incident.src_ip, "inline": True})
    if incident.username:
        fields.append({"name": "Username", "value": incident.username, "inline": True})
    if incident.service:
        fields.append({"name": "Service", "value": incident.service, "inline": True})

    actions = "\n".join(f"- {item}" for item in notification.recommended_actions) or "- Confirm source and context."
    samples = "\n".join(f"- {item}" for item in incident.message_samples) or "- No sample messages."

    return {
        "embeds": [
            {
                "title": notification.title,
                "description": notification.summary,
                "color": color,
                "fields": fields
                + [
                    {"name": "Recommended actions", "value": actions[:1024], "inline": False},
                    {"name": "Recent samples", "value": samples[:1024], "inline": False},
                ],
                "footer": {
                    "text": f"{incident.first_seen.isoformat()} -> {incident.last_seen.isoformat()}",
                },
            }
        ]
    }


def post_discord_webhook(webhook_url: str, payload: dict[str, Any], timeout: float = 10.0) -> None:
    response = requests.post(webhook_url, json=payload, timeout=timeout)
    response.raise_for_status()
