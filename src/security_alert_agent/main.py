from __future__ import annotations

import json
import logging
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from security_alert_agent.config import load_config, load_rules
from security_alert_agent.detector import IncidentDetector, normalize_record
from security_alert_agent.models import LogEvent
from security_alert_agent.port_monitor import PortMonitor
from security_alert_agent.resource_monitor import ResourceMonitor
from security_alert_agent.store import LocalEventStore
from security_alert_agent.summarizer import IncidentSummarizer
from security_alert_agent.tools.discord_webhook import build_payload, post_discord_webhook

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger(__name__)


class AlertApplication:
    def __init__(self) -> None:
        self.config = load_config()
        self.rules = load_rules(self.config.rules_path)
        self.store = LocalEventStore(self.config.state_dir)
        self.detector = IncidentDetector(self.rules, allowlist=self.config.allowlist)
        self.summarizer = IncidentSummarizer(self.config)

    def handle_records(self, records: list[dict[str, Any]]) -> int:
        normalized = [normalize_record(record) for record in records]
        events = [
            LogEvent.from_record(record, default_severity=self.rules.get(record["category"], None).severity if self.rules.get(record["category"]) else "medium")
            for record in normalized
        ]
        incidents = self.detector.ingest(events)
        for incident in incidents:
            notification = self.summarizer.summarize(incident)
            payload = build_payload(incident, notification)
            envelope = {
                "incident": incident.to_prompt_payload(),
                "notification": asdict(notification),
                "payload": payload,
            }
            self.store.append_incident(envelope)
            if not self.config.discord_webhook_url:
                self.store.append_dead_letter({"reason": "missing_webhook", **envelope})
                continue
            try:
                post_discord_webhook(self.config.discord_webhook_url, payload)
            except Exception as exc:
                logger.warning("Failed to post to Discord: %s", exc)
                self.store.append_dead_letter({"reason": "discord_error", "error": str(exc), **envelope})
        return len(incidents)


class AlertHandler(BaseHTTPRequestHandler):
    server_version = "SecurityAlertAgent/0.1"

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/alerts":
            self.send_error(HTTPStatus.NOT_FOUND, "Unknown path")
            return

        content_length = int(self.headers.get("content-length", "0"))
        raw_body = self.rfile.read(content_length)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
            if isinstance(payload, dict):
                records = [payload]
            elif isinstance(payload, list):
                records = payload
            else:
                raise ValueError("Payload must be a JSON object or array")
            accepted = self.server.app.handle_records(records)  # type: ignore[attr-defined]
        except Exception as exc:
            logger.warning("Invalid payload: %s", exc)
            self.send_response(HTTPStatus.BAD_REQUEST)
            self.end_headers()
            self.wfile.write(json.dumps({"error": str(exc)}).encode("utf-8"))
            return

        self.send_response(HTTPStatus.ACCEPTED)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"accepted_incidents": accepted}).encode("utf-8"))

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        logger.info("%s - %s", self.address_string(), format % args)


def main() -> None:
    app = AlertApplication()
    port_monitor = PortMonitor(app.config, app.handle_records)
    resource_monitor = ResourceMonitor(app.config, app.handle_records)
    port_monitor.start()
    resource_monitor.start()
    server = ThreadingHTTPServer((app.config.bind_host, app.config.bind_port), AlertHandler)
    server.app = app  # type: ignore[attr-defined]
    logger.info("Listening on %s:%s", app.config.bind_host, app.config.bind_port)
    try:
        server.serve_forever()
    finally:
        resource_monitor.stop()
        port_monitor.stop()


if __name__ == "__main__":
    main()
