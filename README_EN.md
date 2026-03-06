<h1 align="center">host-security-watchdog</h1>

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/ドキュメント-日本語-white.svg" alt="JA doc"/></a>
  <a href="README_EN.md"><img src="https://img.shields.io/badge/english-document-white.svg" alt="EN doc"/></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python"/>
  <img src="https://img.shields.io/badge/Fluent%20Bit-4.x-49BDA5" alt="Fluent Bit"/>
  <img src="https://img.shields.io/badge/Strands%20Agents-Enabled-111111" alt="Strands Agents"/>
  <img src="https://img.shields.io/badge/OpenAI-API-412991?logo=openai&logoColor=white" alt="OpenAI"/>
  <img src="https://img.shields.io/badge/Discord-Webhook-5865F2?logo=discord&logoColor=white" alt="Discord"/>
</p>

Single-host Linux security monitoring PoC.  
`Fluent Bit` collects system logs, a Python service performs aggregation and thresholding, and `Strands Agents` summarizes incidents to Discord Webhook notifications.

## 🚀 Features

- Detect SSH auth failures/successes
- Detect sudo auth failures and privilege escalation events
- Aggregate and alert UFW `BLOCK` events
- Detect newly opened non-loopback listening ports
- Detect host CPU/memory/disk pressure
- Fallback notifications when LLM summarization fails
- Dead-letter persistence when delivery fails

## 🧩 Architecture

1. Fluent Bit reads `journald`, `auth.log`, and `ufw.log`
2. Fluent Bit categorizes events and sends them to `http://127.0.0.1:8088/alerts`
3. `security_alert_agent` performs aggregation, dedupe, and threshold checks
4. Strands Agents summarizes notifications (OpenAI provider)
5. Discord Webhook receives the notifications
6. Port Monitor and Resource Monitor generate additional incidents

## 📁 Repository Layout

- `infra/fluent-bit/` Fluent Bit configuration
- `infra/systemd/` Example systemd units
- `src/security_alert_agent/` Application source
- `config/detection-rules.yaml` Detection rules
- `docs/security-alerting.md` Extended design notes

## ✅ Prerequisites

- Linux (systemd + journald)
- Python 3.10+
- Fluent Bit 4.x
- `ufw logging on` if UFW monitoring is required
- Discord Webhook URL
- OpenAI API key (if LLM summarization is enabled)

## 🛠️ Setup

```bash
cd <PROJECT_ROOT>
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env
```

Required `.env` values:

- `OPENAI_API_KEY`
- `DISCORD_WEBHOOK_URL`

## ▶️ Run

### 1. Python alert service

```bash
cd <PROJECT_ROOT>
source .venv/bin/activate
python -m security_alert_agent.main
```

### 2. Fluent Bit

```bash
sudo /opt/fluent-bit/bin/fluent-bit -c <PROJECT_ROOT>/infra/fluent-bit/fluent-bit.conf
```

### 3. Run as a systemd service (sample)

```bash
sudo mkdir -p /opt/host-security-watchdog
sudo cp -r <PROJECT_ROOT>/* /opt/host-security-watchdog/
sudo cp <PROJECT_ROOT>/infra/systemd/host-security-watchdog.env.sample /opt/host-security-watchdog/.env
sudo cp <PROJECT_ROOT>/infra/systemd/security-alert-agent.service /etc/systemd/system/host-security-watchdog.service
sudo systemctl daemon-reload
sudo systemctl enable --now host-security-watchdog.service
```

### 4. Run Fluent Bit as systemd (project-specific unit)

```bash
sudo cp <PROJECT_ROOT>/infra/systemd/fluent-bit.service /etc/systemd/system/host-security-watchdog-fluent-bit.service
sudo systemctl daemon-reload
sudo systemctl enable --now host-security-watchdog-fluent-bit.service
```

Verify:

```bash
sudo systemctl status host-security-watchdog-fluent-bit.service
sudo journalctl -u host-security-watchdog-fluent-bit.service -f
```

Note: The OS default `fluent-bit.service` usually points to a different config, so disabling it is recommended for this project.

```bash
sudo systemctl disable --now fluent-bit.service
```

## 🧪 Quick Tests

### API injection test

```bash
curl -X POST http://127.0.0.1:8088/alerts \
  -H 'content-type: application/json' \
  -d '[
    {
      "date": "2026-03-06T12:00:00Z",
      "category": "auth_success",
      "src_ip": "203.0.113.50",
      "username": "ops",
      "service": "sshd",
      "message": "Accepted password for ops from 203.0.113.50 port 2222 ssh2"
    }
  ]'
```

### SSH auth failure test

```bash
ssh invalid-user@127.0.0.1
```

### sudo auth failure test

```bash
sudo -k
sudo true
```

### New public listener test

```bash
python -m http.server 18080 --bind 0.0.0.0
```

## ⚙️ Key `.env` settings

- `ALERT_ALLOWLIST`  
  Suppresses incidents if `src_ip` matches (clear for localhost testing).
- `ALERT_PORT_MONITOR_*`  
  Enables and configures listening-port delta monitoring.
- `ALERT_RESOURCE_MONITOR_*`  
  Enables and configures CPU/memory/disk pressure monitoring.

See [`.env.example`](.env.example) for the full list.

## 🗂️ Output files

- `.state/host-security-watchdog/incidents.jsonl`
- `.state/host-security-watchdog/dead-letter.jsonl`
- `.state/host-security-watchdog/known_listen_ports.json`

## ✅ Tests

```bash
cd <PROJECT_ROOT>
source .venv/bin/activate
pytest -q
```

## 🧯 Troubleshooting

- `rewrite_tag` errors on Fluent Bit startup  
  Check regex rules in `infra/fluent-bit/fluent-bit.conf`.
- SSH incidents not detected  
  Ensure `ALERT_ALLOWLIST` does not include `127.0.0.1` for local tests and verify `/var/log/auth.log` content.
- Discord notifications missing  
  Verify `DISCORD_WEBHOOK_URL` and inspect `dead-letter.jsonl`.

## 📌 Notes

See [`docs/security-alerting.md`](docs/security-alerting.md) for additional details.
