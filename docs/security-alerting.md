# Security Alerting PoC

## Overview

この PoC は単一 Linux ホスト向けです。`Fluent Bit` が `journald` と認証ログを読み、SSH ログインや権限昇格の候補イベントをローカル HTTP エンドポイントへ送ります。Python の alert service はイベントを集約し、`Strands Agents` により短い日本語サマリを作り、Discord Webhook に通知します。
追加で、`ufw.log` を監視して `UFW BLOCK` を検知し、`ss -tulpnH` の差分から新規公開ポートを検知します。さらに、CPU/メモリ/ディスク閾値超過を `host_resource_pressure` として通知します。

## Architecture

1. `Fluent Bit` が `systemd` input と `tail` input でログを収集する。
2. parser と rewrite tag で `auth_failure` `auth_success` `privilege_escalation` を分類する。
3. `ufw.log` から `ufw_block` を分類する。
4. HTTP output が `http://127.0.0.1:8088/alerts` に JSON で送る。
5. alert service が時間窓集約と allowlist 判定を行う。
6. port monitor が `ss -tulpnH` 差分から `new_listen_port` を生成する。
7. resource monitor が `host_resource_pressure` を生成する。
8. `Strands Agents` が要約文を生成する。
9. Discord Webhook に embed 形式で通知する。

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env
```

`OPENAI_API_KEY` と `DISCORD_WEBHOOK_URL` を `.env` か systemd 環境変数に設定してください。
必要に応じて次も設定します。

- `ALERT_PORT_MONITOR_ENABLED` (`true`/`false`)
- `ALERT_PORT_MONITOR_INTERVAL_SECONDS`
- `ALERT_PORT_MONITOR_PROTOCOLS` (例: `tcp`)
- `ALERT_PORT_MONITOR_EXCLUDE_PORTS` (例: `22,8088`)
- `ALERT_RESOURCE_MONITOR_ENABLED` (`true`/`false`)
- `ALERT_RESOURCE_MONITOR_INTERVAL_SECONDS`
- `ALERT_CPU_LOAD_PERCENT_THRESHOLD`
- `ALERT_MEMORY_PERCENT_THRESHOLD`
- `ALERT_DISK_PERCENT_THRESHOLD`

## Run locally

```bash
source .venv/bin/activate
python -m security_alert_agent.main
```

テスト用のイベント送信例:

```bash
curl -X POST http://127.0.0.1:8088/alerts \
  -H 'content-type: application/json' \
  -d '[
    {
      "date": "2026-03-06T12:00:00Z",
      "category": "auth_failure",
      "src_ip": "203.0.113.10",
      "username": "root",
      "service": "sshd",
      "message": "Failed password for root from 203.0.113.10 port 4242 ssh2"
    }
  ]'
```

`auth_failure` は既定で 5 件以上で通知されます。すぐに通知確認したい場合は `config/detection-rules.yaml` の `threshold` を一時的に `1` に下げてください。

## Strands notes

- OpenAI provider は公式ドキュメントの `OpenAIModel` を使っています。
- LLM が失敗した場合はテンプレートベース文面で通知を継続します。
- 初期 PoC では単一 Agent です。`Graph` や `Swarm` は未使用です。

## Fluent Bit notes

- `systemd` input は `_SYSTEMD_UNIT=ssh.service` と `_SYSTEMD_UNIT=sudo.service` を対象にしています。
- `tail` input は `/var/log/auth.log` と `/var/log/secure` のどちらかが存在する環境向けです。
- `tail` input は `/var/log/ufw.log` も監視します（`ufw logging on` が必要）。
- HTTP output は `format json` で JSON 配列を POST します。

## systemd

`infra/systemd/security-alert-agent.service` と `infra/systemd/fluent-bit.service` を用途に応じて `/etc/systemd/system/` へ配置し、パスを環境に合わせて調整してください。
