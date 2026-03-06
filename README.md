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

単一 Linux ホスト向けのセキュリティ監視 PoC です。  
`Fluent Bit` で OS ログを収集し、Python サービスでイベント集約としきい値判定を行い、`Strands Agents` で要約して Discord Webhook に通知します。

## 🚀 できること

- SSH 認証失敗 / 成功の検知
- sudo 認証失敗・権限昇格イベントの検知
- UFW `BLOCK` イベントの集約通知
- 新規公開ポート（非 loopback LISTEN）の検知
- ホストの CPU / メモリ / ディスク逼迫の検知
- LLM 失敗時のフォールバック通知
- 通知失敗時の dead-letter 保存

## 🧩 構成

1. Fluent Bit が `journald`, `auth.log`, `ufw.log` を読み込む
2. Fluent Bit がカテゴリ付けして `http://127.0.0.1:8088/alerts` へ送信
3. `security_alert_agent` が集約・重複抑止・しきい値判定
4. Strands Agents が通知文を要約（OpenAI provider）
5. Discord Webhook に通知
6. Port Monitor / Resource Monitor が補助イベントを生成

## 📁 リポジトリ構成

- `infra/fluent-bit/` Fluent Bit 設定
- `infra/systemd/` systemd unit 例
- `src/security_alert_agent/` 本体アプリ
- `config/detection-rules.yaml` 検知ルール
- `docs/security-alerting.md` 詳細ドキュメント

## ✅ 前提

- Linux (systemd + journald)
- Python 3.10+
- Fluent Bit 4.x
- UFW を使う場合は `ufw logging on`
- Discord Webhook URL
- OpenAI API Key（LLM 要約を使う場合）

## 🛠️ セットアップ

```bash
cd <PROJECT_ROOT>
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env
```

`.env` の必須項目:

- `OPENAI_API_KEY`
- `DISCORD_WEBHOOK_URL`

## ▶️ 起動

### 1. Python アラートサービス

```bash
cd <PROJECT_ROOT>
source .venv/bin/activate
python -m security_alert_agent.main
```

### 2. Fluent Bit

```bash
sudo /opt/fluent-bit/bin/fluent-bit -c <PROJECT_ROOT>/infra/fluent-bit/fluent-bit.conf
```

### 3. systemd で常駐起動（サンプル）

```bash
sudo mkdir -p /opt/host-security-watchdog
sudo cp -r <PROJECT_ROOT>/* /opt/host-security-watchdog/
sudo cp <PROJECT_ROOT>/infra/systemd/host-security-watchdog.env.sample /opt/host-security-watchdog/.env
sudo cp <PROJECT_ROOT>/infra/systemd/security-alert-agent.service /etc/systemd/system/host-security-watchdog.service
sudo systemctl daemon-reload
sudo systemctl enable --now host-security-watchdog.service
```

### 4. Fluent Bit を systemd で常駐起動（このプロジェクト用ユニット）

```bash
sudo cp <PROJECT_ROOT>/infra/systemd/fluent-bit.service /etc/systemd/system/host-security-watchdog-fluent-bit.service
sudo systemctl daemon-reload
sudo systemctl enable --now host-security-watchdog-fluent-bit.service
```

確認:

```bash
sudo systemctl status host-security-watchdog-fluent-bit.service
sudo journalctl -u host-security-watchdog-fluent-bit.service -f
```

補足: OS標準の `fluent-bit.service` は別設定を読むため、このプロジェクトでは無効化推奨です。

```bash
sudo systemctl disable --now fluent-bit.service
```

## 🧪 クイックテスト

### API 直投入テスト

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

### SSH 認証失敗テスト

```bash
ssh invalid-user@127.0.0.1
```

### sudo 認証失敗テスト

```bash
sudo -k
sudo true
```

### 新規公開ポートテスト

```bash
python -m http.server 18080 --bind 0.0.0.0
```

## ⚙️ 主要設定（`.env`）

- `ALERT_ALLOWLIST`  
  `src_ip` が一致するイベントを抑止。ローカル検証時は空にする。
- `ALERT_PORT_MONITOR_*`  
  公開ポート差分監視の有効化・周期・対象プロトコル・除外ポート。
- `ALERT_RESOURCE_MONITOR_*`  
  リソース監視の有効化・周期・CPU/メモリ/ディスク閾値。

実際のキー一覧は [`.env.example`](.env.example) を参照してください。

## 🗂️ 出力ファイル

- `.state/host-security-watchdog/incidents.jsonl` 検知済み通知ログ
- `.state/host-security-watchdog/dead-letter.jsonl` 通知失敗ログ
- `.state/host-security-watchdog/known_listen_ports.json` ポート監視ベースライン

## ✅ テスト

```bash
cd <PROJECT_ROOT>
source .venv/bin/activate
pytest -q
```

## 🧯 トラブルシュート

- Fluent Bit 起動時に `rewrite_tag` エラー
  - `infra/fluent-bit/fluent-bit.conf` の `Rule` 正規表現に空白が残っていないか確認
- SSH が検知されない
  - `ALERT_ALLOWLIST` に `127.0.0.1` が入っていないか確認
  - `/var/log/auth.log` に `Invalid user` や `Connection closed by invalid user` が出ているか確認
- Discord 通知されない
  - `DISCORD_WEBHOOK_URL` 設定確認
  - `dead-letter.jsonl` の `missing_webhook` / `discord_error` を確認

## 📌 補足

詳細設計・補足は [`docs/security-alerting.md`](docs/security-alerting.md) を参照してください。
