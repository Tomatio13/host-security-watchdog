from __future__ import annotations

import json
import logging
from typing import Any

from security_alert_agent.config import AppConfig
from security_alert_agent.models import Incident, Notification

logger = logging.getLogger(__name__)

try:
    from pydantic import BaseModel, Field
    from strands import Agent
    from strands.models.openai import OpenAIModel
except Exception:  # pragma: no cover
    BaseModel = None  # type: ignore[assignment]
    Field = None  # type: ignore[assignment]
    Agent = None  # type: ignore[assignment]
    OpenAIModel = None  # type: ignore[assignment]

if BaseModel is not None:
    class _NotificationModel(BaseModel):  # type: ignore[misc]
        title: str = Field(description="Short title for the alert")
        summary: str = Field(description="Japanese summary within 120 characters")
        risk_level: str = Field(description="critical, high, medium, or low")
        recommended_actions: list[str] = Field(description="Three short Japanese action items")
else:  # pragma: no cover
    _NotificationModel = None


class IncidentSummarizer:
    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._agent = self._build_agent()

    def summarize(self, incident: Incident) -> Notification:
        if self._agent is None:
            return self._fallback(incident)
        try:
            result = self._agent.structured_output(
                _NotificationModel,
                self._build_prompt(incident),
            )
            return Notification(
                title=result.title,
                summary=result.summary,
                risk_level=result.risk_level,
                recommended_actions=list(result.recommended_actions),
            )
        except Exception as exc:  # pragma: no cover
            logger.warning("LLM summarization failed, using fallback: %s", exc)
            return self._fallback(incident)

    def _build_agent(self):
        if Agent is None or OpenAIModel is None or _NotificationModel is None:
            return None
        if self._config.model_provider != "openai" or not self._config.openai_api_key:
            return None
        model = OpenAIModel(
            client_args={"api_key": self._config.openai_api_key},
            model_id=self._config.model_id,
            params={"temperature": 0.2, "max_tokens": 400},
        )
        return Agent(model=model, callback_handler=None)

    def _build_prompt(self, incident: Incident) -> str:
        payload = json.dumps(incident.to_prompt_payload(), ensure_ascii=False, indent=2)
        return (
            "You are a Linux security alert summarizer.\n"
            "Return concise Japanese output as structured data.\n"
            "Requirements:\n"
            "- title must be short.\n"
            "- summary must explain what happened and why it matters.\n"
            "- recommended_actions must contain exactly 3 short Japanese items.\n"
            "- risk_level must be one of critical, high, medium, low.\n\n"
            "Category guidance:\n"
            "- auth_failure means remote SSH authentication failure.\n"
            "- sudo_auth_failure means local sudo authentication failure.\n"
            "- auth_success means successful remote login.\n"
            "- privilege_escalation means sudo/su privilege escalation activity.\n"
            "- ufw_block means firewall blocked inbound traffic.\n"
            "- new_listen_port means a newly opened listening port.\n\n"
            "- host_resource_pressure means host resource usage exceeded thresholds.\n\n"
            f"Incident JSON:\n{payload}"
        )

    def _fallback(self, incident: Incident) -> Notification:
        if incident.category == "sudo_auth_failure":
            return Notification(
                title="sudo認証失敗",
                summary="sudo の認証失敗が検出されました。意図しない権限昇格操作やパスワード誤入力の可能性があります。",
                risk_level=incident.severity,
                recommended_actions=[
                    "操作したユーザーと端末を確認する",
                    "連続失敗なら不審な操作か確認する",
                    "必要なら sudo 権限と監査ログを見直す",
                ],
            )
        if incident.category == "ufw_block":
            return Notification(
                title="UFW遮断イベント増加",
                summary="ファイアウォールで遮断された接続が短時間に増えています。外部からのスキャンの可能性があります。",
                risk_level=incident.severity,
                recommended_actions=[
                    "送信元IPと宛先ポートの傾向を確認する",
                    "不要な公開ポートがないか確認する",
                    "同一送信元の継続遮断なら追加対策を検討する",
                ],
            )
        if incident.category == "new_listen_port":
            return Notification(
                title="新規待受ポート検出",
                summary="新しい外部待受ポートが検出されました。意図しない公開設定の可能性があります。",
                risk_level=incident.severity,
                recommended_actions=[
                    "該当プロセスと起動元を確認する",
                    "不要ならサービス停止かFW遮断を行う",
                    "必要な場合は許可元IPを最小化する",
                ],
            )
        if incident.category == "host_resource_pressure":
            return Notification(
                title="ホスト資源逼迫を検出",
                summary="CPU・メモリ・ディスクのいずれかが閾値を超えました。サービス劣化や障害の前兆の可能性があります。",
                risk_level=incident.severity,
                recommended_actions=[
                    "高負荷プロセスと直近のデプロイ変更を確認する",
                    "不要プロセス停止やリソース制限を検討する",
                    "継続する場合は容量追加や閾値調整を行う",
                ],
            )
        subject = incident.src_ip or incident.username or incident.service or incident.category
        summary = (
            f"{incident.category} を検知しました。対象: {subject}。"
            f"{incident.window_seconds}秒以内に {incident.count} 件の関連イベントがあります。"
        )
        actions = [
            "直近の認証ログと送信元IPを確認する",
            "必要なら SSH 制限と fail2ban 設定を見直す",
            "正当な操作か管理者へ確認する",
        ]
        return Notification(
            title=f"[{incident.severity}] {incident.category}",
            summary=summary,
            risk_level=incident.severity,
            recommended_actions=actions,
        )
