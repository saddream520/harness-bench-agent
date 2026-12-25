from __future__ import annotations

import os
import time
from typing import Any
from urllib.parse import urlsplit

import requests

from .redact import Redactor


class ModelError(Exception):
    pass


class ContextOverflowError(ModelError):
    """The provider rejected the request because the prompt was too long."""


def _default_model(base_url: str) -> str:
    host = (urlsplit(base_url).hostname or "").lower()
    if host == "api.deepseek.com" or host.endswith(".deepseek.com"):
        return "deepseek-chat"
    return "default"


_MODEL_FIELD_REJECTED = (
    "unknown field `model`",
    'unknown field "model"',
    "extra_forbidden",
    "extra fields not permitted",
    "extra inputs are not permitted",
    "additional properties",
    "unexpected keyword",
    "unrecognized request argument",
    "unknown parameter",
)

_CONTEXT_OVERFLOW_MARKERS = (
    "context length",
    "context_length",
    "context window",
    "context_window",
    "context limit",
    "context size",
    "maximum context",
    "max context",
    "maximum number of tokens",
    "maximum prompt length",
    "maximum input length",
    "prompt token",
    "token count",
    "too many tokens",
    "token limit",
    "tokens exceeded",
    "reduce the length",
    "reduce the number of tokens",
    "prompt is too long",
    "input is too long",
    "request too large",
    "payload too large",
    "上下文超限",
    "上下文长度",
    "上下文过长",
    "最大上下文",
    "超过上下文",
    "提示词过长",
    "输入过长",
    "上下文窗口",
)


class LLMClient:
    """Minimal non-streaming OpenAI-compatible chat client."""

    def __init__(
        self,
        base_url: str,
        key: str,
        redactor: Redactor,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.key = key
        self.redactor = redactor
        self.model = os.environ.get("HB_MODEL") or _default_model(self.base_url)
        timeout_raw = os.environ.get("HB_TIMEOUT", "120")
        try:
            self.timeout = max(10, min(int(timeout_raw), 600))
        except ValueError:
            self.timeout = 120
        self.session = requests.Session()
        # Proxy and CA variables are part of the Harness contract.
        self.session.trust_env = True
        ca_bundle = (
            os.environ.get("REQUESTS_CA_BUNDLE")
            or os.environ.get("CURL_CA_BUNDLE")
            or os.environ.get("SSL_CERT_FILE")
        )
        if ca_bundle:
            self.session.verify = ca_bundle
        self.endpoint = f"{self.base_url}/chat/completions"

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        timeout: float | None = None,
        deadline: float | None = None,
        max_attempts: int = 3,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        headers = {
            "Authorization": f"Bearer {self.key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        attempts = max(1, int(max_attempts))
        base_timeout = max(
            0.5,
            float(timeout if timeout is not None else self.timeout),
        )
        last_error = "未知错误"
        for attempt in range(attempts):
            request_timeout = base_timeout
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0.5:
                    raise ModelError(
                        self.redactor.text("模型调用时间预算不足，已停止")
                    )
                request_timeout = min(base_timeout, remaining)
            try:
                response = self.session.post(
                    self.endpoint,
                    headers=headers,
                    json=payload,
                    timeout=request_timeout,
                )
            except requests.RequestException as exc:
                last_error = self.redactor.text(
                    f"网络请求失败: {type(exc).__name__}: {exc}"
                )
                if attempt < attempts - 1 and (
                    deadline is None
                    or deadline - time.monotonic() > 1.0
                ):
                    time.sleep(1 + attempt)
                    continue
                raise ModelError(last_error) from exc

            if response.status_code >= 400:
                body = self.redactor.text(response.text[:2000])
                lower = body.lower()
                if response.status_code in {400, 413} and (
                    response.status_code == 413
                    or any(marker in lower for marker in _CONTEXT_OVERFLOW_MARKERS)
                ):
                    raise ContextOverflowError(
                        self.redactor.text(
                            f"模型请求失败: HTTP {response.status_code}: {body}"
                            "（上下文超出模型限制，可压缩历史后重试）"
                        )
                    )
                if (
                    response.status_code == 429
                    and (
                        "model_limit" in lower
                        or "模型调用上限" in body
                        or "当前题目" in body
                        or "free-models-per-day" in lower
                        or "quota_exhausted" in lower
                        or "insufficient_quota" in lower
                        or "daily quota" in lower
                        or "daily limit" in lower
                    )
                ):
                    # A per-question or per-day quota is not a transient rate limit.
                    raise ModelError(
                        self.redactor.text(
                            f"模型请求失败: HTTP {response.status_code}: {body}"
                            "（题目或模型当日调用额度已用完，属于配额限制而非瞬时限流）"
                        )
                    )
                if (
                    response.status_code == 400
                    and "model" in lower
                    and "model" in payload
                ):
                    if any(marker in lower for marker in _MODEL_FIELD_REJECTED):
                        # Some gateways reject the model field itself; omit
                        # it and let the platform choose a model.
                        payload.pop("model", None)
                        last_error = f"HTTP {response.status_code}: {body}"
                        continue
                    # A rejected model *value* must not turn into a request
                    # without a model field; that produces a confusing 422.
                    last_error = (
                        f"HTTP {response.status_code}: {body}"
                        f"（当前 model={payload.get('model')}；请把 HB_MODEL "
                        "设为服务商支持的模型名，例如 deepseek-chat）"
                    )
                    raise ModelError(
                        self.redactor.text(f"模型请求失败: {last_error}")
                    )
                if (
                    response.status_code == 400
                    and "temperature" in lower
                    and "temperature" in payload
                ):
                    # Reasoning models often reject an explicit temperature.
                    payload.pop("temperature", None)
                    last_error = f"HTTP {response.status_code}: {body}"
                    continue
                last_error = f"HTTP {response.status_code}: {body}"
                if (
                    response.status_code in {429, 500, 502, 503, 504}
                    and attempt < attempts - 1
                    and (
                        deadline is None
                        or deadline - time.monotonic() > 1.0
                    )
                ):
                    delay = 1 + attempt
                    if deadline is not None:
                        delay = min(
                            delay,
                            max(0.0, deadline - time.monotonic() - 0.5),
                        )
                    time.sleep(delay)
                    continue
                raise ModelError(self.redactor.text(f"模型请求失败: {last_error}"))

            try:
                data = response.json()
            except ValueError as exc:
                snippet = self.redactor.text(response.text[:1000])
                raise ModelError(f"模型响应不是合法 JSON: {snippet}") from exc
            choices = data.get("choices") if isinstance(data, dict) else None
            if not isinstance(choices, list) or not choices:
                raise ModelError(
                    self.redactor.text(
                        f"模型响应缺少 choices: {str(data)[:1000]}"
                    )
                )
            first = choices[0]
            message = first.get("message") if isinstance(first, dict) else None
            if not isinstance(message, dict):
                raise ModelError(
                    self.redactor.text(
                        f"模型响应缺少 message: {str(first)[:1000]}"
                    )
                )
            return message
        raise ModelError(self.redactor.text(f"模型请求失败: {last_error}"))
