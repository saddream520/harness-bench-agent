#!/usr/bin/env python3
"""Live preflight for the primary Web Search provider.

Exit codes:
    0  Tavily answered the probe
    2  no Tavily credentials/keyless mode configured
    3  Tavily rejected the API key (HTTP 401/403)
    4  Tavily quota, plan, or rate limit (HTTP 429/432/433/434)
    5  network error, service error, or empty response
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hb_agent.webtools import WebClient, WebError

HEALTH_QUERY = "Tavily Search API"


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _redact(message: str, secrets: Sequence[str]) -> str:
    text = message
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    return " ".join(text.split())[:260]


def _status_code(error_text: str, secrets: Sequence[str]) -> tuple[int, str]:
    text = _redact(error_text, secrets)
    lowered = text.lower()
    if re.search(r"HTTP (401|403)\b", text) or "invalid api key" in lowered or "unauthorized" in lowered:
        return 3, f"Tavily 鉴权失败（API Key 无效或未授权）: {text}"
    if re.search(r"HTTP (429|432|433|434)\b", text) or any(
        word in lowered for word in ("quota", "rate limit", "credit", "plan limit")
    ):
        return 4, f"Tavily 额度/限流/套餐受限: {text}"
    return 5, f"Tavily 服务或网络异常: {text}"


def check_tavily(client: Any | None = None) -> int:
    api_key = os.environ.get("HB_TAVILY_API_KEY") or os.environ.get("TAVILY_API_KEY") or ""
    keyless = _truthy(os.environ.get("HB_TAVILY_KEYLESS"))
    secrets = [
        os.environ.get("HB_TAVILY_API_KEY") or "",
        os.environ.get("TAVILY_API_KEY") or "",
        api_key,
    ]
    if not api_key and not keyless:
        print(
            "Provider preflight FAILED: 未配置 Tavily API Key。"
            "请设置 TAVILY_API_KEY 或 HB_TAVILY_API_KEY；"
            "确需无 Key 模式时设置 HB_TAVILY_KEYLESS=1（容易触发 IP 限流）。"
        )
        return 2

    mode = "keyless" if not api_key else "API key"
    web = client if client is not None else WebClient()
    try:
        rows = web.search_engine("tavily", HEALTH_QUERY, 1)
    except WebError as exc:
        code, message = _status_code(str(exc), secrets)
        print(f"Provider preflight FAILED: {message}")
        return code
    except Exception as exc:  # Defensive: keep credential material out of stderr.
        message = _redact(f"{type(exc).__name__}: {exc}", secrets)
        print(f"Provider preflight FAILED: {message}")
        return 5

    if not rows:
        print("Provider preflight FAILED: Tavily 返回 0 条结果。")
        return 5
    print(f"Provider preflight OK: Tavily 可用（{mode}，返回 {len(rows)} 条结果）。")
    return 0


def main(argv: Sequence[str] | None = None, client: Any | None = None) -> int:
    del argv
    return check_tavily(client=client)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
