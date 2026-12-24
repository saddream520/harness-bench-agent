from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

import requests

from .timeutil import today_iso
from .webtools import WebError, real_url

PLATFORM_STATUSES = (
    "ok",
    "ambiguous",
    "not_found",
    "needs_auth",
    "unsupported",
    "rate_limited",
    "unavailable",
)

_ACTION_ORDER = ("find", "observe")
_ACTION_LABELS = {
    "find": "find（查找候选）",
    "observe": "observe（读取公开指标）",
}

_FALLBACK_HINTS = {
    "ambiguous": "存在多个候选：按名称、认证标记、简介或 URL 人工辨明，或缩小查询；不要直接猜。",
    "not_found": "未找到候选：换一种精确关键词后最多再试一次；不要反复搜宽泛词。",
    "needs_auth": "需要登录或权限：不要反复调用同一平台；改用公开网页检索或其他来源，或说明缺口。",
    "unsupported": "当前平台/目标/动作没有适配器：不要重复该动作，改用 web_search/web_fetch 或已有证据。",
    "rate_limited": "平台限流：本轮不要重复调用同一平台，按 fallback 换路。",
    "unavailable": "平台暂时不可用：不要重复同一请求，换路或如实说明缺口。",
}

_AUTH_RE = re.compile(r"(?:http\s*(?:401|403|432)|need[_-]?login|登录|login|unauthorized|forbidden)", re.I)
_RATE_RE = re.compile(r"(?:http\s*429|rate[ _-]?limit|too many requests|限流)", re.I)
_NOT_FOUND_RE = re.compile(r"(?:http\s*404|not found)", re.I)


class PlatformError(Exception):
    """An adapter-reported platform access result that is not successful."""

    def __init__(
        self,
        status: str,
        detail: str = "",
        *,
        retry_after: int | None = None,
        fallback: str = "",
    ) -> None:
        if status not in PLATFORM_STATUSES or status in {"ok", "ambiguous"}:
            raise ValueError(f"无效的平台错误状态: {status}")
        super().__init__(detail or status)
        self.status = status
        self.detail = detail or status
        self.retry_after = retry_after
        self.fallback = fallback or _FALLBACK_HINTS.get(status, "")


class PlatformAdapter:
    """Base class for platform data adapters.

    Adapters return common candidate/observation fields and raise PlatformError
    for access outcomes. They must not bypass authentication or captcha.
    """

    platform = ""
    display_name = ""
    aliases: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()
    target_kinds: tuple[str, ...] = ()
    observe_metrics: tuple[str, ...] = ()
    credential = "unknown"
    notes = ""

    def __init__(self, web: Any) -> None:
        self.web = web

    def capabilities(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "display_name": self.display_name or self.platform,
            "aliases": list(self.aliases),
            "hosts": list(self.hosts),
            "actions": list(self.actions),
            "target_kinds": list(self.target_kinds),
            "observe_metrics": list(self.observe_metrics),
            "credential": self.credential,
            "notes": self.notes,
        }

    def find(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        raise PlatformError(
            "unsupported",
            f"{self.platform or '该平台'} 暂不支持 find 适配器",
        )

    def observe(self, target: str, metrics: list[str] | None = None) -> dict[str, Any]:
        raise PlatformError(
            "unsupported",
            f"{self.platform or '该平台'} 暂不支持 observe 适配器",
        )


class LegacyPlatformAdapter(PlatformAdapter):
    """Compatibility bridge for the existing fetch_platform_url implementation.

    This is observe-only; native platform find/observe adapters can be added
    later without changing the model-facing tool.
    """

    actions = ("observe",)
    credential = "unknown"

    def __init__(
        self,
        web: Any,
        *,
        platform: str,
        display_name: str,
        aliases: tuple[str, ...],
        hosts: tuple[str, ...],
        notes: str,
    ) -> None:
        super().__init__(web)
        self.platform = platform
        self.display_name = display_name
        self.aliases = aliases
        self.hosts = hosts
        self.notes = notes

    def observe(self, target: str, metrics: list[str] | None = None) -> dict[str, Any]:
        url = real_url(target)
        if not url:
            raise PlatformError("unsupported", "target 必须是有效的 http/https URL")
        from .platforms import fetch_platform_url

        try:
            page = fetch_platform_url(self.web, url)
        except WebError as exc:
            raise PlatformError(_status_from_error(str(exc)), str(exc)) from None
        except requests.RequestException as exc:
            raise PlatformError("unavailable", f"平台读取请求失败: {exc}") from None
        if not isinstance(page, dict):
            raise PlatformError(
                "unsupported",
                "该 URL 没有匹配的现有平台读取逻辑",
            )
        raw_metrics = page.get("metrics")
        raw_labels = page.get("metric_labels")
        labels = raw_labels if isinstance(raw_labels, dict) else {}
        numeric: dict[str, Any] = {}
        if isinstance(raw_metrics, dict):
            for key, value in raw_metrics.items():
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    continue
                numeric[str(key)] = value
        if not numeric:
            raise PlatformError(
                "unsupported",
                "该平台页面没有可用的结构化公开指标",
            )
        label_subset = {
            key: labels[key]
            for key in numeric
            if key in labels and isinstance(labels[key], str)
        }
        raw_units = page.get("metric_units")
        units = {
            key: value.strip()
            for key, value in raw_units.items()
            if key in numeric and isinstance(value, str) and value.strip()
        } if isinstance(raw_units, dict) else {}
        page_url = str(page.get("url") or url)
        observed_at = page.get("observed_at")
        if not isinstance(observed_at, str) or not observed_at.strip():
            observed_at = today_iso()
        target_payload: dict[str, Any] = {"url": page_url}
        title = page.get("title")
        if isinstance(title, str) and title.strip():
            target_payload["name"] = title.strip()
        return {
            "target": target_payload,
            "metrics": numeric,
            "metric_labels": label_subset,
            "metric_units": units,
            "source": str(page.get("source") or "platform"),
            "source_url": page_url,
            "observed_at": observed_at.strip(),
        }


class ZhihuPlatformAdapter(LegacyPlatformAdapter):
    """Zhihu adapter with public profile discovery and legacy observation."""

    actions = ("find", "observe")
    target_kinds = ("user", "answer", "question", "article")
    observe_metrics = (
        "answer_count",
        "question_count",
        "articles_count",
        "follower_count",
        "following_count",
        "voteup_count",
        "thanks_count",
        "favlists_count",
    )

    def find(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        from .platforms import find_zhihu_candidates

        return find_zhihu_candidates(self.web, query, limit)


class WeiboPlatformAdapter(LegacyPlatformAdapter):
    """Weibo adapter with public user discovery and legacy observation."""

    actions = ("find", "observe")
    target_kinds = ("user", "status")
    observe_metrics = (
        "followers_count",
        "follow_count",
        "statuses_count",
        "reposts_count",
        "comments_count",
        "attitudes_count",
    )

    def find(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        from .platforms import find_weibo_candidates

        return find_weibo_candidates(self.web, query, limit)


class BilibiliPlatformAdapter(LegacyPlatformAdapter):
    """Bilibili adapter with public video discovery and legacy observation."""

    actions = ("find", "observe")
    target_kinds = ("video",)
    observe_metrics = ("view", "danmaku", "reply", "favorite", "coin", "share", "like")

    def find(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        from .platforms import find_bilibili_candidates

        return find_bilibili_candidates(self.web, query, limit)


class FindOnlyPlatformAdapter(PlatformAdapter):
    """Search-backed discovery for platforms without an observation path."""

    actions = ("find",)

    def __init__(
        self,
        web: Any,
        *,
        platform: str,
        display_name: str,
        aliases: tuple[str, ...],
        hosts: tuple[str, ...],
        target_kinds: tuple[str, ...],
        notes: str,
    ) -> None:
        super().__init__(web)
        self.platform = platform
        self.display_name = display_name
        self.aliases = aliases
        self.hosts = hosts
        self.target_kinds = target_kinds
        self.notes = notes

    def find(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        from .platforms import find_platform_candidates

        return find_platform_candidates(self.web, self.platform, query, limit)


def _status_from_error(message: str) -> str:
    if _RATE_RE.search(message):
        return "rate_limited"
    if _AUTH_RE.search(message):
        return "needs_auth"
    if _NOT_FOUND_RE.search(message):
        return "not_found"
    return "unavailable"


def _normalize_name(value: Any) -> str:
    return str(value or "").strip().lower()


def _metric_rows(
    metrics: Any, labels: Any, requested: list[str] | None
) -> tuple[dict[str, Any], dict[str, str]]:
    if not isinstance(metrics, dict):
        raise PlatformError("unavailable", "适配器返回的 metrics 不是对象")
    normalized_labels: dict[str, str] = {}
    if isinstance(labels, dict):
        for key, value in labels.items():
            if isinstance(value, str):
                normalized_labels[str(key)] = value
    available = {str(key): value for key, value in metrics.items()}
    if not requested:
        selected = available
    else:
        selected = {}
        lower_keys = {key.lower(): key for key in available}
        reverse: dict[str, str] = {}
        for key, label in normalized_labels.items():
            if key in available:
                reverse[label.strip().lower()] = key
        for raw in requested:
            wanted = raw.strip()
            key = wanted if wanted in available else lower_keys.get(wanted.lower())
            if key is None:
                key = reverse.get(wanted.lower())
            if key is None:
                labels_text = "、".join(
                    f"{name}（{normalized_labels[name]}）"
                    if name in normalized_labels
                    else name
                    for name in available
                )
                raise PlatformError(
                    "unsupported",
                    f"平台观测不存在指标 {raw!r}；可用指标: {labels_text or '无'}",
                )
            selected[key] = available[key]
    if not selected:
        raise PlatformError(
            "unsupported",
            "该平台目标没有可用的结构化公开指标",
        )
    return selected, {
        key: normalized_labels[key] for key in selected if key in normalized_labels
    }


class PlatformRegistry:
    def __init__(self, web: Any) -> None:
        self.web = web
        self._adapters: dict[str, PlatformAdapter] = {}
        self._aliases: dict[str, PlatformAdapter] = {}

    @classmethod
    def default(cls, web: Any) -> "PlatformRegistry":
        registry = cls(web)
        from .platforms import PLATFORM_ALIASES, PLATFORM_DOMAINS

        display = {
            "zhihu": "知乎",
            "weibo": "微博",
            "bilibili": "B站",
            "weixin": "微信",
            "douyin": "抖音",
            "xiaohongshu": "小红书",
            "toutiao": "头条",
        }
        find_only = {
            "weixin": ("article",),
            "douyin": ("video", "note", "user"),
            "xiaohongshu": ("note", "user"),
            "toutiao": ("article", "video"),
        }
        for platform in display:
            aliases = tuple(
                sorted(
                    alias
                    for alias, target in PLATFORM_ALIASES.items()
                    if target == platform and alias != platform
                )
            )
            if platform == "zhihu":
                adapter: PlatformAdapter = ZhihuPlatformAdapter(
                    web,
                    platform=platform,
                    display_name=display[platform],
                    aliases=aliases,
                    hosts=tuple(PLATFORM_DOMAINS.get(platform, ())),
                    notes=(
                        "原生 find 通过公开搜索定位知乎用户候选；"
                        "observe 兼容现有平台读取实现，仅支持可识别的 URL 和结构化指标。"
                    ),
                )
            elif platform == "weibo":
                adapter = WeiboPlatformAdapter(
                    web,
                    platform=platform,
                    display_name=display[platform],
                    aliases=aliases,
                    hosts=tuple(PLATFORM_DOMAINS.get(platform, ())),
                    notes=(
                        "find 通过微博公开搜索定位用户候选；"
                        "observe 兼容现有微博状态与用户读取实现。"
                    ),
                )
            elif platform == "bilibili":
                adapter = BilibiliPlatformAdapter(
                    web,
                    platform=platform,
                    display_name=display[platform],
                    aliases=aliases,
                    hosts=tuple(PLATFORM_DOMAINS.get(platform, ())),
                    notes=(
                        "find 通过 Bilibili 公开搜索定位视频候选；"
                        "observe 兼容现有视频详情读取实现。"
                    ),
                )
            else:
                adapter = FindOnlyPlatformAdapter(
                    web,
                    platform=platform,
                    display_name=display[platform],
                    aliases=aliases,
                    hosts=tuple(PLATFORM_DOMAINS.get(platform, ())),
                    target_kinds=find_only[platform],
                    notes=(
                        "find 通过公开搜索定位候选；未实现该平台的公开指标 observe，"
                        "不会向模型宣传 observe。"
                    ),
                )
            registry.register(adapter)
        return registry

    def register(self, adapter: PlatformAdapter) -> None:
        platform = _normalize_name(adapter.platform)
        if not platform:
            raise ValueError("adapter.platform 不能为空")
        if platform in self._adapters:
            raise ValueError(f"平台适配器已注册: {platform}")
        names = {platform}
        for alias in adapter.aliases:
            name = _normalize_name(alias)
            if name:
                names.add(name)
        for name in names:
            if name in self._aliases:
                raise ValueError(f"平台名或别名已被占用: {name}")
        unsupported = [
            action for action in adapter.actions if action not in _ACTION_ORDER
        ]
        if unsupported:
            raise ValueError(
                f"平台适配器声明了未实现的动作: {', '.join(unsupported)}"
            )
        adapter.platform = platform
        self._adapters[platform] = adapter
        for name in names:
            self._aliases[name] = adapter

    def _resolve(self, platform: Any) -> PlatformAdapter:
        key = _normalize_name(platform)
        adapter = self._aliases.get(key)
        if adapter is None:
            available = "、".join(self._adapters) or "无"
            raise PlatformError(
                "unsupported",
                f"未知平台 {platform!r}；已注册平台: {available}",
            )
        return adapter

    def _adapter_for_url(self, target: str) -> PlatformAdapter | None:
        parsed = urlparse(target)
        if parsed.scheme not in {"http", "https"}:
            return None
        host = (parsed.hostname or "").lower()
        if not host:
            return None
        matches: list[tuple[int, PlatformAdapter]] = []
        for adapter in self._adapters.values():
            for raw in adapter.hosts:
                domain = str(raw).strip().lower().lstrip(".")
                if not domain:
                    continue
                if host == domain or host.endswith("." + domain):
                    matches.append((len(domain), adapter))
        if not matches:
            return None
        matches.sort(key=lambda item: item[0], reverse=True)
        return matches[0][1]

    @staticmethod
    def _failure(
        action: str,
        platform: Any,
        error: PlatformError,
        **extra: Any,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": action,
            "status": error.status,
            "detail": error.detail,
            "fallback": error.fallback,
        }
        if platform:
            payload["platform"] = str(platform)
        if error.retry_after is not None:
            payload["retry_after"] = error.retry_after
        payload.update(extra)
        return payload

    def capabilities(self, platform: Any = None) -> dict[str, Any]:
        if platform is not None and str(platform).strip():
            try:
                adapter = self._resolve(platform)
            except PlatformError as exc:
                return self._failure("capabilities", platform, exc)
            records = [adapter.capabilities()]
            normalized_platform = adapter.platform
        else:
            records = [
                adapter.capabilities() for adapter in self._adapters.values()
            ]
            normalized_platform = None
        payload: dict[str, Any] = {
            "action": "capabilities",
            "status": "ok",
            "platforms": records,
            "statuses": list(PLATFORM_STATUSES),
        }
        if normalized_platform:
            payload["platform"] = normalized_platform
        return payload

    def find(
        self,
        platform: Any,
        query: Any,
        limit: Any = 5,
    ) -> dict[str, Any]:
        platform_text = str(platform or "").strip()
        query_text = str(query or "").strip()
        if not platform_text:
            raise ValueError("find 需要 platform")
        if not query_text:
            raise ValueError("find 需要非空 query")
        if isinstance(limit, bool):
            raise ValueError("limit 必须是 1-10 的整数")
        try:
            number = int(limit if limit is not None else 5)
        except (TypeError, ValueError):
            raise ValueError("limit 必须是 1-10 的整数") from None
        if number < 1 or number > 10:
            raise ValueError("limit 必须是 1-10 的整数")
        try:
            adapter = self._resolve(platform_text)
        except PlatformError as exc:
            return self._failure("find", platform_text, exc, candidates=[], count=0)
        if "find" not in adapter.actions:
            error = PlatformError(
                "unsupported",
                f"{adapter.platform} 暂未注册原生 find 适配器；"
                f"当前支持: {', '.join(adapter.actions) or '无'}",
            )
            return self._failure(
                "find",
                adapter.platform,
                error,
                candidates=[],
                count=0,
            )
        try:
            raw_candidates = adapter.find(query_text, number)
        except PlatformError as exc:
            return self._failure(
                "find", adapter.platform, exc, candidates=[], count=0
            )
        except WebError as exc:
            error = PlatformError(_status_from_error(str(exc)), str(exc))
            return self._failure(
                "find", adapter.platform, error, candidates=[], count=0
            )
        except requests.RequestException as exc:
            error = PlatformError("unavailable", f"平台检索请求失败: {exc}")
            return self._failure(
                "find", adapter.platform, error, candidates=[], count=0
            )
        except Exception as exc:
            error = PlatformError("unavailable", f"{type(exc).__name__}: {exc}")
            return self._failure(
                "find", adapter.platform, error, candidates=[], count=0
            )
        if not isinstance(raw_candidates, list):
            error = PlatformError("unavailable", "适配器返回的 candidates 不是数组")
            return self._failure(
                "find", adapter.platform, error, candidates=[], count=0
            )
        candidates: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        for raw in raw_candidates:
            if not isinstance(raw, dict):
                continue
            url = real_url(str(raw.get("url") or ""))
            if not url or url in seen_urls:
                continue
            seen_urls.add(url)
            candidate_id = raw.get("id")
            candidate: dict[str, Any] = {
                "platform": adapter.platform,
                "id": str(candidate_id) if candidate_id is not None else "",
                "name": str(
                    raw.get("name")
                    or raw.get("title")
                    or candidate_id
                    or url
                ),
                "url": url,
            }
            kind = raw.get("kind")
            if isinstance(kind, str) and kind.strip():
                candidate["kind"] = kind.strip()
            verified = raw.get("verified")
            if isinstance(verified, bool):
                candidate["verified"] = verified
            description = raw.get("description", raw.get("snippet"))
            if isinstance(description, str) and description.strip():
                candidate["description"] = description.strip()
            extras = {
                str(key): value
                for key, value in raw.items()
                if key
                not in {
                    "id",
                    "name",
                    "title",
                    "url",
                    "verified",
                    "description",
                    "snippet",
                    "platform",
                    "kind",
                }
            }
            if extras:
                candidate["extra"] = extras
            candidates.append(candidate)
            if len(candidates) >= number:
                break
        status = "ok" if len(candidates) == 1 else (
            "ambiguous" if len(candidates) > 1 else "not_found"
        )
        payload: dict[str, Any] = {
            "action": "find",
            "platform": adapter.platform,
            "status": status,
            "candidates": candidates,
            "count": len(candidates),
        }
        if status == "ambiguous":
            payload["detail"] = "找到多个候选，请先辨明目标再调用 observe。"
            payload["fallback"] = _FALLBACK_HINTS["ambiguous"]
        elif status == "not_found":
            payload["detail"] = "未找到候选，请检查平台、名称或换用精确关键词。"
            payload["fallback"] = _FALLBACK_HINTS["not_found"]
        return payload

    def observe(
        self,
        target: Any,
        platform: Any = None,
        metrics: Any = None,
    ) -> dict[str, Any]:
        target_text = str(target or "").strip()
        if not target_text:
            raise ValueError("observe 需要非空 target")
        if metrics is not None:
            if not isinstance(metrics, list) or not all(
                isinstance(item, str) and item.strip() for item in metrics
            ):
                raise ValueError("metrics 必须是字符串数组")
            requested = [item.strip() for item in metrics][:20]
            if not requested:
                requested = None
        else:
            requested = None
        adapter: PlatformAdapter | None = None
        if platform is not None and str(platform).strip():
            try:
                adapter = self._resolve(platform)
            except PlatformError as exc:
                return self._failure("observe", platform, exc)
        else:
            adapter = self._adapter_for_url(target_text)
            if adapter is None:
                error = PlatformError(
                    "unsupported",
                    "没有匹配该 URL/目标的平台适配器；可先调用 capabilities 查看平台",
                )
                return self._failure("observe", None, error)
        if "observe" not in adapter.actions:
            error = PlatformError(
                "unsupported",
                f"{adapter.platform} 未注册 observe 适配器；"
                f"当前支持: {', '.join(adapter.actions) or '无'}",
            )
            return self._failure("observe", adapter.platform, error)
        try:
            raw = adapter.observe(target_text, requested)
        except PlatformError as exc:
            return self._failure("observe", adapter.platform, exc)
        except WebError as exc:
            error = PlatformError(_status_from_error(str(exc)), str(exc))
            return self._failure("observe", adapter.platform, error)
        except requests.RequestException as exc:
            error = PlatformError("unavailable", f"平台读取请求失败: {exc}")
            return self._failure("observe", adapter.platform, error)
        except Exception as exc:
            error = PlatformError("unavailable", f"{type(exc).__name__}: {exc}")
            return self._failure("observe", adapter.platform, error)
        if not isinstance(raw, dict):
            error = PlatformError("unavailable", "适配器返回的观测结果不是对象")
            return self._failure("observe", adapter.platform, error)
        try:
            selected_metrics, selected_labels = _metric_rows(
                raw.get("metrics"), raw.get("metric_labels"), requested
            )
        except PlatformError as exc:
            return self._failure("observe", adapter.platform, exc)
        raw_target = raw.get("target")
        target_payload: dict[str, Any] = {}
        if isinstance(raw_target, dict):
            for key in ("id", "name", "url", "verified"):
                if key in raw_target:
                    target_payload[key] = raw_target[key]
        if not target_payload:
            target_payload = {"url": target_text}
        for key in ("id", "name", "verified"):
            if key not in target_payload or target_payload.get(key) is None:
                continue
            if key == "verified":
                if not isinstance(target_payload[key], bool):
                    target_payload.pop(key, None)
            else:
                target_payload[key] = str(target_payload[key])
        if isinstance(target_payload.get("url"), str):
            target_payload["url"] = real_url(target_payload["url"]) or target_payload["url"]
        raw_units = raw.get("metric_units")
        selected_units = (
            {
                key: value.strip()
                for key, value in raw_units.items()
                if key in selected_metrics
                and isinstance(value, str)
                and value.strip()
            }
            if isinstance(raw_units, dict)
            else {}
        )
        observed_at = raw.get("observed_at")
        if not isinstance(observed_at, str) or not observed_at.strip():
            observed_at = today_iso()
        source_url = raw.get("source_url", raw.get("url", target_text))
        payload: dict[str, Any] = {
            "action": "observe",
            "platform": adapter.platform,
            "status": "ok",
            "target": target_payload,
            "metrics": selected_metrics,
            "metric_labels": selected_labels,
            "metric_units": selected_units,
            "source": str(raw.get("source") or adapter.platform),
            "source_url": str(source_url or target_text),
            "observed_at": observed_at.strip(),
        }
        from .observations import make_observation

        observations: list[dict[str, Any]] = []
        for metric_key, metric_value in selected_metrics.items():
            record = make_observation(
                subject_id=target_payload.get("id") or target_payload.get("url") or target_text,
                subject_name=(
                    target_payload.get("name")
                    or target_payload.get("id")
                    or target_text
                ),
                metric_key=metric_key,
                metric_label=selected_labels.get(metric_key, metric_key),
                value=metric_value,
                unit=selected_units.get(metric_key, ""),
                observed_at=observed_at.strip(),
                source_url=payload["source_url"],
                source_type=payload["source"],
                platform=adapter.platform,
            )
            if record is not None:
                observations.append(record)
        if observations:
            payload["observations"] = observations
        detail = raw.get("detail")
        if isinstance(detail, str) and detail.strip():
            payload["detail"] = detail.strip()
        return payload

    def implemented_actions(self) -> list[str]:
        """Return the actions actually registered by at least one adapter."""
        actions = [
            action
            for action in _ACTION_ORDER
            if any(action in adapter.actions for adapter in self._adapters.values())
        ]
        return ["capabilities", *actions]

    def _platform_catalog(self) -> list[dict[str, Any]]:
        catalog: list[dict[str, Any]] = []
        for adapter in self._adapters.values():
            catalog.append(
                {
                    "platform": adapter.platform,
                    "display_name": adapter.display_name or adapter.platform,
                    "aliases": list(adapter.aliases),
                    "actions": [
                        action
                        for action in _ACTION_ORDER
                        if action in adapter.actions
                    ],
                    "target_kinds": list(adapter.target_kinds),
                    "observe_metrics": list(adapter.observe_metrics),
                }
            )
        return catalog

    @staticmethod
    def _action_catalog_text(catalog: list[dict[str, Any]]) -> str:
        if not catalog:
            return "无"
        parts = []
        for record in catalog:
            actions = ", ".join(record["actions"]) or "无"
            parts.append(
                f"{record['display_name']}({record['platform']}): {actions}"
            )
        return "；".join(parts)

    @staticmethod
    def _capability_catalog_text(catalog: list[dict[str, Any]]) -> str:
        if not catalog:
            return "无"
        parts = []
        for record in catalog:
            details = [f"动作={', '.join(record['actions']) or '无'}"]
            if record.get("target_kinds"):
                details.append("目标=" + "/".join(record["target_kinds"]))
            if record.get("observe_metrics"):
                details.append("指标=" + ", ".join(record["observe_metrics"]))
            parts.append(
                f"{record['display_name']}({record['platform']}): "
                + "；".join(details)
            )
        return "；".join(parts)

    def prompt_guidance(self) -> str:
        """Build the system-prompt platform section from registered adapters."""
        catalog = self._platform_catalog()
        if not catalog:
            return (
                "当前没有注册平台适配器；platform 只能调用 capabilities，"
                "不要调用 find 或 observe。"
            )
        lines = [
            "platform 工具实际注册能力（由平台适配器注册表生成；只可调用各平台列出的动作）："
        ]
        for record in catalog:
            aliases = "、".join(
                [record["platform"], *record["aliases"]]
            )
            action_text = "、".join(
                _ACTION_LABELS.get(action, action)
                for action in record["actions"]
            ) or "无可用动作"
            line = f"- {record['display_name']}（{aliases}）：{action_text}"
            if record.get("target_kinds"):
                line += "；目标类型：" + "/".join(record["target_kinds"])
            if record.get("observe_metrics"):
                line += "；可观测指标：" + ", ".join(record["observe_metrics"])
            lines.append(line)
        if any("find" in record["actions"] for record in catalog):
            lines.append(
                "- find：向已声明 find 的平台提供 platform 与精确 query"
                "（limit 可选 1-10），返回候选；ambiguous 时先按名称/认证/URL 辨明。"
            )
        if any("observe" in record["actions"] for record in catalog):
            lines.append(
                "- observe：向已声明 observe 的平台提供 platform 与 target"
                "（公开 URL 或对象 ID），metrics 可选；只读取当前时点的公开结构化指标。"
            )
        lines.append(
            "- capabilities 始终可调用；未在平台行中列出的动作会被校验层拒绝，"
            "不要宣传或调用。status 非 ok 时按 fallback 换路，不重复同一失败调用；"
            "observe 结果只是 observed_at 的当前读数，不能当历史值。"
        )
        return "\n".join(lines)

    def tool_schema(self) -> dict[str, Any]:
        """Generate the model-facing `platform` tool schema from the registry."""
        catalog = self._platform_catalog()
        implemented = [
            action
            for action in _ACTION_ORDER
            if any(action in record["actions"] for record in catalog)
        ]
        action_enum = ["capabilities", *implemented]
        action_labels = ["capabilities 查看能力"]
        if "find" in implemented:
            action_labels.append("find 找候选")
        if "observe" in implemented:
            action_labels.append("observe 取公开指标")
        catalog_text = self._action_catalog_text(catalog)
        description = (
            "通用平台公开数据访问接口，不绕过登录、验证码或私有权限。"
            "capabilities 始终可用；当前注册能力由平台适配器注册表生成："
            f"{catalog_text}。每个平台只能调用其列出的动作，未列出的动作不可调用。"
        )
        if "find" in implemented:
            description += (
                "find 返回候选列表；1 个候选为 ok、多个为 ambiguous、0 个为 not_found，"
                "ambiguous 时必须先按名称、认证标记、简介或 URL 辨明目标。"
            )
        if "observe" in implemented:
            description += (
                "observe 返回 observed_at 时点的当前结构化指标，可交给 history 推导，"
                "不能直接冒充历史值。"
            )
        description += (
            "统一 status："
            + "/".join(PLATFORM_STATUSES)
            + "；status 非 ok 时按 fallback 换路或如实说明缺口，不要重复同一失败调用。"
        )
        properties: dict[str, Any] = {
            "action": {
                "type": "string",
                "enum": action_enum,
                "description": "；".join(action_labels),
            },
            "platform": {
                "type": "string",
                "description": (
                    "平台名或别名。当前平台及动作：" + catalog_text + "。"
                    "各平台声明的目标类型与可观测指标："
                    + self._capability_catalog_text(catalog)
                    + "。"
                    "find 必填；observe 在 target 无法推断平台时提供；"
                    "capabilities 可省略或用于筛选平台。"
                ),
            },
        }
        if "find" in implemented:
            properties["query"] = {
                "type": "string",
                "description": "find 的精确名称、账号或关键词",
            }
            properties["limit"] = {
                "type": "integer",
                "minimum": 1,
                "maximum": 10,
                "description": "find 最多返回候选数，默认 5",
            }
        if "observe" in implemented:
            properties["target"] = {
                "type": "string",
                "description": "observe 的目标：平台公开 URL 或适配器支持的对象 ID",
            }
            properties["metrics"] = {
                "type": "array",
                "items": {"type": "string"},
                "description": "observe 需要的指标名或标签（如 answer_count/回答数）；省略返回全部指标",
            }
        return {
            "type": "function",
            "function": {
                "name": "platform",
                "description": description,
                "parameters": {
                    "type": "object",
                    "properties": properties,
                    "required": ["action"],
                },
            },
        }
