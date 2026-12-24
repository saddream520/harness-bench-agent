"""Shared, source-bound observation records for numbers reported by tools.

A platform API value and a number parsed from a page must use the same shape
before the evidence gate can verify the subject, metric, unit, observation
date and source together.  These records are deliberately boring JSON so they
survive provider changes and can be copied into traces.
"""
from __future__ import annotations

import math
import re
from typing import Any, Mapping

from .timeutil import normalize_date

# Query and API labels are grouped into metric families.  The query planner
# uses the same table so a question about "回答数" cannot be satisfied by an
# unrelated number in a page, while API keys such as ``answer_count`` still
# bind to the same family.
METRIC_TERMS: dict[str, tuple[str, ...]] = {
    "answer_count": (
        "answer_count",
        "answers_count",
        "回答数",
        "回答数量",
        "回答",
    ),
    "question_count": (
        "question_count",
        "questions_count",
        "提问数",
        "提问数量",
        "问题数",
    ),
    "article_count": (
        "articles_count",
        "article_count",
        "文章数",
        "文章数量",
    ),
    "follower_count": (
        "follower_count",
        "followers_count",
        "关注者数",
        "关注者数量",
        "粉丝数",
        "粉丝量",
    ),
    "following_count": (
        "following_count",
        "关注数",
        "关注人数",
    ),
    "approval_count": (
        "voteup_count",
        "获赞数",
        "获赞量",
        "赞同数",
    ),
    "thanks_count": (
        "thanks_count",
        "感谢数",
    ),
    "favorite_count": (
        "favlists_count",
        "favorite_count",
        "收藏数",
        "收藏量",
    ),
    "view_count": (
        "view_count",
        "播放量",
        "播放数",
        "播放次数",
        "播放",
    ),
    "danmaku_count": (
        "danmaku_count",
        "danmaku",
        "弹幕数",
        "弹幕",
    ),
    "comment_count": (
        "comment_count",
        "comments_count",
        "reply_count",
        "评论数",
        "评论量",
        "回复数",
        "回复",
    ),
    "like_count": (
        "like_count",
        "attitudes_count",
        "点赞数",
        "点赞量",
        "点赞",
    ),
    "coin_count": (
        "coin_count",
        "投币数",
        "硬币",
    ),
    "share_count": (
        "share_count",
        "reposts_count",
        "转发数",
        "转发量",
        "分享数",
    ),
    "box_office": (
        "box_office",
        "票房",
    ),
    "revenue": (
        "revenue",
        "营业收入",
        "收入",
        "营收",
    ),
    "profit": (
        "net_profit",
        "profit",
        "净利润",
        "利润",
    ),
    "expense": (
        "listing_expense",
        "expense",
        "expenses",
        "上市开支",
        "开支",
        "支出",
        "费用",
    ),
    "market_cap": (
        "market_cap",
        "市值",
    ),
    "valuation": (
        "valuation",
        "估值",
    ),
    "read_count": (
        "read_count",
        "阅读量",
        "阅读数",
    ),
    "people_count": (
        "people_count",
        "人数",
    ),
    "ranking": (
        "ranking",
        "rank",
        "排名",
    ),
    "amount": (
        "amount",
        "金额",
    ),
    "count": (
        "累计值",
        "累计数",
        "总数",
        "数量",
        "次数",
    ),
}


def _norm_key(value: Any) -> str:
    text = re.sub(r"[\s\-]+", "_", str(value or "").strip().lower())
    return re.sub(r"_+", "_", text).strip("_")


_TERM_TO_FAMILY: dict[str, str] = {}
for _family, _terms in METRIC_TERMS.items():
    _TERM_TO_FAMILY[_norm_key(_family)] = _family
    for _term in _terms:
        _TERM_TO_FAMILY[_norm_key(_term)] = _family


def metric_family(metric_key: Any, metric_label: Any = "") -> str:
    """Return a stable metric family for an API key or Chinese label."""
    key = _norm_key(metric_key)
    if key in _TERM_TO_FAMILY:
        return _TERM_TO_FAMILY[key]
    label = re.sub(r"\s+", "", str(metric_label or "").lower())
    if label:
        if label in _TERM_TO_FAMILY:
            return _TERM_TO_FAMILY[label]
        for term in sorted(_TERM_TO_FAMILY, key=len, reverse=True):
            if term and term in label:
                return _TERM_TO_FAMILY[term]
    return key or "unknown"


def clean_text(value: Any, limit: int = 240) -> str:
    """Collapse whitespace and cap free text stored in a record."""
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(text) > limit:
        return text[: limit - 1].rstrip() + "…"
    return text


def _normalize_source_type(value: Any) -> str:
    text = clean_text(value, 80).lower()
    if not text:
        return "unknown"
    if text.endswith("-api") or text in {
        "api",
        "platform",
        "platform_api",
        "platform-api",
    }:
        return "platform_api"
    if text in {
        "page",
        "web",
        "web_page",
        "web-page",
        "fetch",
        "webfetch",
        "web_fetch",
        "jina",
        "jina-reader",
    }:
        return "web_page"
    if text in {"prose", "page_prose", "web_prose", "text", "excerpt"}:
        return "web_prose"
    return text


def _as_number(value: Any) -> int | float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    else:
        text = str(value).strip().replace(",", "").replace("，", "")
        if not text:
            return None
        try:
            number = float(text)
        except ValueError:
            return None
    if not math.isfinite(number):
        return None
    if number.is_integer():
        return int(number)
    return round(number, 10)


def make_observation(
    *,
    subject_id: Any = "",
    subject_name: Any = "",
    metric_key: Any,
    metric_label: Any = "",
    value: Any,
    unit: Any = "",
    observed_at: Any = "",
    source_url: Any = "",
    source_type: Any = "unknown",
    platform: Any = "",
    quote: Any = "",
) -> dict[str, Any] | None:
    """Build one normalized observation, or None when it has no usable value."""
    number = _as_number(value)
    key = _norm_key(metric_key)
    if number is None or not key:
        return None
    label = clean_text(metric_label) or key
    return {
        "subject_id": clean_text(subject_id, 500),
        "subject_name": clean_text(subject_name, 160),
        "metric_key": key,
        "metric_label": label,
        "metric_family": metric_family(key, label),
        "value": number,
        "unit": clean_text(unit, 80),
        "observed_at": normalize_date(observed_at),
        "source_url": clean_text(source_url, 1000),
        "source_type": _normalize_source_type(source_type),
        "platform": clean_text(platform, 40).lower(),
        "quote": clean_text(quote, 500),
    }


def _platform_from_source(source: Any, url: Any = "") -> str:
    text = str(source or "").lower()
    head = text.split("-", 1)[0]
    if head in {"zhihu", "weibo", "bilibili", "weixin"}:
        return head
    host = str(url or "").lower()
    for name in ("zhihu", "weibo", "bilibili", "douyin", "xiaohongshu", "toutiao"):
        if f"{name}.com" in host or f"{name}.cn" in host:
            return name
    return ""


def observations_from_page(
    page: Mapping[str, Any],
    *,
    platform: Any = "",
    target_id: Any = "",
    target_name: Any = "",
) -> list[dict[str, Any]]:
    """Turn a platform page's metric maps into structured observations."""
    metrics = page.get("metrics") or {}
    if not isinstance(metrics, Mapping):
        return []
    labels = page.get("metric_labels") or {}
    units = page.get("metric_units") or {}
    url = str(page.get("url") or page.get("source_url") or "")
    title = str(page.get("title") or "")
    observed_at = str(page.get("observed_at") or "")
    source = str(page.get("source") or "page")
    resolved_platform = str(platform or _platform_from_source(source, url)).lower()
    records: list[dict[str, Any]] = []
    for raw_key, raw_value in metrics.items():
        key = _norm_key(raw_key)
        if not key:
            continue
        label = labels.get(raw_key, labels.get(key, key))
        unit = units.get(raw_key, units.get(key, ""))
        record = make_observation(
            subject_id=target_id or url,
            subject_name=target_name or title,
            metric_key=key,
            metric_label=label,
            value=raw_value,
            unit=unit,
            observed_at=observed_at,
            source_url=url,
            source_type=source,
            platform=resolved_platform,
        )
        if record is not None:
            records.append(record)
    return records
