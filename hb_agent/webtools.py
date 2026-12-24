from __future__ import annotations

import base64
import io
import json
import math
import os
import re
import threading
import time
import urllib.request
from typing import Any, Callable
from urllib.parse import parse_qs, quote_plus, unquote, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .timeutil import (
    extract_any_date,
    extract_date_from_text,
    extract_wayback_timestamp,
    is_after,
    normalize_date,
    wayback_timestamp_date,
)
from .providers.base import ErrorCode, ProviderError, WebError

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
MOBILE_USER_AGENT = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
    "Mobile/15E148 Safari/604.1"
)
ANYSEARCH_URL = "https://api.anysearch.com/v1/search"
TAVILY_SEARCH_URL = "https://api.tavily.com/search"
JINA_READER_PREFIX = "https://r.jina.ai/"
BAIDU_SEARCH_URL = "https://www.baidu.com/s"
BAIDU_MOBILE_SEARCH_URL = "https://m.baidu.com/s"
CN_BING_SEARCH_URL = "https://cn.bing.com/search"
TOUTIAO_SEARCH_URL = "https://so.toutiao.com/search/"
WAYBACK_AVAILABLE_URL = "https://archive.org/wayback/available"
WAYBACK_SNAPSHOT_PREFIX = "https://web.archive.org/web/"

SEARCH_TIMEOUT = 12
FETCH_TIMEOUT = 16
ARCHIVE_TIMEOUT = 8
JINA_FAILURE_LIMIT = 2
JINA_COOLDOWN_SECONDS = 30.0
MAX_FETCH_BYTES = 3 * 1024 * 1024
MAX_ENGINE_ROWS = 10
MIN_DIRECT_CHARS = 300
DEFAULT_MAX_CHARS = 12_000
MAX_FETCH_CHARS = 30_000
DEFAULT_MAX_RESULTS = 6
MAX_RESULTS = 10
MAX_SNIPPET_CHARS = 700
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
DEFAULT_SEARCH_ENGINES = (
    "anysearch",
    "baidu",
    "toutiao",
    "bing-direct",
    "jina-bing",
    "jina-ddg",
)
_SEARCH_ENGINE_ALIASES = {
    "bing": "bing-direct",
    "tavily": "tavily",
    "tavily-api": "tavily",
    "tavily-search": "tavily",
    "tavily-web-search": "tavily",
    "toutiao": "toutiao",
    "jina": "jina-bing",
    "ddg": "jina-ddg",
    "jina-ddg": "jina-ddg",
    "jina-bing": "jina-bing",
    "jina-bing-search": "jina-bing",
    "anysearch_api": "anysearch",
}

_HEADING_RE = re.compile(
    r"^[ \t]*(?:\d+\.\s*)?##\s+\[(.+?)\]\((https?://[^\s)]+)\)",
    re.MULTILINE,
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_SPACE_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-zA-Z0-9]{2,}|[\u3400-\u9fff]{2,}")
_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "from",
    "that",
    "this",
    "what",
    "when",
    "where",
    "which",
    "who",
    "how",
    "are",
    "was",
    "were",
    "latest",
    "current",
    "today",
    "price",
    "news",
}
_CN_QUESTION_WORDS = (
    "截至到",
    "截止到",
    "截至",
    "截止",
    "请问",
    "请帮我",
    "帮我",
    "是多少",
    "是什么",
    "有哪些",
    "哪些",
    "哪个",
    "哪里",
    "为什么",
    "怎么样",
    "怎么",
    "如何",
    "是否",
    "目前",
    "现在",
    "最新",
    "实时",
    "数据",
    "统计",
    "情况",
    "今天",
    "今年",
    "去年",
    "是多少",
    "多少个",
    "多少",
    "共计",
    "总共",
    "一共",
    "合计",
    "累计",
    "数量",
    "总数",
    "问题",
    "回答",
)
_CN_STOP_BIGRAMS = {
    "多少",
    "少个",
    "个问",
    "问题",
    "回答",
    "共计",
    "总共",
    "一共",
    "合计",
    "累计",
    "几个",
    "几种",
    "什么",
    "如何",
    "怎么",
    "哪些",
    "哪个",
    "哪里",
    "是否",
    "目前",
    "现在",
    "最新",
    "实时",
    "数据",
    "统计",
    "情况",
    "今天",
    "今年",
    "去年",
    "截止",
    "截至",
    "数量",
    "总数",
}
_DATE_META_KEYS = (
    "article:published_time",
    "og:published_time",
    "published_time",
    "publish_time",
    "publishdate",
    "pubdate",
    "published_at",
    "datepublished",
    "date",
    "dc.date",
    "dc.date.issued",
    "sailthru.date",
    "parsely-pub-date",
    "weibo:article:create_at",
)
_SITE_RE = re.compile(r"(?<![\w-])site:([^\s]+)", re.IGNORECASE)


class _JinaCircuit:
    """Per-scope breaker with cooldown and a single half-open probe."""

    def __init__(
        self,
        scope: str,
        *,
        limit: int,
        cooldown: float,
        clock: Callable[[], float],
    ) -> None:
        self.scope = scope
        self._limit = limit
        self._cooldown = float(cooldown)
        self._clock = clock
        self._lock = threading.Lock()
        self.failures = 0
        self.open_until = 0.0
        self._probing = False

    def available(self) -> bool:
        with self._lock:
            if self.failures < self._limit:
                return True
            if self._probing:
                return False
            return self._clock() >= self.open_until

    def enter(self) -> None:
        with self._lock:
            if self.failures < self._limit:
                return
            now = self._clock()
            if now < self.open_until:
                wait = max(1, math.ceil(self.open_until - now))
                raise WebError(
                    f"Jina Reader 已熔断（{self.scope}），"
                    f"约 {wait} 秒后允许试探"
                )
            if self._probing:
                raise WebError(
                    f"Jina Reader 熔断恢复试探进行中（{self.scope}）"
                )
            self._probing = True

    def success(self) -> None:
        with self._lock:
            self.failures = 0
            self.open_until = 0.0
            self._probing = False

    def failure(self) -> None:
        with self._lock:
            self.failures += 1
            if self.failures >= self._limit:
                self.failures = self._limit
                self.open_until = self._clock() + self._cooldown
            self._probing = False

    def release_probe(self) -> None:
        with self._lock:
            self._probing = False


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    try:
        from html import unescape

        text = unescape(text)
    except Exception:
        pass
    text = text.replace("\u200b", "").replace("\u00a0", " ")
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = _HTML_TAG_RE.sub(" ", text)
    text = text.replace("**", "").replace("__", "").replace("`", "")
    return _SPACE_RE.sub(" ", text).strip()


def _decode_bing_redirect(value: str) -> str:
    if not value.startswith("a1"):
        return ""
    encoded = value[2:]
    encoded += "=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
        return raw.decode("utf-8", errors="replace")
    except (ValueError, UnicodeError):
        return ""


def real_url(raw: Any, base: str = "") -> str:
    """Resolve search-engine redirects and only accept http(s) URLs."""
    if not isinstance(raw, str) or not raw.strip():
        return ""
    value = raw.strip()
    if value.startswith("//"):
        value = "https:" + value
    if base:
        value = urljoin(base, value)
    try:
        parsed = urlparse(value)
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower()
    query = parse_qs(parsed.query)
    if host.endswith("bing.com") and parsed.path.startswith("/ck/"):
        decoded = _decode_bing_redirect(query.get("u", [""])[0])
        if decoded:
            value = decoded
            parsed = urlparse(value)
    elif host.endswith("duckduckgo.com") and parsed.path.startswith("/l/"):
        target = query.get("uddg", [""])[0]
        if target:
            value = unquote(target)
            parsed = urlparse(value)
    elif parsed.path == "/url" and query.get("q"):
        value = query["q"][0]
        parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ""
    return value


def _snippet_from_chunk(chunk: str) -> str:
    lines: list[str] = []
    for raw_line in chunk.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("Title:", "URL Source:", "Markdown Content:", "Final URL:")):
            continue
        if line.startswith(("#", "!", "|")):
            continue
        line = re.sub(r"\[Read more\]\([^)]*\)", "", line, flags=re.IGNORECASE)
        cleaned = _clean_text(line)
        if not cleaned or len(cleaned) < 12:
            continue
        if cleaned.lower() in {"read more", "sponsored", "web", "images", "videos"}:
            continue
        if re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(/.*)?", cleaned):
            continue
        lines.append(cleaned)
        if sum(len(item) for item in lines) >= 620:
            break
    return " ".join(lines)[:MAX_SNIPPET_CHARS]


def parse_anysearch(data: Any) -> list[dict[str, str]]:
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8", errors="replace")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except json.JSONDecodeError:
            return []
    if not isinstance(data, dict):
        return []
    code = data.get("code")
    if code not in (None, 0, "0"):
        return []
    body = data.get("data")
    if isinstance(body, dict):
        rows = body.get("results")
    elif isinstance(body, list):
        rows = body
    else:
        rows = None
    if not isinstance(rows, list):
        return []
    results: list[dict[str, str]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = real_url(row.get("url"))
        if not url:
            continue
        title = _clean_text(row.get("title")) or url
        snippet = _clean_text(
            row.get("snippet")
            or row.get("content")
            or row.get("description")
            or ""
        )
        result = {
            "title": title[:400],
            "url": url,
            "snippet": snippet[:MAX_SNIPPET_CHARS],
            "source": "anysearch",
        }
        published = _clean_text(
            row.get("published_at")
            or row.get("publishedAt")
            or row.get("date")
            or ""
        )
        if published:
            result["published_at"] = published[:120]
        results.append(result)
    return results


def _api_error_text(data: Any) -> str:
    """Extract a human-readable error from common JSON API envelopes."""
    if isinstance(data, dict):
        detail = data.get("detail")
        if isinstance(detail, dict):
            message = detail.get("error")
            if isinstance(message, dict):
                code = _clean_text(message.get("code") or "")
                text = _clean_text(
                    message.get("message")
                    or message.get("msg")
                    or message.get("error")
                    or ""
                )
                if code and text:
                    return f"{code}: {text}"
                if code or text:
                    return code or text
            elif message:
                return _clean_text(message)
        if isinstance(detail, list):
            messages = [
                _clean_text(item.get("msg"))
                for item in detail
                if isinstance(item, dict) and item.get("msg")
            ]
            if messages:
                return _clean_text("; ".join(messages))
        return _clean_text(
            data.get("error") or data.get("message") or data.get("msg") or ""
        )
    if isinstance(data, str):
        return _clean_text(data)
    return ""


def parse_tavily(data: Any) -> list[dict[str, str]]:
    """Parse a Tavily Search response into the shared result shape."""
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8", errors="replace")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except json.JSONDecodeError:
            return []
    if not isinstance(data, dict):
        return []
    rows = data.get("results")
    if not isinstance(rows, list):
        return []
    results: list[dict[str, str]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = real_url(row.get("url"))
        if not url:
            continue
        title = _clean_text(row.get("title")) or url
        snippet = _clean_text(row.get("content") or "")
        result = {
            "title": title[:400],
            "url": url,
            "snippet": snippet[:MAX_SNIPPET_CHARS],
            "source": "tavily",
        }
        published = extract_any_date(
            _clean_text(row.get("published_date") or "")
        )
        if published:
            result["published_at"] = published[:120]
        results.append(result)
    return results


def parse_jina_markdown(markdown: str, base_url: str = "") -> list[dict[str, str]]:
    """Parse numbered `## [title](url)` results from Jina Reader Markdown."""
    text = markdown or ""
    matches = list(_HEADING_RE.finditer(text))
    results: list[dict[str, str]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        chunk = text[match.end() : end]
        url = real_url(match.group(2), base_url)
        if not url:
            continue
        title = _clean_text(match.group(1))
        if not title:
            continue
        results.append(
            {
                "title": title[:400],
                "url": url,
                "snippet": _snippet_from_chunk(chunk),
                "source": "jina-search",
            }
        )
    return results


def parse_bing_html(html: str, base_url: str = "") -> list[dict[str, str]]:
    soup = BeautifulSoup(html or "", "lxml")
    results: list[dict[str, str]] = []
    for item in soup.select("li.b_algo"):
        link = item.select_one("h2 a")
        if link is None:
            continue
        url = real_url(link.get("href"), base_url)
        if not url:
            continue
        title = _clean_text(link.get_text(" ", strip=True))
        paragraph = item.select_one(".b_caption p") or item.select_one("p")
        snippet = (
            _clean_text(paragraph.get_text(" ", strip=True))
            if paragraph is not None
            else ""
        )
        if not title:
            continue
        results.append(
            {
                "title": title[:400],
                "url": url,
                "snippet": snippet[:MAX_SNIPPET_CHARS],
                "source": "bing-direct",
            }
        )
    return results


def parse_baidu_html(html: str) -> list[dict[str, str]]:
    soup = BeautifulSoup(html or "", "lxml")
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    selectors = "div.result, div.result-op, div.c-container"
    for item in soup.select(selectors):
        link = item.select_one("h3 a")
        if link is None:
            continue
        title = _clean_text(link.get("title") or link.get_text(" ", strip=True))
        if (
            not title
            or len(title) < 2
            or "换一换" in title
            or re.search(r"[\ue000-\uf8ff]", title)
        ):
            continue
        url = real_url(
            item.get("mu") or link.get("href") or "",
            "https://www.baidu.com/",
        )
        if not url:
            continue
        host = (urlparse(url).hostname or "").lower()
        if (
            host == "top.baidu.com"
            or host.endswith(".recommend_list.baidu.com")
            or host.startswith("nourl.")
        ):
            continue
        if url in seen:
            continue
        snippet = ""
        for selector in (
            ".c-abstract",
            ".content-right_8Zs40",
            ".c-span-last",
            ".c-color-text",
        ):
            node = item.select_one(selector)
            if node is not None:
                candidate = _clean_text(node.get_text(" ", strip=True))
                if candidate:
                    snippet = candidate
                    break
        if not snippet:
            whole = _clean_text(item.get_text(" ", strip=True))
            if whole.startswith(title):
                whole = whole[len(title) :].strip()
            snippet = whole
        if not snippet or len(snippet) < 5:
            continue
        seen.add(url)
        results.append(
            {
                "title": title[:400],
                "url": url,
                "snippet": snippet[:MAX_SNIPPET_CHARS],
                "source": "baidu",
            }
        )
        if len(results) >= 20:
            break
    return results


def _baidu_mobile_log_url(item: Any) -> str:
    raw_log = item.get("data-log") or ""
    target = ""
    if raw_log:
        try:
            payload = json.loads(raw_log)
            if isinstance(payload, dict):
                target = str(payload.get("mu") or "")
        except (TypeError, ValueError):
            match = re.search(r'"mu"\s*:\s*"([^"]+)"', raw_log)
            if match:
                target = match.group(1)
    if not target:
        return ""
    return real_url(target, "https://m.baidu.com/")


def parse_baidu_mobile_html(html: str) -> list[dict[str, str]]:
    """Parse m.baidu.com results; organic URLs live in each card's data-log."""
    soup = BeautifulSoup(html or "", "lxml")
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in soup.select("div.c-result.result"):
        srcid = str(item.get("srcid") or "")
        if srcid.startswith("recommend_list"):
            continue
        url = _baidu_mobile_log_url(item)
        if not url:
            continue
        host = (urlparse(url).hostname or "").lower()
        if (
            host == "top.baidu.com"
            or host.endswith(".recommend_list.baidu.com")
            or host.startswith("nourl.")
            or host == "ikan.baidu.com"
        ):
            continue
        node = item.select_one(
            "h1 a, h2 a, h3 a, h4 a, h1, h2, h3, h4, "
            ".c-title, [class*='title']"
        )
        title = _clean_text(
            (node.get("title") if node is not None else "")
            or (node.get_text(" ", strip=True) if node is not None else "")
            or ""
        )
        if (
            not title
            or len(title) < 2
            or title in {"大家还在搜", "百度APP内打开"}
            or "换一换" in title
            or re.search(r"[\ue000-\uf8ff]", title)
        ):
            continue
        if url in seen:
            continue
        snippet = ""
        for selector in (
            ".c-abstract",
            "[class*='abstract']",
            "[class*='summary']",
            ".c-span-last",
            ".content-right_8Zs40",
            ".c-color-text",
        ):
            body = item.select_one(selector)
            if body is not None:
                candidate = _clean_text(body.get_text(" ", strip=True))
                if candidate and candidate != title:
                    snippet = candidate
                    break
        if not snippet:
            whole = _clean_text(item.get_text(" ", strip=True))
            if whole.startswith(title):
                whole = whole[len(title) :].strip()
            snippet = whole
        if not snippet or len(snippet) < 5:
            continue
        seen.add(url)
        results.append(
            {
                "title": title[:400],
                "url": url,
                "snippet": snippet[:MAX_SNIPPET_CHARS],
                "source": "baidu",
            }
        )
        if len(results) >= 20:
            break
    return results


def _toutiao_target_url(raw: Any, base_url: str = TOUTIAO_SEARCH_URL) -> str:
    """Unwrap Toutiao search jump links to a readable article URL."""
    target = real_url(raw, base_url)
    if not target:
        return ""
    for _ in range(5):
        parsed = urlparse(target)
        query = parse_qs(parsed.query)
        host = (parsed.hostname or "").lower()
        if parsed.path.rstrip("/").endswith("/search/jump") and query.get("url"):
            target = unquote(query["url"][0])
            continue
        if host.endswith("zlink.toutiao.com") and query.get("h5_url"):
            target = unquote(query["h5_url"][0])
            continue
        if host == "toutiao.com" and parsed.path.startswith("/group/"):
            target = "https://www.toutiao.com" + parsed.path
            continue
        break
    target = real_url(target)
    if not target:
        return ""
    parsed = urlparse(target)
    host = (parsed.hostname or "").lower()
    if (
        host == "so.toutiao.com"
        or host.endswith("zlink.toutiao.com")
        or host.endswith("profile.zjurl.cn")
    ):
        return ""
    if host.endswith("toutiao.com") and not re.match(
        r"^/(group|video|article|w)/", parsed.path or ""
    ):
        return ""
    return target


def parse_toutiao_html(
    html: str, base_url: str = TOUTIAO_SEARCH_URL
) -> list[dict[str, str]]:
    """Parse server-rendered Toutiao search result cards."""
    soup = BeautifulSoup(html or "", "lxml")
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for card in soup.select("div.result-content"):
        title_node = card.select_one("a.l-card-title") or card.select_one(
            ".l-card-title"
        )
        title = _clean_text(
            title_node.get_text(" ", strip=True) if title_node is not None else ""
        )
        if len(title) < 2:
            continue
        url = ""
        anchors = list(card.select("a.l-card-title[href]"))
        anchors.extend(card.select("a[href]"))
        for anchor in anchors:
            candidate = _toutiao_target_url(anchor.get("href"), base_url)
            if candidate:
                url = candidate
                break
        if not url or url in seen:
            continue
        snippet = ""
        paragraph = card.select_one(".l-paragraph")
        if paragraph is not None:
            snippet = _clean_text(paragraph.get_text(" ", strip=True))
        if not snippet:
            whole = _clean_text(card.get_text(" ", strip=True))
            if title and whole.startswith(title):
                whole = whole[len(title) :].strip()
            snippet = whole
        if len(snippet) < 5:
            continue
        source_text = ""
        source_node = card.select_one(".l-source")
        if source_node is not None:
            source_text = _clean_text(source_node.get_text(" ", strip=True))
        meta: dict[str, Any] = {}
        for meta_node in card.select("[data-log-extra]"):
            raw_meta = meta_node.get("data-log-extra") or ""
            if not raw_meta:
                continue
            try:
                payload = json.loads(raw_meta)
            except (TypeError, ValueError):
                continue
            if isinstance(payload, dict) and (
                payload.get("time") or payload.get("result_type")
            ):
                meta = payload
                break
        date_text = " ".join(
            [
                source_text,
                str(meta.get("time") or ""),
                " ".join(
                    str(value)
                    for value in meta.values()
                    if isinstance(value, str) and value
                ),
            ]
        )
        published_at = extract_any_date(date_text)
        row = {
            "title": title[:400],
            "url": url,
            "snippet": snippet[:MAX_SNIPPET_CHARS],
            "source": "toutiao",
        }
        if published_at:
            row["published_at"] = published_at
        seen.add(url)
        results.append(row)
        if len(results) >= 20:
            break
    return results


_QUERY_TOKEN_RE = re.compile(
    r"[a-z][a-z0-9._+-]*|\d+(?:\.\d+)?|[\u3400-\u9fff]+"
)
_HAN_RE = re.compile(r"[\u3400-\u9fff]")
_DATE_META_KEYS_LOWER = {key.lower() for key in _DATE_META_KEYS}


def site_from_query(query: str) -> str:
    match = _SITE_RE.search(query or "")
    if not match:
        return ""
    raw = match.group(1).strip().strip("\"'")
    try:
        parsed = urlparse(raw if "://" in raw else "//" + raw)
        host = (parsed.hostname or raw.split("/")[0]).lower().strip(".")
    except ValueError:
        host = raw.split("/")[0].lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def _query_terms_text(query: str) -> str:
    text = _SITE_RE.sub(" ", query or "").lower()
    text = re.sub(r"(?<!\d)(?:19|20)\d{2}\s*年?", " ", text)
    for word in _CN_QUESTION_WORDS:
        text = text.replace(word, " ")
    return text


def query_terms(query: str) -> list[str]:
    """Extract compact matching terms, including Chinese character bigrams."""
    terms: list[str] = []
    seen: set[str] = set()
    for token in _QUERY_TOKEN_RE.findall(_query_terms_text(query)):
        pieces: list[str] = []
        if _HAN_RE.search(token):
            if len(token) < 2:
                continue
            if len(token) <= 24:
                pieces = [token[pos : pos + 2] for pos in range(len(token) - 1)]
            else:
                pieces = [
                    token[pos : pos + 2]
                    for pos in range(0, min(len(token) - 1, 48))
                ]
        else:
            if len(token) < 2 or token in _STOPWORDS or token.isdigit():
                continue
            pieces = [token]
        for piece in pieces:
            if piece in _CN_STOP_BIGRAMS:
                continue
            if piece and piece not in seen:
                seen.add(piece)
                terms.append(piece)
            if len(terms) >= 32:
                return terms
    return terms


def _compact_chinese_query(query: str) -> str:
    text = _query_terms_text(query)
    return re.sub(r"[^0-9a-z\u3400-\u9fff]+", "", text)


def query_matches_text(query: str, *parts: str) -> bool:
    terms = query_terms(query)
    if not terms:
        return True
    haystack = " ".join(_clean_text(part) for part in parts if part).lower()
    matched = [term for term in terms if term in haystack]
    if not matched:
        return False
    compact = _compact_chinese_query(query)
    if compact and _HAN_RE.search(compact):
        if compact in re.sub(r"\s+", "", haystack):
            return True
    if all(re.fullmatch(r"[a-z0-9._+-]+", term) for term in terms):
        return len(matched) >= min(2, len(terms))
    needed = 2 if len(terms) >= 3 else 1
    return len(matched) >= needed


def relevance_score(query: str, title: str, snippet: str = "") -> float:
    terms = query_terms(query)
    if not terms:
        return 1.0
    haystack = f"{title} {snippet}".lower()
    matched = sum(1 for term in terms if term in haystack)
    score = matched / len(terms)
    compact = _compact_chinese_query(query)
    if compact and _HAN_RE.search(compact):
        if compact in re.sub(r"\s+", "", haystack):
            score = max(score, 0.75)
    return round(min(score, 1.0), 3)


def _query_echo(query: str, results: list[dict[str, str]]) -> bool:
    return any(
        query_matches_text(
            query,
            result.get("title", ""),
            result.get("snippet", ""),
        )
        for result in results
    )


def _extract_published_at(soup: BeautifulSoup) -> str:
    for tag in soup.find_all("meta"):
        key = (
            tag.get("property")
            or tag.get("name")
            or tag.get("itemprop")
            or tag.get("http-equiv")
            or ""
        )
        if str(key).strip().lower() not in _DATE_META_KEYS_LOWER:
            continue
        value = tag.get("content") or tag.get("value") or ""
        date = normalize_date(value) or extract_date_from_text(str(value))
        if date:
            return date
    for tag in soup.find_all("time"):
        value = tag.get("datetime") or tag.get_text(" ", strip=True)
        date = normalize_date(value) or extract_date_from_text(str(value))
        if date:
            return date
    published: list[str] = []
    modified: list[str] = []
    for script in soup.find_all(
        "script", attrs={"type": re.compile(r"ld\+json", re.IGNORECASE)}
    ):
        raw = script.string or script.get_text("", strip=True)
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            continue
        stack: list[Any] = [data]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                for key, value in item.items():
                    lowered = str(key).lower()
                    if isinstance(value, str):
                        date = normalize_date(value) or extract_date_from_text(value)
                        if not date:
                            continue
                        if lowered in {
                            "datepublished",
                            "datecreated",
                            "publishdate",
                        }:
                            published.append(date)
                        elif lowered in {"datemodified", "lastmod"}:
                            modified.append(date)
                    elif isinstance(value, (dict, list)):
                        stack.append(value)
            elif isinstance(item, list):
                stack.extend(item)
    if published:
        return published[0]
    if modified:
        return modified[0]
    return ""


def extract_html_document(html: str) -> dict[str, str]:
    soup = BeautifulSoup(html or "", "lxml")
    title = (
        _clean_text(soup.title.get_text(" ", strip=True))
        if soup.title is not None
        else ""
    )
    published_at = _extract_published_at(soup)
    for tag in soup(
        [
            "script",
            "style",
            "noscript",
            "svg",
            "canvas",
            "iframe",
            "template",
            "form",
            "button",
            "select",
            "textarea",
        ]
    ):
        tag.decompose()
    for tag in soup.find_all(["nav", "header", "footer", "aside"]):
        tag.decompose()

    def gather(node: Any) -> str:
        text = node.get_text("\n", strip=True)
        lines = [
            _SPACE_RE.sub(" ", line).strip()
            for line in text.splitlines()
        ]
        return "\n".join(line for line in lines if line)

    root = soup.find("article") or soup.find("main") or soup.body or soup
    body_text = gather(root)
    if len(body_text) < 250 and soup.body is not None:
        fallback = gather(soup.body)
        if len(fallback) > len(body_text):
            body_text = fallback
    if not published_at:
        for keyword in (
            "发布时间",
            "发布日期",
            "发表时间",
            "发布于",
            "更新时间",
        ):
            position = body_text.find(keyword)
            if position < 0:
                continue
            date = extract_date_from_text(body_text[position : position + 120])
            if date:
                published_at = date
                break
    return {
        "title": title,
        "body": body_text,
        "published_at": published_at,
    }


def extract_html_text(html: str) -> tuple[str, str]:
    document = extract_html_document(html)
    return document["title"], document["body"]


def _decode_bytes(raw: bytes, content_type: str = "") -> str:
    charset = ""
    match = re.search(r"charset=([A-Za-z0-9._-]+)", content_type, re.IGNORECASE)
    if match:
        charset = match.group(1)
    encodings = [charset] if charset else []
    encodings.extend(["utf-8", "gb18030"])
    for encoding in encodings:
        try:
            return raw.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", errors="replace")


def _pdf_text(raw: bytes) -> str:
    try:
        from pypdf import PdfReader
    except ImportError:
        return ""
    try:
        reader = PdfReader(io.BytesIO(raw))
        parts: list[str] = []
        total = 0
        for page in reader.pages[:40]:
            try:
                text = page.extract_text() or ""
            except Exception:
                continue
            if not text.strip():
                continue
            parts.append(text.strip())
            total += len(text)
            if total >= 120_000:
                break
        return "\n\n".join(parts)
    except Exception:
        return ""


def _jina_payload(response: requests.Response) -> tuple[str, str]:
    """Return (content, final_url) from a Jina JSON or text response."""
    try:
        data = response.json()
    except ValueError:
        data = None
    if isinstance(data, dict):
        body = data.get("data")
        if isinstance(body, dict):
            content = body.get("content")
            if isinstance(content, str) and content.strip():
                final = body.get("finalUrl") or body.get("url") or ""
                return content, str(final)
    return response.text, ""


def _short_error(exc: Exception, limit: int = 160) -> str:
    message = _clean_text(str(exc))
    if message:
        return f"{type(exc).__name__}: {message[:limit]}"
    return type(exc).__name__


def _mobile_variant(url: str) -> str:
    try:
        parsed = urlparse(url)
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    if host.endswith("weibo.com") and not host.startswith("m."):
        match = re.match(r"^/u/(\d+)/?$", path)
        if match:
            return f"https://m.weibo.cn/u/{match.group(1)}"
        match = re.match(r"^/(?:status|detail)/([A-Za-z0-9]+)", path)
        if match:
            return f"https://m.weibo.cn/detail/{match.group(1)}"
        match = re.match(r"^/\d+/([A-Za-z0-9]+)", path)
        if match:
            return f"https://m.weibo.cn/detail/{match.group(1)}"
    return ""


def _looks_blocked_page(title: str, body: str, url: str) -> bool:
    title_low = (title or "").lower()
    body_low = (body or "").lower()
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
    except ValueError:
        host = ""
        path = ""
    if host.startswith(("passport.", "visitor.", "login.")):
        return True
    if any(part in path for part in ("captcha", "verify", "antispider")):
        return True
    strong_markers = (
        "安全验证",
        "访问异常",
        "sina visitor system",
        "just a moment",
        "attention required",
        "verify you are human",
        "请输入验证码",
        "人机验证",
        "访问验证",
        "请开启javascript",
    )
    for marker in strong_markers:
        if marker in title_low:
            return True
        if len(body_low) < 3000 and marker in body_low:
            return True
    if len(body_low) < 1000 and any(
        marker in body_low
        for marker in (
            "访问过于频繁",
            "请求过于频繁",
            "访问受限",
            "请登录",
            "登录后",
        )
    ):
        return True
    return False


def _jina_metadata(content: str) -> tuple[str, str]:
    title = ""
    published_at = ""
    for line in (content or "").splitlines()[:20]:
        lowered = line.strip().lower()
        if lowered.startswith("title:"):
            title = _clean_text(line.split(":", 1)[1])
        elif "published time:" in lowered or "published:" in lowered:
            date = extract_date_from_text(line)
            if date:
                published_at = date
    if not published_at:
        published_at = extract_date_from_text((content or "")[:1200])
    return title, published_at


def _snapshot_date(snapshot: dict[str, Any]) -> str:
    raw = _clean_text(str(snapshot.get("archive_snapshot") or ""))
    digits = re.sub(r"\D", "", raw)
    if len(digits) >= 8:
        return normalize_date(f"{digits[:4]}-{digits[4:6]}-{digits[6:8]}")
    return normalize_date(raw)


class WebClient:
    def __init__(
        self,
        *,
        clock: Callable[[], float] | None = None,
        jina_cooldown: float | None = None,
    ) -> None:
        self._clock = clock or time.monotonic
        self.jina_cooldown = (
            JINA_COOLDOWN_SECONDS
            if jina_cooldown is None
            else max(0.0, float(jina_cooldown))
        )
        self._default_headers = {
            "User-Agent": USER_AGENT,
            "Accept": (
                "text/html,application/xhtml+xml,application/json,"
                "text/plain;q=0.9,*/*;q=0.8"
            ),
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        }
        ca_bundle = (
            os.environ.get("REQUESTS_CA_BUNDLE")
            or os.environ.get("CURL_CA_BUNDLE")
            or os.environ.get("SSL_CERT_FILE")
        )
        self._ca_bundle = ca_bundle
        try:
            raw_proxies = urllib.request.getproxies()
        except Exception:
            raw_proxies = {}
        http_proxy = raw_proxies.get("http") or raw_proxies.get("all")
        https_proxy = (
            raw_proxies.get("https")
            or raw_proxies.get("all")
            or http_proxy
        )
        self.proxies: dict[str, str] = {}
        if isinstance(http_proxy, str) and http_proxy:
            self.proxies["http"] = http_proxy
        if isinstance(https_proxy, str) and https_proxy:
            self.proxies["https"] = https_proxy
        self.anysearch_url = os.environ.get("HB_ANYSEARCH_URL") or ANYSEARCH_URL
        self.anysearch_key = os.environ.get("HB_ANYSEARCH_KEY", "").strip()
        self.tavily_search_url = (
            os.environ.get("HB_TAVILY_SEARCH_URL") or TAVILY_SEARCH_URL
        )
        self.tavily_api_key = (
            os.environ.get("HB_TAVILY_API_KEY")
            or os.environ.get("TAVILY_API_KEY")
            or ""
        ).strip()
        self.tavily_keyless = (
            os.environ.get("HB_TAVILY_KEYLESS") or ""
        ).strip().lower() in {"1", "true", "yes", "on"}
        self.jina_prefix = os.environ.get("HB_JINA_READER_URL") or JINA_READER_PREFIX
        self.jina_api_key = os.environ.get("HB_JINA_API_KEY", "").strip()
        self.baidu_search_url = (
            os.environ.get("HB_BAIDU_SEARCH_URL") or BAIDU_SEARCH_URL
        )
        self.baidu_mobile_search_url = (
            os.environ.get("HB_BAIDU_MOBILE_SEARCH_URL")
            or BAIDU_MOBILE_SEARCH_URL
        )
        self.bing_search_url = (
            os.environ.get("HB_BING_SEARCH_URL") or CN_BING_SEARCH_URL
        )
        self.toutiao_search_url = (
            os.environ.get("HB_TOUTIAO_SEARCH_URL") or TOUTIAO_SEARCH_URL
        )
        self.wayback_available_url = (
            os.environ.get("HB_WAYBACK_AVAILABLE_URL") or WAYBACK_AVAILABLE_URL
        )
        self.wayback_snapshot_prefix = (
            os.environ.get("HB_WAYBACK_SNAPSHOT_PREFIX") or WAYBACK_SNAPSHOT_PREFIX
        )
        self.zhihu_search_url = (
            os.environ.get("HB_ZHIHU_SEARCH_URL")
            or "https://www.zhihu.com/api/v4/search_v3"
        )
        self.zhihu_api_base = (
            os.environ.get("HB_ZHIHU_API_BASE") or "https://www.zhihu.com/api/v4"
        )
        self.weibo_api_url = (
            os.environ.get("HB_WEIBO_API_URL")
            or "https://m.weibo.cn/api/container/getIndex"
        )
        self.weibo_status_url = (
            os.environ.get("HB_WEIBO_STATUS_URL")
            or "https://m.weibo.cn/statuses/show"
        )
        self.weixin_search_url = (
            os.environ.get("HB_WEIXIN_SEARCH_URL")
            or "https://weixin.sogou.com/weixin"
        )
        self.bilibili_search_url = (
            os.environ.get("HB_BILIBILI_SEARCH_URL")
            or "https://api.bilibili.com/x/web-interface/search/type"
        )
        self.bilibili_view_url = (
            os.environ.get("HB_BILIBILI_VIEW_URL")
            or "https://api.bilibili.com/x/web-interface/view"
        )
        self.search_timeout = _env_timeout("HB_SEARCH_TIMEOUT", SEARCH_TIMEOUT)
        self.fetch_timeout = _env_timeout("HB_FETCH_TIMEOUT", FETCH_TIMEOUT)
        self.archive_timeout = _env_timeout(
            "HB_ARCHIVE_TIMEOUT", ARCHIVE_TIMEOUT
        )
        self.session = self._new_session()
        self._local = threading.local()
        self._local.session = self.session
        self._anysearch_disabled = False
        self._tavily_disabled = False
        self._tavily_disabled_reason = ""
        self._archive_disabled = False
        self._archive_failures = 0
        self._jina_breakers: dict[str, _JinaCircuit] = {}
        self._jina_lock = threading.Lock()
        self._deadline: float | None = None

    def set_deadline(self, deadline: float | None) -> None:
        self._deadline = float(deadline) if deadline is not None else None

    def _remaining(self) -> float | None:
        if self._deadline is None:
            return None
        return self._deadline - time.monotonic()

    def _could_try(self, minimum: float = 1.0) -> bool:
        remaining = self._remaining()
        return remaining is None or remaining > minimum

    def _require_time(self, minimum: float = 1.0) -> None:
        remaining = self._remaining()
        if remaining is not None and remaining <= minimum:
            raise WebError("本轮时间预算不足，已停止联网请求")

    def _http_timeout(self, default: float) -> float:
        remaining = self._remaining()
        if remaining is None:
            return float(default)
        if remaining <= 0.5:
            raise WebError("本轮时间预算不足，已停止联网请求")
        return max(0.5, min(float(default), remaining))

    def _jina_breaker(self, scope: str) -> _JinaCircuit:
        with self._jina_lock:
            breaker = self._jina_breakers.get(scope)
            if breaker is None:
                breaker = _JinaCircuit(
                    scope,
                    limit=JINA_FAILURE_LIMIT,
                    cooldown=self.jina_cooldown,
                    clock=self._clock,
                )
                self._jina_breakers[scope] = breaker
            return breaker

    def jina_available(self, engine: str) -> bool:
        name = (engine or "").strip().lower()
        name = _SEARCH_ENGINE_ALIASES.get(name, name)
        return self._jina_breaker(f"search:{name}").available()

    def tavily_available(self) -> bool:
        return not self._tavily_disabled and (
            bool(self.tavily_api_key) or self.tavily_keyless
        )

    def _default_search_engines(self) -> tuple[str, ...]:
        if self.tavily_available():
            return ("tavily",) + DEFAULT_SEARCH_ENGINES
        return DEFAULT_SEARCH_ENGINES

    @staticmethod
    def _jina_fetch_scope(url: str) -> str:
        host = (urlparse(url).hostname or "unknown").lower()
        return f"fetch:{host}"

    def _new_session(self) -> requests.Session:
        session = requests.Session()
        session.trust_env = True
        session.headers.update(self._default_headers)
        if self._ca_bundle:
            session.verify = self._ca_bundle
        return session

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = self._new_session()
            self._local.session = session
        return session

    def _proxies_for(self, url: str) -> dict[str, str | None] | None:
        host = (urlparse(url).hostname or "").lower()
        if host in LOCAL_HOSTS or host.endswith(".localhost"):
            return {"http": None, "https": None}
        return self.proxies or None

    def _request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        proxies = self._proxies_for(url)
        if proxies is not None:
            kwargs["proxies"] = proxies
        if self._deadline is not None:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0.5:
                raise WebError("本轮时间预算不足，已停止联网请求")
            supplied = kwargs.get("timeout")
            if supplied is None:
                kwargs["timeout"] = max(0.5, remaining)
            elif isinstance(supplied, tuple):
                try:
                    kwargs["timeout"] = tuple(
                        max(0.2, min(float(part), remaining))
                        for part in supplied
                    )
                except (TypeError, ValueError):
                    kwargs["timeout"] = max(0.5, remaining)
            else:
                try:
                    kwargs["timeout"] = max(
                        0.2,
                        min(float(supplied), remaining),
                    )
                except (TypeError, ValueError):
                    kwargs["timeout"] = max(0.5, remaining)
        return self._session().request(method, url, **kwargs)

    def _jina_get(
        self, target: str, timeout: int, *, scope: str
    ) -> tuple[str, str]:
        self._require_time(0.5)
        breaker = self._jina_breaker(scope)
        breaker.enter()
        headers = {"Accept": "application/json"}
        if self.jina_api_key:
            headers["Authorization"] = f"Bearer {self.jina_api_key}"
        try:
            try:
                response = self._request(
                    "GET",
                    self.jina_prefix + target,
                    timeout=self._http_timeout(timeout),
                    headers=headers,
                )
            except WebError:
                raise
            except requests.RequestException as exc:
                breaker.failure()
                raise WebError(
                    f"Jina 网络错误: {type(exc).__name__}"
                ) from exc
            try:
                if response.status_code >= 400:
                    if (
                        response.status_code >= 500
                        or response.status_code == 429
                    ):
                        breaker.failure()
                    raise WebError(f"Jina HTTP {response.status_code}")
                content, final = _jina_payload(response)
                if not content.strip():
                    raise WebError("Jina 返回空内容")
                breaker.success()
                return content, final
            finally:
                response.close()
        finally:
            breaker.release_probe()

    def _search_legacy(self, query: str, max_results: int = DEFAULT_MAX_RESULTS) -> str:
        query = query.strip()
        if not query:
            raise WebError("搜索关键词不能为空")
        max_results = max(1, min(int(max_results), MAX_RESULTS))
        collected: list[dict[str, str]] = []
        seen: set[str] = set()
        sources: list[str] = []
        errors: list[str] = []

        def merge(rows: list[dict[str, str]], source: str) -> None:
            added = 0
            for row in rows:
                url = row.get("url", "")
                if not url or url in seen:
                    continue
                seen.add(url)
                collected.append(row)
                added += 1
            if added:
                sources.append(f"{source}:{added}")

        try:
            response = self._request(
                "POST",
                self.anysearch_url,
                json={"query": query, "max_results": MAX_RESULTS},
                timeout=self.search_timeout,
                headers={"Accept": "application/json"},
            )
            try:
                if response.status_code >= 400:
                    raise WebError(f"HTTP {response.status_code}")
                merge(parse_anysearch(response.json()), "anysearch")
            finally:
                response.close()
        except (requests.RequestException, ValueError, WebError) as exc:
            errors.append(f"anysearch: {type(exc).__name__}: {exc}")

        if len(collected) < 3:
            target = f"https://www.bing.com/search?q={quote_plus(query)}&count=10"
            try:
                content, _final = self._jina_get(
                    target,
                    timeout=self.search_timeout + 10,
                    scope="search:jina-bing",
                )
                merge(parse_jina_markdown(content, target), "jina-bing")
            except (requests.RequestException, WebError) as exc:
                errors.append(f"jina-bing: {type(exc).__name__}: {exc}")

        if len(collected) < 3:
            try:
                response = self._request(
                    "GET",
                    "https://cn.bing.com/search",
                    params={"q": query, "count": 10},
                    timeout=self.search_timeout,
                )
                try:
                    if response.status_code >= 400:
                        raise WebError(f"HTTP {response.status_code}")
                    rows = parse_bing_html(
                        _decode_bytes(
                            response.content,
                            response.headers.get("content-type", ""),
                        )
                    )
                    if _query_echo(query, rows):
                        merge(rows, "bing-direct")
                finally:
                    response.close()
            except (requests.RequestException, WebError) as exc:
                errors.append(f"bing-direct: {type(exc).__name__}: {exc}")

        if len(collected) < 3:
            target = (
                "https://html.duckduckgo.com/html/?q=" + quote_plus(query)
            )
            try:
                content, _final = self._jina_get(
                    target,
                    timeout=self.search_timeout + 10,
                    scope="search:jina-ddg",
                )
                merge(parse_jina_markdown(content, target), "jina-ddg")
            except (requests.RequestException, WebError) as exc:
                errors.append(f"jina-ddg: {type(exc).__name__}: {exc}")

        if not collected:
            detail = "; ".join(errors) if errors else "无结果"
            raise WebError(f"搜索失败或没有结果: {detail}")
        payload = {
            "query": query,
            "sources": sources,
            "results": collected[:max_results],
        }
        if errors and len(collected) < 3:
            payload["note"] = "部分搜索源失败: " + "; ".join(errors[:3])
        return json.dumps(payload, ensure_ascii=False)

    def _with_dates(self, rows: list[dict[str, str]]) -> list[dict[str, str]]:
        for row in rows:
            if not row.get("published_at"):
                date = extract_any_date(
                    f"{row.get('title', '')} {row.get('snippet', '')}"
                )
                if date:
                    row["published_at"] = date
        return rows

    def _search_anysearch(
        self, query: str, max_results: int
    ) -> list[dict[str, str]]:
        if self._anysearch_disabled:
            raise WebError("AnySearch 免费额度已耗尽或凭据无效，已停用")
        headers = {"Accept": "application/json"}
        if self.anysearch_key:
            headers["Authorization"] = f"Bearer {self.anysearch_key}"
        try:
            response = self._request(
                "POST",
                self.anysearch_url,
                json={"query": query, "max_results": max_results},
                timeout=self.search_timeout,
                headers=headers,
            )
        except requests.RequestException as exc:
            raise WebError(
                f"AnySearch 网络错误: {type(exc).__name__}"
            ) from exc
        try:
            if response.status_code >= 400:
                if response.status_code in {401, 402, 403, 429}:
                    self._anysearch_disabled = True
                message = _clean_text(response.text[:200])
                raise WebError(
                    f"AnySearch HTTP {response.status_code}: {message}"
                )
            data = response.json()
        except ValueError as exc:
            raise WebError("AnySearch 返回非 JSON") from exc
        finally:
            response.close()
        rows = self._with_dates(parse_anysearch(data))
        if not rows:
            message = ""
            if isinstance(data, dict):
                message = _clean_text(
                    data.get("message") or data.get("error") or ""
                )
                if "quota" in message.lower() or "额度" in message:
                    self._anysearch_disabled = True
            if message:
                raise WebError(f"AnySearch 无结果: {message[:180]}")
            raise WebError("AnySearch 无结果")
        return rows[:max_results]

    def _disable_tavily(self, reason: str) -> None:
        self._tavily_disabled = True
        self._tavily_disabled_reason = _clean_text(reason)[:200]

    def _search_tavily(
        self, query: str, max_results: int
    ) -> list[dict[str, str]]:
        if self._tavily_disabled:
            reason = self._tavily_disabled_reason or "凭据无效、额度不足或触发限流"
            raise WebError(f"Tavily 已停用: {reason}")
        keyless = not bool(self.tavily_api_key)
        if keyless and not self.tavily_keyless:
            raise WebError(
                "Tavily 未配置 API Key（设置 TAVILY_API_KEY 或 "
                "HB_TAVILY_API_KEY；无 Key 可设置 HB_TAVILY_KEYLESS=1 "
                "启用 keyless）"
            )
        try:
            count = max(1, min(int(max_results), 20))
        except (TypeError, ValueError):
            count = MAX_ENGINE_ROWS
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if keyless:
            headers["X-Tavily-Access-Mode"] = "keyless"
        else:
            headers["Authorization"] = f"Bearer {self.tavily_api_key}"
        body = {
            "query": query,
            "max_results": count,
            "search_depth": "basic",
            "include_answer": False,
            "include_raw_content": False,
            "include_published_date": True,
        }
        try:
            response = self._request(
                "POST",
                self.tavily_search_url,
                json=body,
                timeout=self.search_timeout,
                headers=headers,
            )
        except requests.RequestException as exc:
            raise WebError(f"Tavily 网络错误: {type(exc).__name__}") from exc
        try:
            status = response.status_code
            if status >= 400:
                try:
                    error_body = response.json()
                except ValueError:
                    error_body = None
                message = _api_error_text(error_body)
                if not message:
                    message = _clean_text(response.text[:240])
                if status in {401, 403, 429, 432, 433}:
                    self._disable_tavily(
                        f"HTTP {status}" + (f": {message}" if message else "")
                    )
                label = "Tavily keyless" if keyless else "Tavily"
                raise WebError(
                    f"{label} HTTP {status}"
                    + (f": {message[:200]}" if message else "")
                )
            try:
                data = response.json()
            except ValueError as exc:
                raise WebError("Tavily 返回非 JSON") from exc
        finally:
            response.close()
        rows = parse_tavily(data)
        if not rows:
            message = _api_error_text(data)
            if message:
                raise WebError(f"Tavily 无结果: {message[:180]}")
            raise WebError("Tavily 无结果")
        return rows[:max_results]

    def _search_baidu(
        self, query: str, max_results: int
    ) -> list[dict[str, str]]:
        errors: list[str] = []
        relevant: list[dict[str, str]] = []
        try:
            response = self._request(
                "GET",
                self.baidu_search_url,
                params={"wd": query, "rn": max_results},
                timeout=self.search_timeout,
            )
        except requests.RequestException as exc:
            raise WebError(f"百度网络错误: {type(exc).__name__}") from exc
        try:
            if response.status_code >= 400:
                raise WebError(f"百度 HTTP {response.status_code}")
            html = _decode_bytes(
                response.content,
                response.headers.get("content-type", ""),
            )
        finally:
            response.close()
        rows = self._with_dates(parse_baidu_html(html))
        if rows:
            relevant = [
                row
                for row in rows
                if query_matches_text(
                    query, row.get("title", ""), row.get("snippet", "")
                )
            ]
        if not relevant and self._could_try(2.0):
            errors.append("桌面页无可用结果")
            try:
                relevant = self._search_baidu_mobile(query, max_results)
            except WebError as exc:
                errors.append(str(exc))
        elif not relevant:
            errors.append("时间预算不足，未尝试百度移动页")
        if not relevant:
            detail = "；".join(errors) or "未返回结果"
            raise WebError(f"百度未返回相关结果（{detail}）")
        return relevant[:max_results]

    def _search_baidu_mobile(
        self, query: str, max_results: int
    ) -> list[dict[str, str]]:
        try:
            response = self._request(
                "GET",
                self.baidu_mobile_search_url,
                params={"word": query, "rn": max_results},
                timeout=self.search_timeout,
            )
        except requests.RequestException as exc:
            raise WebError(
                f"百度移动页网络错误: {type(exc).__name__}"
            ) from exc
        try:
            if response.status_code >= 400:
                raise WebError(f"百度移动页 HTTP {response.status_code}")
            html = _decode_bytes(
                response.content,
                response.headers.get("content-type", ""),
            )
        finally:
            response.close()
        rows = self._with_dates(parse_baidu_mobile_html(html))
        if not rows:
            raise WebError("百度移动页未返回可解析结果")
        relevant = [
            row
            for row in rows
            if query_matches_text(
                query, row.get("title", ""), row.get("snippet", "")
            )
        ]
        if not relevant:
            raise WebError("百度移动页结果与查询不相关")
        return relevant[:max_results]

    def _search_bing_direct(
        self, query: str, max_results: int
    ) -> list[dict[str, str]]:
        try:
            response = self._request(
                "GET",
                self.bing_search_url,
                params={"q": query, "count": max_results},
                timeout=self.search_timeout,
            )
        except requests.RequestException as exc:
            raise WebError(
                f"Bing 网络错误: {type(exc).__name__}"
            ) from exc
        try:
            if response.status_code >= 400:
                raise WebError(f"Bing HTTP {response.status_code}")
            html = _decode_bytes(
                response.content,
                response.headers.get("content-type", ""),
            )
        finally:
            response.close()
        rows = self._with_dates(parse_bing_html(html))
        if not rows:
            raise WebError("Bing 未返回可解析结果")
        relevant = [
            row
            for row in rows
            if query_matches_text(
                query, row.get("title", ""), row.get("snippet", "")
            )
        ]
        if not relevant:
            raise WebError("Bing 结果与查询不相关")
        return relevant[:max_results]

    def _search_toutiao(
        self, query: str, max_results: int
    ) -> list[dict[str, str]]:
        rows: list[dict[str, str]] = []
        errors: list[str] = []
        for attempt in range(2):
            if not self._could_try(2.0):
                errors.append("时间预算不足")
                break
            params: dict[str, Any] = {
                "keyword": query,
                "pd": "information",
                "source": "search_subtab_switch",
                "from": "information",
                "aid": "1455",
            }
            if attempt:
                params["_"] = str(int(time.time() * 1000))
                params["page_num"] = "1"
            try:
                response = self._request(
                    "GET",
                    self.toutiao_search_url,
                    params=params,
                    timeout=self.search_timeout,
                )
            except requests.RequestException as exc:
                errors.append(f"今日头条网络错误: {type(exc).__name__}")
                continue
            try:
                if response.status_code >= 400:
                    errors.append(f"今日头条 HTTP {response.status_code}")
                    continue
                html = _decode_bytes(
                    response.content,
                    response.headers.get("content-type", ""),
                )
            finally:
                response.close()
            rows = self._with_dates(
                parse_toutiao_html(html, self.toutiao_search_url)
            )
            if rows:
                break
        if not rows:
            detail = "；".join(dict.fromkeys(errors)) or "未返回可解析结果"
            raise WebError(f"今日头条未返回可解析结果（{detail}）")
        relevant = [
            row
            for row in rows
            if query_matches_text(
                query, row.get("title", ""), row.get("snippet", "")
            )
        ]
        if not relevant:
            raise WebError("今日头条结果与查询不相关")
        return relevant[:max_results]

    def _search_jina(
        self, engine: str, query: str, max_results: int
    ) -> list[dict[str, str]]:
        if engine == "jina-bing":
            target = (
                "https://www.bing.com/search?q="
                + quote_plus(query)
                + "&count=10"
            )
        else:
            target = "https://html.duckduckgo.com/html/?q=" + quote_plus(query)
        content, final = self._jina_get(
            target,
            timeout=self.search_timeout + 4,
            scope=f"search:{engine}",
        )
        rows = parse_jina_markdown(content, final or target)
        for row in rows:
            row["source"] = engine
        rows = self._with_dates(rows)
        if not rows:
            raise WebError("Jina 搜索无结果")
        relevant = [
            row
            for row in rows
            if query_matches_text(
                query, row.get("title", ""), row.get("snippet", "")
            )
        ]
        if not relevant:
            raise WebError("Jina 搜索结果与查询不相关")
        return relevant[:max_results]

    def _search_provider(self, name: str) -> Any:
        if name == "anysearch":
            from .providers.anysearch import AnySearchProvider

            return AnySearchProvider(self)
        if name == "tavily":
            from .providers.tavily import TavilyProvider

            return TavilyProvider(self)
        if name == "baidu":
            from .providers.baidu import BaiduProvider

            return BaiduProvider(self)
        if name == "toutiao":
            from .providers.toutiao import ToutiaoProvider

            return ToutiaoProvider(self)
        if name == "bing-direct":
            from .providers.bing import BingDirectProvider

            return BingDirectProvider(self)
        if name in {"jina-bing", "jina-ddg"}:
            from .providers.jina_search import JinaSearchProvider

            return JinaSearchProvider(self, name)
        raise WebError(f"不支持的搜索源: {name}")

    def search_provider_status(self, engine: str) -> tuple[bool, str, str]:
        name = (engine or "").strip().lower()
        name = _SEARCH_ENGINE_ALIASES.get(name, name)
        try:
            provider = self._search_provider(name)
        except WebError as exc:
            return False, str(exc), ErrorCode.UNSUPPORTED.value
        try:
            code = provider.unavailable_code().value
        except Exception:
            code = ErrorCode.UNKNOWN.value
        return bool(provider.available()), provider.unavailable_reason(), code

    def search_engine(
        self, engine: str, query: str, max_results: int = MAX_ENGINE_ROWS
    ) -> list[dict[str, str]]:
        query = (query or "").strip()
        if not query:
            raise WebError("搜索关键词不能为空")
        try:
            max_results = max(1, min(int(max_results), MAX_ENGINE_ROWS))
        except (TypeError, ValueError):
            max_results = MAX_ENGINE_ROWS
        name = (engine or "").strip().lower()
        name = _SEARCH_ENGINE_ALIASES.get(name, name)
        provider = self._search_provider(name)
        results = provider.search(query, max_results)
        rows = [result.as_dict() for result in results]
        return self._with_dates(rows)

    def search_detailed(
        self,
        query: str,
        max_results: int = DEFAULT_MAX_RESULTS,
        engines: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        query = (query or "").strip()
        if not query:
            raise WebError("搜索关键词不能为空")
        try:
            max_results = max(1, min(int(max_results), MAX_RESULTS))
        except (TypeError, ValueError):
            max_results = DEFAULT_MAX_RESULTS
        collected: list[dict[str, str]] = []
        seen: set[str] = set()
        sources: list[str] = []
        errors: list[str] = []
        attempts: list[dict[str, Any]] = []
        selected_engines = engines or self._default_search_engines()
        tried: set[str] = set()
        for raw_engine in selected_engines:
            if not self._could_try(2.0):
                errors.append("时间预算不足，已停止尝试更多搜索源")
                break
            canonical = _SEARCH_ENGINE_ALIASES.get(
                str(raw_engine).strip().lower(),
                str(raw_engine).strip().lower(),
            )
            if canonical in tried:
                continue
            tried.add(canonical)
            try:
                provider = self._search_provider(canonical)
            except WebError as exc:
                message = _clean_text(str(exc))[:220]
                errors.append(f"{canonical}: {message}")
                attempts.append(
                    {
                        "engine": canonical,
                        "ok": False,
                        "error": message,
                        "error_code": ErrorCode.UNSUPPORTED.value,
                    }
                )
                continue
            if not provider.available():
                reason = provider.unavailable_reason() or "不可用"
                attempts.append(
                    {
                        "engine": canonical,
                        "ok": False,
                        "error": reason,
                        "error_code": provider.unavailable_code().value,
                    }
                )
                continue
            try:
                rows = self.search_engine(
                    canonical, query, MAX_ENGINE_ROWS
                )
            except (requests.RequestException, WebError) as exc:
                message = _clean_text(str(exc))[:220]
                errors.append(f"{canonical}: {message}")
                attempts.append(
                    {
                        "engine": canonical,
                        "ok": False,
                        "error": message,
                        "error_code": str(
                            getattr(exc, "code", "") or ""
                        ),
                    }
                )
                continue
            added = 0
            for row in rows:
                url = row.get("url", "")
                if not url or url in seen:
                    continue
                seen.add(url)
                collected.append(row)
                added += 1
                if len(collected) >= max_results:
                    break
            attempts.append(
                {
                    "engine": canonical,
                    "ok": True,
                    "returned": len(rows),
                    "added": added,
                }
            )
            if added:
                sources.append(f"{canonical}:{added}")
            if len(collected) >= max_results:
                break
        return {
            "query": query,
            "results": collected[:max_results],
            "sources": sources,
            "errors": errors,
            "attempts": attempts,
        }

    def search(
        self, query: str, max_results: int = DEFAULT_MAX_RESULTS
    ) -> str:
        outcome = self.search_detailed(query, max_results)
        if not outcome["results"]:
            detail = "; ".join(outcome["errors"][:4]) or "无结果"
            raise WebError(f"搜索失败或没有结果: {detail}")
        payload = {
            "query": outcome["query"],
            "sources": outcome["sources"],
            "results": outcome["results"],
        }
        if outcome["errors"]:
            payload["note"] = "部分搜索源失败: " + "; ".join(
                outcome["errors"][:3]
            )
        return json.dumps(payload, ensure_ascii=False)

    def _fetch_legacy(self, url: str, max_chars: int = DEFAULT_MAX_CHARS) -> str:
        url = real_url(url)
        if not url:
            raise WebError("我只支持抓取 http:// 或 https:// 网页")
        max_chars = max(1_000, min(int(max_chars), MAX_FETCH_CHARS))
        direct: dict[str, Any] | None = None
        errors: list[str] = []

        try:
            response = self._request(
                "GET",
                url,
                timeout=self.fetch_timeout,
                stream=True,
            )
            try:
                status = response.status_code
                content_type = response.headers.get("content-type", "").lower()
                if status < 400:
                    chunks: list[bytes] = []
                    size = 0
                    for chunk in response.iter_content(chunk_size=65536):
                        if not chunk:
                            continue
                        remaining = MAX_FETCH_BYTES - size
                        if remaining <= 0:
                            break
                        chunks.append(chunk[:remaining])
                        size += min(len(chunk), remaining)
                        if size >= MAX_FETCH_BYTES:
                            break
                    raw = b"".join(chunks)
                    final_url = response.url or url
                    if "pdf" in content_type or urlparse(final_url).path.lower().endswith(".pdf"):
                        text = _pdf_text(raw)
                        if text:
                            direct = {
                                "url": final_url,
                                "status": status,
                                "content": text,
                                "content_type": "pdf",
                                "source": "direct",
                            }
                        else:
                            errors.append("PDF 解析为空")
                    else:
                        text = _decode_bytes(raw, content_type)
                        looks_html = (
                            "html" in content_type
                            or text.lstrip().lower().startswith(
                                ("<!doctype html", "<html")
                            )
                        )
                        if looks_html:
                            title, body = extract_html_text(text)
                            content = ""
                            if title:
                                content += f"# {title}\n"
                            content += f"URL: {final_url}\n\n{body}"
                            if len(body) >= 400:
                                direct = {
                                    "url": final_url,
                                    "status": status,
                                    "title": title,
                                    "content": content,
                                    "content_type": "html",
                                    "source": "direct",
                                }
                            else:
                                errors.append("正文过短")
                        else:
                            direct = {
                                "url": final_url,
                                "status": status,
                                "content": text,
                                "content_type": content_type or "text",
                                "source": "direct",
                            }
                else:
                    errors.append(f"HTTP {status}")
            finally:
                response.close()
        except requests.RequestException as exc:
            errors.append(f"direct: {type(exc).__name__}: {exc}")

        if direct is None:
            try:
                content, final = self._jina_get(
                    url,
                    timeout=self.fetch_timeout + 10,
                    scope=self._jina_fetch_scope(url),
                )
                direct = {
                    "url": final or url,
                    "status": 200,
                    "content": content,
                    "content_type": "text/markdown",
                    "source": "jina-reader",
                }
            except (requests.RequestException, WebError) as exc:
                errors.append(f"jina-reader: {type(exc).__name__}: {exc}")

        if direct is None:
            detail = "; ".join(errors) if errors else "未知错误"
            raise WebError(f"网页抓取失败: {detail}")

        content = str(direct.get("content", "")).strip()
        truncated = len(content) > max_chars
        payload = {
            "url": direct.get("url", url),
            "source": direct.get("source", "direct"),
            "status": direct.get("status"),
            "content": content[:max_chars],
            "truncated": truncated,
        }
        if direct.get("title"):
            payload["title"] = direct["title"]
        if errors and direct.get("source") != "direct":
            payload["note"] = "直接抓取失败，已回退: " + "; ".join(errors[:2])
        return json.dumps(payload, ensure_ascii=False)

    def _read_direct(
        self, url: str, headers: dict[str, str] | None = None
    ) -> dict[str, Any]:
        self._require_time(0.5)
        request_kwargs: dict[str, Any] = {
            "timeout": self._http_timeout(self.fetch_timeout),
            "stream": True,
        }
        if headers:
            request_kwargs["headers"] = headers
        try:
            response = self._request("GET", url, **request_kwargs)
        except requests.RequestException as exc:
            raise WebError(_short_error(exc)) from exc
        try:
            status = response.status_code
            if status >= 400:
                raise WebError(f"HTTP {status}")
            content_type = response.headers.get("content-type", "").lower()
            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_content(chunk_size=65536):
                if self._remaining() is not None and self._remaining() <= 0.5:
                    raise WebError("抓取超时（时间预算不足）")
                if not chunk:
                    continue
                remaining = MAX_FETCH_BYTES - size
                if remaining <= 0:
                    break
                chunks.append(chunk[:remaining])
                size += min(len(chunk), remaining)
                if size >= MAX_FETCH_BYTES:
                    break
            raw = b"".join(chunks)
            final_url = response.url or url
            final_type = response.headers.get("content-type", "").lower()
            if "pdf" in final_type or urlparse(final_url).path.lower().endswith(".pdf"):
                text = _pdf_text(raw)
                if not text.strip():
                    raise WebError("PDF 解析为空")
                return {
                    "url": final_url,
                    "status": status,
                    "content": text,
                    "content_type": "pdf",
                    "source": "direct",
                    "published_at": extract_any_date(text[:1800]),
                }
            text = _decode_bytes(raw, final_type)
            looks_html = (
                "html" in final_type
                or text.lstrip().lower().startswith(
                    ("<!doctype html", "<html")
                )
            )
            if looks_html:
                document = extract_html_document(text)
                title = document["title"]
                body = document["body"]
                published_at = document["published_at"]
                if _looks_blocked_page(title, body, final_url):
                    raise WebError("疑似反爬/登录验证页")
                if len(body) < MIN_DIRECT_CHARS:
                    raise WebError("正文过短")
                content = ""
                if title:
                    content += f"# {title}\n"
                content += f"URL: {final_url}\n\n{body}"
                return {
                    "url": final_url,
                    "status": status,
                    "title": title,
                    "published_at": published_at,
                    "content": content,
                    "content_type": "html",
                    "source": "direct",
                }
            if not text.strip():
                raise WebError("响应内容为空")
            return {
                "url": final_url,
                "status": status,
                "content": text,
                "content_type": final_type or "text",
                "source": "direct",
                "published_at": extract_any_date(text[:1800]),
            }
        finally:
            response.close()

    def _jina_page(self, url: str) -> dict[str, Any]:
        content, final = self._jina_get(
            url,
            timeout=self.fetch_timeout + 4,
            scope=self._jina_fetch_scope(url),
        )
        title, published_at = _jina_metadata(content)
        return {
            "url": final or url,
            "status": 200,
            "title": title,
            "published_at": published_at,
            "content": content,
            "content_type": "text/markdown",
            "source": "jina-reader",
        }

    def _note_archive_failure(self) -> None:
        self._archive_failures += 1
        if self._archive_failures >= 2:
            self._archive_disabled = True

    def _wayback_page(
        self, url: str, as_of: str, errors: list[str]
    ) -> dict[str, Any] | None:
        if not self._could_try(2.0):
            errors.append("archive: 时间预算不足")
            return None
        if self._archive_disabled:
            errors.append("archive: 已熔断")
            return None
        as_of_value = normalize_date(as_of) if as_of else ""
        stamp = ""
        if as_of_value:
            stamp = as_of_value.replace("-", "") + "235959"
        snapshot_url = ""
        snapshot_timestamp = ""
        try:
            params: dict[str, Any] = {"url": url}
            if stamp:
                params["timestamp"] = stamp
            response = self._request(
                "GET",
                self.wayback_available_url,
                params=params,
                timeout=self.archive_timeout,
            )
            try:
                if response.status_code >= 400:
                    raise WebError(
                        f"availability HTTP {response.status_code}"
                    )
                data = response.json()
            finally:
                response.close()
            closest: Any = {}
            if isinstance(data, dict):
                snapshots = data.get("archived_snapshots")
                if isinstance(snapshots, dict):
                    closest = snapshots.get("closest") or {}
            if (
                isinstance(closest, dict)
                and closest.get("available")
                and closest.get("url")
            ):
                timestamp = str(closest.get("timestamp") or "")
                closest_date = wayback_timestamp_date(timestamp)
                if (
                    as_of_value
                    and closest_date
                    and closest_date > as_of_value
                ):
                    errors.append("archive: availability 快照晚于截止日")
                else:
                    snapshot_url = str(closest["url"])
                    snapshot_timestamp = timestamp
            else:
                errors.append("archive: 无可用快照")
        except (requests.RequestException, ValueError, WebError) as exc:
            errors.append("archive: " + _short_error(exc, 100))
        if not snapshot_url and stamp:
            snapshot_url = (
                self.wayback_snapshot_prefix + stamp + "id_/" + url
            )
            snapshot_timestamp = ""
        if not snapshot_url:
            self._note_archive_failure()
            return None
        try:
            page = self._read_direct(snapshot_url)
            page = dict(page)
            actual_timestamp = extract_wayback_timestamp(
                str(page.get("url") or page.get("final_url") or "")
            )
            actual_date = wayback_timestamp_date(actual_timestamp)
            if as_of_value:
                if not actual_date:
                    errors.append(
                        "archive-snapshot: 快照缺少可核验的时间戳"
                    )
                    return None
                if actual_date > as_of_value:
                    errors.append(
                        "archive-snapshot: 实际快照晚于截止日"
                    )
                    return None
            if not actual_timestamp and not as_of_value:
                actual_timestamp = snapshot_timestamp
            page["source"] = "wayback"
            page["archive_snapshot"] = actual_timestamp
            page["archive_url"] = snapshot_url
            return page
        except (requests.RequestException, WebError) as exc:
            errors.append("archive-snapshot: " + _short_error(exc, 100))
            self._note_archive_failure()
            return None

    @staticmethod
    def _fetch_result_to_page(result: Any) -> dict[str, Any]:
        page: dict[str, Any] = {
            "url": result.final_url,
            "status": result.status,
            "content": result.content,
            "content_type": result.content_type,
            "source": result.provider,
            "provider": result.provider,
            "latency_ms": result.latency_ms,
        }
        if result.title:
            page["title"] = result.title
        if result.published_at:
            page["published_at"] = result.published_at
        if result.archive_snapshot:
            page["archive_snapshot"] = result.archive_snapshot
        if result.archive_url:
            page["archive_url"] = result.archive_url
        return page

    def fetch_detail(
        self,
        url: str,
        max_chars: int = DEFAULT_MAX_CHARS,
        as_of: str | None = None,
    ) -> dict[str, Any]:
        url = real_url(url)
        if not url:
            raise WebError("我只支持抓取 http:// 或 https:// 网页")
        try:
            max_chars = max(1000, min(int(max_chars), MAX_FETCH_CHARS))
        except (TypeError, ValueError):
            max_chars = DEFAULT_MAX_CHARS
        as_of_value = normalize_date(as_of) if as_of else ""
        errors: list[str] = []
        attempts: list[dict[str, Any]] = []
        page: dict[str, Any] | None = None
        if not self._could_try(1.0):
            raise WebError("本轮时间预算不足，已停止抓取")

        if self._could_try(1.0):
            started = time.monotonic()
            platform_page: dict[str, Any] | None = None
            try:
                from .platforms import fetch_platform_url

                platform_page = fetch_platform_url(self, url)
            except Exception as exc:  # noqa: BLE001 - platform failure must fall back
                message = _short_error(exc, 120)
                errors.append("platform: " + message)
                attempts.append(
                    {
                        "stage": "platform",
                        "provider": "platform",
                        "ok": False,
                        "error": message,
                        "error_code": str(getattr(exc, "code", "") or ""),
                        "latency_ms": int((time.monotonic() - started) * 1000),
                    }
                )
            if platform_page is not None:
                page = dict(platform_page)
                page.setdefault("url", url)
                page.setdefault("status", 200)
                page.setdefault("provider", "platform")
                page["latency_ms"] = int(
                    (time.monotonic() - started) * 1000
                )
                attempts.append(
                    {
                        "stage": "platform",
                        "provider": "platform",
                        "ok": True,
                        "latency_ms": page["latency_ms"],
                    }
                )
            elif not any(item["stage"] == "platform" for item in attempts):
                attempts.append(
                    {
                        "stage": "platform",
                        "provider": "platform",
                        "ok": False,
                        "error": "无平台适配器",
                        "error_code": ErrorCode.UNSUPPORTED.value,
                        "latency_ms": int((time.monotonic() - started) * 1000),
                    }
                )

        if page is None and self._could_try(1.0):
            from .providers.fetch_direct import DirectFetchProvider

            started = time.monotonic()
            try:
                result = DirectFetchProvider(self).fetch(url)
            except (requests.RequestException, WebError) as exc:
                message = _short_error(exc, 120)
                errors.append("direct: " + message)
                attempts.append(
                    {
                        "stage": "direct",
                        "provider": "direct",
                        "ok": False,
                        "error": message,
                        "error_code": str(getattr(exc, "code", "") or ""),
                        "latency_ms": int((time.monotonic() - started) * 1000),
                    }
                )
            else:
                page = self._fetch_result_to_page(result)
                attempts.append(
                    {
                        "stage": "direct",
                        "provider": "direct",
                        "ok": True,
                        "status": result.status,
                        "latency_ms": result.latency_ms,
                    }
                )

        if page is None and self._could_try(1.0):
            mobile = _mobile_variant(url)
            if mobile and mobile != url:
                from .providers.fetch_direct import DirectFetchProvider

                started = time.monotonic()
                try:
                    result = DirectFetchProvider(self).fetch(mobile)
                except (requests.RequestException, WebError) as exc:
                    message = _short_error(exc, 120)
                    errors.append("mobile: " + message)
                    attempts.append(
                        {
                            "stage": "mobile",
                            "provider": "direct",
                            "ok": False,
                            "error": message,
                            "error_code": str(getattr(exc, "code", "") or ""),
                            "latency_ms": int(
                                (time.monotonic() - started) * 1000
                            ),
                        }
                    )
                else:
                    page = self._fetch_result_to_page(result)
                    attempts.append(
                        {
                            "stage": "mobile",
                            "provider": "direct",
                            "ok": True,
                            "status": result.status,
                            "latency_ms": result.latency_ms,
                        }
                    )

        if page is None and self._could_try(1.0):
            from .providers.fetch_jina import JinaFetchProvider

            started = time.monotonic()
            try:
                result = JinaFetchProvider(self).fetch(url)
            except (requests.RequestException, WebError) as exc:
                message = _short_error(exc, 120)
                errors.append("jina-reader: " + message)
                attempts.append(
                    {
                        "stage": "jina-reader",
                        "provider": "jina-reader",
                        "ok": False,
                        "error": message,
                        "error_code": str(getattr(exc, "code", "") or ""),
                        "latency_ms": int((time.monotonic() - started) * 1000),
                    }
                )
            else:
                page = self._fetch_result_to_page(result)
                attempts.append(
                    {
                        "stage": "jina-reader",
                        "provider": "jina-reader",
                        "ok": True,
                        "status": result.status,
                        "latency_ms": result.latency_ms,
                    }
                )

        if as_of_value and self._could_try(2.0):
            published = (
                str(page.get("published_at") or "")
                if page is not None
                else ""
            )
            need_archive = (
                page is None
                or not published
                or is_after(published, as_of_value) is True
            )
            if need_archive:
                from .providers.fetch_wayback import WaybackFetchProvider

                started = time.monotonic()
                try:
                    result = WaybackFetchProvider(self).fetch(
                        url, as_of=as_of_value
                    )
                except (requests.RequestException, WebError) as exc:
                    message = _short_error(exc, 120)
                    errors.append("archive: " + message)
                    attempts.append(
                        {
                            "stage": "archive",
                            "provider": "wayback",
                            "ok": False,
                            "error": message,
                            "error_code": str(
                                getattr(exc, "code", "") or ""
                            ),
                            "latency_ms": int(
                                (time.monotonic() - started) * 1000
                            ),
                        }
                    )
                else:
                    snapshot = self._fetch_result_to_page(result)
                    attempts.append(
                        {
                            "stage": "archive",
                            "provider": "wayback",
                            "ok": True,
                            "status": result.status,
                            "latency_ms": result.latency_ms,
                        }
                    )
                    if page is None:
                        page = snapshot
                    else:
                        snapshot_date = _snapshot_date(snapshot)
                        direct_after = (
                            is_after(published, as_of_value)
                            if published
                            else None
                        )
                        if (
                            direct_after is True
                            or not published
                            or (
                                snapshot_date
                                and is_after(snapshot_date, as_of_value) is False
                            )
                        ):
                            page = snapshot

        if page is None:
            if not self._could_try(0.5):
                errors.append("时间预算不足")
            detail = "; ".join(errors[-4:]) if errors else "未知错误"
            raise WebError(f"网页抓取失败: {detail}")

        content = str(page.get("content", "")).strip()
        title = str(page.get("title", "") or "")
        published = normalize_date(page.get("published_at")) or str(
            page.get("published_at", "") or ""
        )
        snapshot_date = _snapshot_date(page)
        observed = normalize_date(page.get("observed_at")) or str(
            page.get("observed_at", "") or ""
        )
        effective_date = snapshot_date or published or observed
        after_cutoff = (
            is_after(effective_date, as_of_value)
            if as_of_value and effective_date
            else None
        )
        truncated = len(content) > max_chars
        final_url = str(page.get("url") or page.get("final_url") or url)
        provider = str(page.get("provider") or page.get("source") or "direct")
        payload: dict[str, Any] = {
            "url": page.get("url", url),
            "final_url": final_url,
            "source": page.get("source", "direct"),
            "provider": provider,
            "status": page.get("status"),
            "content_type": str(page.get("content_type") or ""),
            "latency_ms": int(page.get("latency_ms") or 0),
            "content": content[:max_chars],
            "truncated": truncated,
            "attempts": attempts,
        }
        if title:
            payload["title"] = title
        if published:
            payload["published_at"] = published
        for key in ("metric_labels", "metric_units", "observed_at", "source_url"):
            value = page.get(key)
            if value:
                payload[key] = value
        if isinstance(page.get("metrics"), dict):
            payload["metrics"] = page["metrics"]
            from .observations import observations_from_page

            observations = observations_from_page(page)
            if observations:
                payload["observations"] = observations
        if page.get("archive_snapshot"):
            payload["archive_snapshot"] = str(
                page["archive_snapshot"]
            )[:40]
        if page.get("archive_url"):
            payload["archive_url"] = str(page["archive_url"])
        if as_of_value:
            payload["as_of"] = as_of_value
            payload["after_cutoff"] = after_cutoff
        notes: list[str] = []
        if after_cutoff:
            notes.append(
                "页面日期晚于截止日，需结合历史快照或截止后增量判断"
            )
        if (
            as_of_value
            and not published
            and not page.get("archive_snapshot")
        ):
            notes.append(
                "抓到的是当前页面/接口数据，未验证是否对应截止日期；"
                "历史值需查存档或按当前值与截止后增量推导"
            )
        if errors and page.get("source") != "direct":
            notes.append(
                "直接抓取失败，已回退: " + "; ".join(errors[:2])
            )
        elif errors and as_of_value:
            notes.append(
                "部分抓取/快照源失败: " + "; ".join(errors[:2])
            )
        if notes:
            payload["note"] = "；".join(notes)
        return payload

    def _fetch_detail_legacy(
        self,
        url: str,
        max_chars: int = DEFAULT_MAX_CHARS,
        as_of: str | None = None,
    ) -> dict[str, Any]:
        url = real_url(url)
        if not url:
            raise WebError("我只支持抓取 http:// 或 https:// 网页")
        try:
            max_chars = max(1000, min(int(max_chars), MAX_FETCH_CHARS))
        except (TypeError, ValueError):
            max_chars = DEFAULT_MAX_CHARS
        as_of_value = normalize_date(as_of) if as_of else ""
        errors: list[str] = []
        page: dict[str, Any] | None = None
        if not self._could_try(1.0):
            raise WebError("本轮时间预算不足，已停止抓取")

        if self._could_try(1.0):
            try:
                from .platforms import fetch_platform_url

                platform_page = fetch_platform_url(self, url)
            except Exception as exc:  # noqa: BLE001 - platform failure must fall back
                platform_page = None
                errors.append("platform: " + _short_error(exc, 120))
            if platform_page is not None:
                page = dict(platform_page)
                page.setdefault("url", url)
                page.setdefault("status", 200)

        if page is None and self._could_try(1.0):
            try:
                page = self._read_direct(url)
            except (requests.RequestException, WebError) as exc:
                errors.append("direct: " + _short_error(exc, 120))

        if page is None and self._could_try(1.0):
            mobile = _mobile_variant(url)
            if mobile and mobile != url:
                try:
                    page = self._read_direct(mobile)
                except (requests.RequestException, WebError) as exc:
                    errors.append("mobile: " + _short_error(exc, 120))

        if page is None and self._could_try(1.0):
            try:
                page = self._jina_page(url)
            except (requests.RequestException, WebError) as exc:
                errors.append("jina-reader: " + _short_error(exc, 120))

        if as_of_value and self._could_try(2.0):
            published = (
                str(page.get("published_at") or "")
                if page is not None
                else ""
            )
            need_archive = (
                page is None
                or not published
                or is_after(published, as_of_value) is True
            )
            if need_archive:
                snapshot = self._wayback_page(url, as_of_value, errors)
                if snapshot is not None:
                    if page is None:
                        page = snapshot
                    else:
                        snapshot_date = _snapshot_date(snapshot)
                        direct_after = (
                            is_after(published, as_of_value)
                            if published
                            else None
                        )
                        if (
                            direct_after is True
                            or not published
                            or (
                                snapshot_date
                                and is_after(snapshot_date, as_of_value) is False
                            )
                        ):
                            page = snapshot

        if page is None:
            if not self._could_try(0.5):
                errors.append("时间预算不足")
            detail = "; ".join(errors[-4:]) if errors else "未知错误"
            raise WebError(f"网页抓取失败: {detail}")

        content = str(page.get("content", "")).strip()
        title = str(page.get("title", "") or "")
        published = normalize_date(page.get("published_at")) or str(
            page.get("published_at", "") or ""
        )
        snapshot_date = _snapshot_date(page)
        observed = normalize_date(page.get("observed_at")) or str(
            page.get("observed_at", "") or ""
        )
        effective_date = snapshot_date or published or observed
        after_cutoff = (
            is_after(effective_date, as_of_value)
            if as_of_value and effective_date
            else None
        )
        truncated = len(content) > max_chars
        payload: dict[str, Any] = {
            "url": page.get("url", url),
            "source": page.get("source", "direct"),
            "status": page.get("status"),
            "content": content[:max_chars],
            "truncated": truncated,
        }
        if title:
            payload["title"] = title
        if published:
            payload["published_at"] = published
        if page.get("archive_snapshot"):
            payload["archive_snapshot"] = str(
                page["archive_snapshot"]
            )[:40]
        if page.get("archive_url"):
            payload["archive_url"] = str(page["archive_url"])
        if as_of_value:
            payload["as_of"] = as_of_value
            payload["after_cutoff"] = after_cutoff
        notes: list[str] = []
        if after_cutoff:
            notes.append(
                "页面日期晚于截止日，需结合历史快照或截止后增量判断"
            )
        if (
            as_of_value
            and not published
            and not page.get("archive_snapshot")
        ):
            notes.append(
                "抓到的是当前页面/接口数据，未验证是否对应截止日期；"
                "历史值需查存档或按当前值与截止后增量推导"
            )
        if errors and page.get("source") != "direct":
            notes.append(
                "直接抓取失败，已回退: " + "; ".join(errors[:2])
            )
        elif errors and as_of_value:
            notes.append(
                "部分抓取/快照源失败: " + "; ".join(errors[:2])
            )
        if notes:
            payload["note"] = "；".join(notes)
        return payload

    def fetch(
        self,
        url: str,
        max_chars: int = DEFAULT_MAX_CHARS,
        as_of: str | None = None,
    ) -> str:
        detail = self.fetch_detail(url, max_chars, as_of)
        payload = {
            "url": detail["url"],
            "source": detail["source"],
            "status": detail["status"],
            "content": detail["content"],
            "truncated": detail["truncated"],
        }
        for key in (
            "title",
            "published_at",
            "metrics",
            "metric_labels",
            "metric_units",
            "observed_at",
            "source_url",
            "observations",
            "final_url",
            "provider",
            "content_type",
            "latency_ms",
            "attempts",
            "as_of",
            "after_cutoff",
            "archive_snapshot",
            "archive_url",
            "note",
        ):
            if key in detail:
                payload[key] = detail[key]
        return json.dumps(payload, ensure_ascii=False)


def _env_timeout(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return max(5, min(int(raw), 120))
    except ValueError:
        return default


WEB_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "web_search",
            "description": (
                "搜索公开互联网，返回标题、链接和摘要。"
                "适合查询最新事实、新闻、价格、日期、政策、产品信息或任何不确定的问题。"
                "可用不同关键词多次搜索，交叉核对来源。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "搜索关键词或自然语言问题",
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "返回结果数量，1-10，默认 6",
                    },
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "web_fetch",
            "description": (
                "抓取指定网页的正文并转换为文本。"
                "用于打开搜索结果、核对原始来源或阅读全文；优先选择官方、权威或时效性高的页面。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "要抓取的 http/https 网页地址",
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "返回正文最大字符数，1000-20000，默认 12000",
                    },
                    "as_of": {
                        "type": "string",
                        "description": (
                            "可选，YYYY-MM-DD 截止日期；需要历史口径或快照时传入"
                        ),
                    },
                },
                "required": ["url"],
            },
        },
    },
]
