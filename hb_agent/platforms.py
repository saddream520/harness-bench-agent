from __future__ import annotations

import math
import re
from collections import deque
from datetime import datetime
from typing import Any
from urllib.parse import quote_plus, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .timeutil import extract_date_from_text, normalize_date, today_iso
from .webtools import WebClient, WebError, _clean_text, real_url

PLATFORM_ALIASES = {
    "zhihu": "zhihu",
    "知乎": "zhihu",
    "weibo": "weibo",
    "微博": "weibo",
    "weixin": "weixin",
    "wechat": "weixin",
    "微信": "weixin",
    "公众号": "weixin",
    "mp.weixin": "weixin",
    "bilibili": "bilibili",
    "b站": "bilibili",
    "哔哩哔哩": "bilibili",
    "douyin": "douyin",
    "抖音": "douyin",
    "xiaohongshu": "xiaohongshu",
    "小红书": "xiaohongshu",
    "toutiao": "toutiao",
    "头条": "toutiao",
    "official": "official",
    "官网": "official",
    "news": "news",
    "新闻": "news",
}
PLATFORM_KEYWORDS = {
    "zhihu": ("知乎", "zhihu.com"),
    "weibo": ("微博", "weibo.com", "weibo.cn"),
    "weixin": ("公众号", "微信公众号", "mp.weixin.qq.com"),
    "bilibili": ("b站", "bilibili", "哔哩哔哩"),
    "douyin": ("抖音", "douyin.com"),
    "xiaohongshu": ("小红书", "xiaohongshu.com"),
}
PLATFORM_SITE_QUERIES = {
    "zhihu": ("site:zhihu.com",),
    "weibo": ("site:weibo.com", "site:weibo.cn"),
    "weixin": ("site:mp.weixin.qq.com",),
    "bilibili": ("site:bilibili.com",),
    "douyin": ("site:douyin.com",),
    "xiaohongshu": ("site:xiaohongshu.com",),
}
PLATFORM_DOMAINS = {
    "zhihu": ("zhihu.com",),
    "weibo": ("weibo.com", "weibo.cn"),
    "weixin": ("mp.weixin.qq.com", "weixin.qq.com"),
    "bilibili": ("bilibili.com", "b23.tv"),
    "douyin": ("douyin.com",),
    "xiaohongshu": ("xiaohongshu.com", "xhslink.com"),
    "toutiao": ("toutiao.com",),
}
NATIVE_PLATFORMS = {"zhihu", "weibo", "weixin", "bilibili"}
_BVID_RE = re.compile(r"BV[0-9A-Za-z]{10}")
_MOBILE_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
        "Mobile/15E148 Safari/604.1"
    ),
    "Accept": "application/json,text/plain,*/*",
    "Referer": "https://m.weibo.cn/",
}


def normalize_platforms(
    platforms: list[str] | tuple[str, ...] | None,
    query: str = "",
) -> list[str]:
    result: list[str] = []
    for raw in platforms or []:
        key = str(raw).strip()
        mapped = PLATFORM_ALIASES.get(key.lower(), PLATFORM_ALIASES.get(key, key.lower()))
        if mapped in PLATFORM_DOMAINS and mapped not in result:
            result.append(mapped)
    lower_query = (query or "").lower()
    for platform, words in PLATFORM_KEYWORDS.items():
        if any(word.lower() in lower_query for word in words) and platform not in result:
            result.append(platform)
    return result


def _timestamp_date(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if re.fullmatch(r"\d{13}", text):
        try:
            return datetime.fromtimestamp(int(text) / 1000).date().isoformat()
        except (OverflowError, OSError, ValueError):
            return ""
    if re.fullmatch(r"\d{10}", text):
        return normalize_date(text)
    return normalize_date(text) or extract_date_from_text(text)


def _parse_weibo_date(value: Any) -> str:
    text = _clean_text(value)
    if not text:
        return ""
    date = normalize_date(text) or extract_date_from_text(text)
    if date:
        return date
    try:
        return datetime.strptime(text, "%a %b %d %H:%M:%S %z %Y").date().isoformat()
    except ValueError:
        return ""


def _request_json(
    client: WebClient,
    method: str,
    url: str,
    *,
    name: str,
    **kwargs: Any,
) -> Any:
    try:
        response = client._request(method, url, **kwargs)
    except requests.RequestException as exc:
        raise WebError(f"{name}网络错误: {type(exc).__name__}") from exc
    try:
        if response.status_code >= 400:
            body = _clean_text(response.text[:180])
            raise WebError(f"{name} HTTP {response.status_code}: {body}")
        try:
            return response.json()
        except ValueError as exc:
            raise WebError(f"{name}返回非 JSON") from exc
    finally:
        response.close()


def _row(
    title: str,
    url: str,
    snippet: str,
    source: str,
    published_at: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, str]:
    row = {
        "title": _clean_text(title)[:400],
        "url": real_url(url),
        "snippet": _clean_text(snippet)[:700],
        "source": source,
    }
    if published_at:
        row["published_at"] = published_at
    if extra:
        for key, value in extra.items():
            if value:
                row[key] = str(value)
    return row


def _numeric_value(value: Any) -> int | float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = value
    elif isinstance(value, str):
        text = value.strip().replace(",", "")
        if not text:
            return None
        try:
            number = int(text) if re.fullmatch(r"[-+]?\d+", text) else float(text)
        except ValueError:
            return None
    else:
        return None
    if isinstance(number, float) and not math.isfinite(number):
        return None
    return number


def _metrics(
    data: dict[str, Any], fields: tuple[tuple[str, str], ...]
) -> tuple[dict[str, int | float], dict[str, str]]:
    metrics: dict[str, int | float] = {}
    labels: dict[str, str] = {}
    for key, label in fields:
        value = _numeric_value(data.get(key))
        if value is None:
            continue
        metrics[key] = value
        labels[key] = label
    return metrics, labels


def _zhihu_row(kind: str, obj: dict[str, Any], question: dict[str, Any] | None = None) -> dict[str, str]:
    question = question or {}
    title = _clean_text(
        obj.get("title")
        or question.get("title")
        or obj.get("name")
        or ""
    )
    excerpt = _clean_text(
        obj.get("excerpt")
        or obj.get("content")
        or obj.get("description")
        or obj.get("highlight")
        or ""
    )
    url = str(obj.get("url") or question.get("url") or "")
    question_id = question.get("id") or (
        obj.get("question_id") if kind == "answer" else None
    )
    answer_id = obj.get("id") if kind == "answer" else None
    if kind == "people":
        match = re.search(r"/(?:people|members)/([^/?#]+)", url)
        token = match.group(1) if match else str(
            obj.get("url_token") or obj.get("id") or ""
        )
        url = f"https://www.zhihu.com/people/{token}" if token else ""
    if urlparse(url).hostname == "api.zhihu.com":
        if question_id:
            url = f"https://www.zhihu.com/question/{question_id}"
            if answer_id:
                url += f"/answer/{answer_id}"
        else:
            match = re.search(r"/(?:questions?|answers?)/(\d+)", url)
            if match:
                url = f"https://www.zhihu.com/question/{match.group(1)}"
    if not url:
        if kind in {"question", "answer"} and question_id:
            url = f"https://www.zhihu.com/question/{question_id}"
            if kind == "answer" and answer_id:
                url += f"/answer/{answer_id}"
        elif kind == "article" and obj.get("id"):
            url = f"https://zhuanlan.zhihu.com/p/{obj['id']}"
    author = obj.get("author") if isinstance(obj.get("author"), dict) else {}
    author_name = _clean_text(author.get("name") or "")
    if author_name:
        excerpt = f"{excerpt}（作者：{author_name}）" if excerpt else f"作者：{author_name}"
    published = _timestamp_date(
        obj.get("created_time")
        or obj.get("created")
        or obj.get("updated_time")
        or question.get("created_time")
    )
    if not title:
        title = excerpt[:120]
    if not title or not url:
        return {}
    return _row(title, url, excerpt, "zhihu-api", published)


def parse_zhihu_payload(data: Any) -> list[dict[str, str]]:
    if not isinstance(data, (dict, list)):
        return []
    items: list[Any] = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        body = data.get("data")
        if isinstance(body, list):
            items = body
        elif isinstance(body, dict) and isinstance(body.get("data"), list):
            items = body["data"]
        elif isinstance(data.get("items"), list):
            items = data["items"]
    results: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(row: dict[str, str]) -> None:
        if row and row.get("url") and row["url"] not in seen:
            seen.add(row["url"])
            results.append(row)

    for item in items:
        if not isinstance(item, dict):
            continue
        candidates = [item]
        obj = item.get("object")
        if isinstance(obj, dict):
            candidates.append(obj)
        for candidate in candidates:
            kind = str(
                candidate.get("type") or item.get("type") or ""
            ).lower()
            if kind in {"user", "topic"}:
                continue
            row = _zhihu_row(
                kind,
                candidate,
                candidate.get("question")
                if isinstance(candidate.get("question"), dict)
                else None,
            )
            add(row)
    if not results:
        stack: list[Any] = [data]
        while stack:
            current = stack.pop()
            if isinstance(current, dict):
                obj = current.get("object")
                if isinstance(obj, dict):
                    add(
                        _zhihu_row(
                            str(obj.get("type") or "").lower(),
                            obj,
                            obj.get("question")
                            if isinstance(obj.get("question"), dict)
                            else None,
                        )
                    )
                stack.extend(current.values())
            elif isinstance(current, list):
                stack.extend(current)
    return results


def search_zhihu(
    client: WebClient, query: str, max_results: int = 10
) -> list[dict[str, str]]:
    data = _request_json(
        client,
        "GET",
        client.zhihu_search_url,
        name="知乎",
        params={
            "t": "general",
            "q": query,
            "correction": 1,
            "offset": 0,
            "limit": max_results,
            "lc_idx": 0,
            "show_all_topics": 0,
        },
        headers={
            "Referer": "https://www.zhihu.com/search?type=content",
            "Accept": "application/json, text/plain, */*",
        },
        timeout=client.search_timeout,
    )
    rows = parse_zhihu_payload(data)
    if not rows:
        raise WebError("知乎 API 无结果或需要登录")
    return rows[:max_results]


def parse_zhihu_people_payload(
    data: Any, limit: int = 5
) -> list[dict[str, Any]]:
    """Extract public Zhihu profile candidates from a search payload."""
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    queue: deque[Any] = deque([data])
    while queue and len(results) < limit:
        current = queue.popleft()
        if isinstance(current, list):
            queue.extend(current)
            continue
        if not isinstance(current, dict):
            continue
        obj = current.get("object")
        candidate = obj if isinstance(obj, dict) else current
        kind = str(
            candidate.get("type")
            or candidate.get("user_type")
            or current.get("type")
            or ""
        ).lower()
        url = str(candidate.get("url") or current.get("url") or "")
        match = re.search(
            r"zhihu\.com/(?:people|org|members)/([^/?#]+)", url
        )
        token = str(
            candidate.get("url_token")
            or candidate.get("id")
            or (match.group(1) if match else "")
        ).strip()
        is_profile = kind in {"people", "user", "org"} or bool(match) or (
            bool(candidate.get("url_token")) and bool(candidate.get("name"))
        )
        name = _clean_text(candidate.get("name") or candidate.get("title") or "")
        if is_profile and token and name and token not in seen:
            seen.add(token)
            is_org = kind == "org" or "/org/" in url
            canonical = (
                f"https://www.zhihu.com/org/{token}"
                if is_org
                else f"https://www.zhihu.com/people/{token}"
            )
            description = _clean_text(
                candidate.get("headline")
                or candidate.get("description")
                or candidate.get("excerpt")
                or ""
            )
            row: dict[str, Any] = {
                "id": token,
                "name": name,
                "url": canonical,
            }
            if description:
                row["description"] = description[:400]
            verified = candidate.get("is_verified", candidate.get("verified"))
            if isinstance(verified, bool):
                row["verified"] = verified
            results.append(row)
        for value in current.values():
            if isinstance(value, (dict, list)):
                queue.append(value)
    return results[:limit]


def find_zhihu_candidates(
    client: WebClient, query: str, limit: int = 5
) -> list[dict[str, Any]]:
    """Locate public Zhihu profiles without bypassing login or captcha.

    The native people-search endpoint is tried first.  When it is blocked or
    returns nothing, the adapter uses the existing public search pipeline with
    a site-restricted query and only accepts canonical profile URLs.
    """
    query_text = _clean_text(query)
    if not query_text:
        raise WebError("知乎 find 需要非空 query")
    try:
        limit_value = max(1, min(int(limit), 10))
    except (TypeError, ValueError):
        limit_value = 5
    errors: list[str] = []
    native_succeeded = False
    try:
        data = _request_json(
            client,
            "GET",
            client.zhihu_search_url,
            name="知乎搜索",
            params={
                "t": "people",
                "q": query_text,
                "correction": 1,
                "offset": 0,
                "limit": min(10, max(5, limit_value * 2)),
                "lc_idx": 0,
                "show_all_topics": 0,
            },
            headers={
                "Referer": (
                    "https://www.zhihu.com/search?type=people&q="
                    + quote_plus(query_text)
                ),
                "Accept": "application/json, text/plain, */*",
            },
            timeout=client.search_timeout,
        )
        native_succeeded = True
        native = parse_zhihu_people_payload(data, limit_value)
        if native:
            return native
    except WebError as exc:
        errors.append(str(exc))

    search_succeeded = False
    try:
        detail = client.search_detailed(
            f"site:zhihu.com/people {query_text}",
            max_results=min(10, max(5, limit_value * 2)),
        )
        search_succeeded = True
    except Exception as exc:  # noqa: BLE001 - map search failures to WebError
        errors.append(f"{type(exc).__name__}: {exc}")
        detail = {}
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    rows = detail.get("results") if isinstance(detail, dict) else None
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        raw_url = real_url(row.get("url"))
        if not raw_url:
            continue
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if not (host == "zhihu.com" or host.endswith(".zhihu.com")):
            continue
        parts = [part for part in parsed.path.split("/") if part]
        if len(parts) < 2 or parts[0] not in {"people", "org"}:
            continue
        token = parts[1]
        if token in seen:
            continue
        seen.add(token)
        title = _clean_text(row.get("title") or "")
        for suffix in (" - 知乎", "—知乎", " | 知乎"):
            if title.endswith(suffix):
                title = title[: -len(suffix)].strip()
        candidates.append(
            {
                "id": token,
                "name": title or token,
                "url": f"https://www.zhihu.com/{parts[0]}/{token}",
                "description": _clean_text(row.get("snippet") or "")[:400],
            }
        )
        if len(candidates) >= limit_value:
            break
    if candidates:
        return candidates
    if native_succeeded or search_succeeded:
        return []
    if errors:
        raise WebError("知乎 find 未取得候选: " + "；".join(errors[:2]))
    return []


def _strip_name_suffix(title: str, suffixes: tuple[str, ...]) -> str:
    text = _clean_text(title)
    for suffix in suffixes:
        if text.endswith(suffix):
            text = text[: -len(suffix)].strip()
            break
    return text


def _host_matches(host: str, domains: tuple[str, ...]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _public_search_candidates(
    client: WebClient,
    query_text: str,
    limit_value: int,
    site_query: str,
    label: str,
    builder: Any,
) -> list[dict[str, Any]]:
    """Use the regular public-search providers for a site-restricted fallback."""
    try:
        detail = client.search_detailed(
            f"{site_query} {query_text}",
            max_results=min(10, max(5, limit_value * 2)),
        )
    except Exception as exc:  # noqa: BLE001 - providers raise several error types
        raise WebError(
            f"{label} find 检索失败: {type(exc).__name__}: {exc}"
        ) from None
    rows = detail.get("results") if isinstance(detail, dict) else None
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        candidate = builder(row)
        if not isinstance(candidate, dict):
            continue
        url = real_url(candidate.get("url"))
        if not url or url in seen:
            continue
        seen.add(url)
        candidate["url"] = url
        candidates.append(candidate)
        if len(candidates) >= limit_value:
            break
    return candidates


def find_weibo_candidates(
    client: WebClient, query: str, limit: int = 5
) -> list[dict[str, Any]]:
    """Find public Weibo user profiles through the mobile search API or search."""
    query_text = _clean_text(query)
    if not query_text:
        raise WebError("微博 find 需要非空 query")
    try:
        limit_value = max(1, min(int(limit), 10))
    except (TypeError, ValueError):
        limit_value = 5
    errors: list[str] = []
    native_succeeded = False
    try:
        data = _request_json(
            client,
            "GET",
            client.weibo_api_url,
            name="微博用户搜索",
            params={
                "containerid": f"100103type=3&q={query_text}",
                "page_type": "searchall",
            },
            headers=_MOBILE_HEADERS,
            timeout=client.search_timeout,
        )
        native_succeeded = True
        rows = parse_weibo_user_payload(data, limit_value)
        if rows:
            return [
                {
                    "id": row["id"],
                    "name": row["name"],
                    "url": row["url"],
                    "kind": "user",
                    **(
                        {"description": row["description"]}
                        if row.get("description")
                        else {}
                    ),
                    **(
                        {"verified": row["verified"]}
                        if isinstance(row.get("verified"), bool)
                        else {}
                    ),
                }
                for row in rows
            ]
    except WebError as exc:
        errors.append(str(exc))

    def build(row: dict[str, Any]) -> dict[str, Any] | None:
        raw_url = real_url(row.get("url"))
        if not raw_url:
            return None
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if not _host_matches(host, ("weibo.com", "weibo.cn")):
            return None
        match = re.search(r"/u/(\d+)", parsed.path)
        if not match:
            return None
        title = _strip_name_suffix(
            row.get("title") or "",
            ("的微博_微博", "_微博", " - 微博", "—微博", " | 微博"),
        )
        return {
            "id": match.group(1),
            "name": title or match.group(1),
            "url": f"https://weibo.com/u/{match.group(1)}",
            "description": _clean_text(row.get("snippet") or "")[:400],
            "kind": "user",
        }

    search_succeeded = False
    try:
        candidates = _public_search_candidates(
            client,
            query_text,
            limit_value,
            "site:weibo.com/u",
            "微博",
            build,
        )
        search_succeeded = True
        if candidates:
            return candidates
    except WebError as exc:
        errors.append(str(exc))
    if native_succeeded or search_succeeded:
        return []
    if errors:
        raise WebError("微博 find 未取得候选: " + "；".join(errors[:2]))
    return []


def parse_weibo_user_payload(
    data: Any, limit: int = 5
) -> list[dict[str, Any]]:
    """Extract public user objects from a Weibo mobile search payload."""
    if not isinstance(data, dict) or data.get("ok") != 1:
        return []
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    stack: list[Any] = [data.get("data")]
    while stack and len(results) < limit:
        current = stack.pop()
        if isinstance(current, dict):
            name = _clean_text(current.get("screen_name") or "")
            uid = str(
                current.get("id")
                or current.get("idstr")
                or current.get("uid")
                or ""
            )
            if name and uid and uid not in seen:
                seen.add(uid)
                row: dict[str, Any] = {
                    "id": uid,
                    "name": name,
                    "url": f"https://m.weibo.cn/u/{uid}",
                }
                description = _clean_text(
                    current.get("description")
                    or current.get("desc")
                    or current.get("desc1")
                    or ""
                )
                if description:
                    row["description"] = description[:400]
                verified = current.get("verified")
                if isinstance(verified, bool):
                    row["verified"] = verified
                results.append(row)
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return results[:limit]


def find_bilibili_candidates(
    client: WebClient, query: str, limit: int = 5
) -> list[dict[str, Any]]:
    """Find public Bilibili videos with native search and a site-search fallback."""
    query_text = _clean_text(query)
    if not query_text:
        raise WebError("Bilibili find 需要非空 query")
    try:
        limit_value = max(1, min(int(limit), 10))
    except (TypeError, ValueError):
        limit_value = 5
    errors: list[str] = []
    native_succeeded = False
    try:
        rows = search_bilibili(client, query_text, limit_value)
        native_succeeded = True
        candidates: list[dict[str, Any]] = []
        for row in rows:
            url = real_url(row.get("url"))
            match = _BVID_RE.search(url or "")
            if not match:
                continue
            candidates.append(
                {
                    "id": match.group(0),
                    "name": _clean_text(row.get("title") or "") or match.group(0),
                    "url": f"https://www.bilibili.com/video/{match.group(0)}",
                    "description": _clean_text(row.get("snippet") or "")[:400],
                    "kind": "video",
                }
            )
        if candidates:
            return candidates[:limit_value]
    except WebError as exc:
        errors.append(str(exc))

    def build(row: dict[str, Any]) -> dict[str, Any] | None:
        raw_url = real_url(row.get("url"))
        if not raw_url:
            return None
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if not _host_matches(host, ("bilibili.com",)):
            return None
        match = _BVID_RE.search(raw_url)
        if not match:
            return None
        title = _strip_name_suffix(
            row.get("title") or "",
            (" - 哔哩哔哩", "_哔哩哔哩", " - bilibili", "_bilibili"),
        )
        return {
            "id": match.group(0),
            "name": title or match.group(0),
            "url": f"https://www.bilibili.com/video/{match.group(0)}",
            "description": _clean_text(row.get("snippet") or "")[:400],
            "kind": "video",
        }

    search_succeeded = False
    try:
        candidates = _public_search_candidates(
            client,
            query_text,
            limit_value,
            "site:bilibili.com/video",
            "Bilibili",
            build,
        )
        search_succeeded = True
        if candidates:
            return candidates
    except WebError as exc:
        errors.append(str(exc))
    if native_succeeded or search_succeeded:
        return []
    if errors:
        raise WebError("Bilibili find 未取得候选: " + "；".join(errors[:2]))
    return []


def find_weixin_candidates(
    client: WebClient, query: str, limit: int = 5
) -> list[dict[str, Any]]:
    """Find public WeChat articles via Sogou or general public search."""
    query_text = _clean_text(query)
    if not query_text:
        raise WebError("微信 find 需要非空 query")
    try:
        limit_value = max(1, min(int(limit), 10))
    except (TypeError, ValueError):
        limit_value = 5
    errors: list[str] = []
    try:
        rows = search_weixin(client, query_text, limit_value)
        candidates: list[dict[str, Any]] = []
        for row in rows:
            url = real_url(row.get("url"))
            if not url:
                continue
            candidates.append(
                {
                    "id": "",
                    "name": _clean_text(row.get("title") or "") or "微信文章",
                    "url": url,
                    "description": _clean_text(row.get("snippet") or "")[:400],
                    "kind": "article",
                }
            )
        if candidates:
            return candidates[:limit_value]
    except WebError as exc:
        errors.append(str(exc))

    def build(row: dict[str, Any]) -> dict[str, Any] | None:
        raw_url = real_url(row.get("url"))
        if not raw_url:
            return None
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if not _host_matches(host, ("mp.weixin.qq.com", "weixin.qq.com")):
            return None
        if not parsed.path.startswith("/s"):
            return None
        title = _strip_name_suffix(
            row.get("title") or "",
            (" - 微信公众平台", " - 微信", "_微信"),
        )
        return {
            "id": "",
            "name": title or "微信文章",
            "url": raw_url,
            "description": _clean_text(row.get("snippet") or "")[:400],
            "kind": "article",
        }

    search_succeeded = False
    try:
        candidates = _public_search_candidates(
            client,
            query_text,
            limit_value,
            "site:mp.weixin.qq.com",
            "微信",
            build,
        )
        search_succeeded = True
        if candidates:
            return candidates
    except WebError as exc:
        errors.append(str(exc))
    if search_succeeded:
        return []
    if errors:
        raise WebError("微信 find 未取得候选: " + "；".join(errors[:2]))
    return []


def _find_public_site_candidates(
    client: WebClient,
    query: str,
    limit: int,
    *,
    platform: str,
    site_query: str,
    domains: tuple[str, ...],
    builder: Any,
) -> list[dict[str, Any]]:
    query_text = _clean_text(query)
    if not query_text:
        raise WebError(f"{platform} find 需要非空 query")
    try:
        limit_value = max(1, min(int(limit), 10))
    except (TypeError, ValueError):
        limit_value = 5
    try:
        return _public_search_candidates(
            client,
            query_text,
            limit_value,
            site_query,
            platform,
            lambda row: _site_candidate(row, domains, builder),
        )
    except WebError as exc:
        raise WebError(f"{platform} find 未取得候选: {exc}") from None


def _site_candidate(
    row: dict[str, Any],
    domains: tuple[str, ...],
    builder: Any,
) -> dict[str, Any] | None:
    raw_url = real_url(row.get("url"))
    if not raw_url:
        return None
    parsed = urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    if not _host_matches(host, domains):
        return None
    return builder(row, parsed, raw_url)


def find_douyin_candidates(
    client: WebClient, query: str, limit: int = 5
) -> list[dict[str, Any]]:
    def build(
        row: dict[str, Any], parsed: Any, raw_url: str
    ) -> dict[str, Any] | None:
        kind = ""
        ident = ""
        for pattern, candidate_kind in (
            (r"/video/(\d+)", "video"),
            (r"/note/(\d+)", "note"),
            (r"/user/([^/?#]+)", "user"),
        ):
            match = re.search(pattern, parsed.path)
            if match:
                ident = match.group(1)
                kind = candidate_kind
                break
        if not kind:
            return None
        title = _strip_name_suffix(
            row.get("title") or "",
            (" - 抖音", "_抖音", " - 抖音短视频"),
        )
        return {
            "id": ident,
            "name": title or ident,
            "url": raw_url,
            "description": _clean_text(row.get("snippet") or "")[:400],
            "kind": kind,
        }

    return _find_public_site_candidates(
        client,
        query,
        limit,
        platform="抖音",
        site_query="site:douyin.com",
        domains=("douyin.com",),
        builder=build,
    )


def find_xiaohongshu_candidates(
    client: WebClient, query: str, limit: int = 5
) -> list[dict[str, Any]]:
    def build(
        row: dict[str, Any], parsed: Any, raw_url: str
    ) -> dict[str, Any] | None:
        kind = ""
        ident = ""
        for pattern, candidate_kind in (
            (r"/(?:explore|discovery/item)/([^/?#]+)", "note"),
            (r"/user/profile/([^/?#]+)", "user"),
        ):
            match = re.search(pattern, parsed.path)
            if match:
                ident = match.group(1)
                kind = candidate_kind
                break
        if not kind:
            return None
        title = _strip_name_suffix(
            row.get("title") or "",
            (" - 小红书", "_小红书", " - 小红书网页版"),
        )
        return {
            "id": ident,
            "name": title or ident,
            "url": raw_url,
            "description": _clean_text(row.get("snippet") or "")[:400],
            "kind": kind,
        }

    return _find_public_site_candidates(
        client,
        query,
        limit,
        platform="小红书",
        site_query="site:xiaohongshu.com",
        domains=("xiaohongshu.com",),
        builder=build,
    )


def find_toutiao_candidates(
    client: WebClient, query: str, limit: int = 5
) -> list[dict[str, Any]]:
    def build(
        row: dict[str, Any], parsed: Any, raw_url: str
    ) -> dict[str, Any] | None:
        parts = [part for part in parsed.path.split("/") if part]
        if not parts:
            return None
        kind = "video" if "video" in parts else "article"
        ident = parts[-1]
        title = _strip_name_suffix(
            row.get("title") or "",
            (" - 今日头条", "_今日头条", " - 头条"),
        )
        return {
            "id": ident,
            "name": title or ident,
            "url": raw_url,
            "description": _clean_text(row.get("snippet") or "")[:400],
            "kind": kind,
        }

    return _find_public_site_candidates(
        client,
        query,
        limit,
        platform="头条",
        site_query="site:toutiao.com",
        domains=("toutiao.com",),
        builder=build,
    )


def find_platform_candidates(
    client: WebClient, platform: str, query: str, limit: int = 5
) -> list[dict[str, Any]]:
    key = PLATFORM_ALIASES.get(
        str(platform or "").lower(),
        PLATFORM_ALIASES.get(str(platform or ""), str(platform or "")),
    )
    finders = {
        "zhihu": find_zhihu_candidates,
        "weibo": find_weibo_candidates,
        "bilibili": find_bilibili_candidates,
        "weixin": find_weixin_candidates,
        "douyin": find_douyin_candidates,
        "xiaohongshu": find_xiaohongshu_candidates,
        "toutiao": find_toutiao_candidates,
    }
    finder = finders.get(key)
    if finder is None:
        raise WebError(f"平台 {platform} 暂无 find 适配器")
    return finder(client, query, limit)


def _weibo_mblog_row(mblog: dict[str, Any]) -> dict[str, str]:
    text = _clean_text(mblog.get("text") or mblog.get("longText") or "")
    user = mblog.get("user") if isinstance(mblog.get("user"), dict) else {}
    user_name = _clean_text(user.get("screen_name") or "")
    ident = str(mblog.get("id") or mblog.get("mid") or mblog.get("idstr") or "")
    created = _parse_weibo_date(mblog.get("created_at"))
    if not ident:
        return {}
    url = f"https://m.weibo.cn/detail/{ident}"
    stats = []
    for key, label in (
        ("reposts_count", "转发"),
        ("comments_count", "评论"),
        ("attitudes_count", "赞"),
    ):
        if mblog.get(key) is not None:
            stats.append(f"{label} {mblog.get(key)}")
    title = f"{user_name}：{text[:90]}" if user_name else text[:120]
    snippet = "；".join([item for item in [text, "，".join(stats)] if item])
    if not title:
        title = "微博内容"
    return _row(title, url, snippet, "weibo-api", created)


def parse_weibo_payload(data: Any) -> list[dict[str, str]]:
    if not isinstance(data, dict) or data.get("ok") != 1:
        return []
    body = data.get("data")
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    stack: list[Any] = [body]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            mblog = current.get("mblog")
            if isinstance(mblog, dict):
                row = _weibo_mblog_row(mblog)
                if row and row["url"] not in seen:
                    seen.add(row["url"])
                    results.append(row)
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return results


def search_weibo(
    client: WebClient, query: str, max_results: int = 10
) -> list[dict[str, str]]:
    data = _request_json(
        client,
        "GET",
        client.weibo_api_url,
        name="微博",
        params={
            "containerid": f"100103type=1&q={query}",
            "page_type": "searchall",
        },
        headers=_MOBILE_HEADERS,
        timeout=client.search_timeout,
    )
    if isinstance(data, dict) and data.get("ok") != 1:
        hint = _clean_text(data.get("msg") or data.get("url") or "")
        raise WebError(f"微博 API 需要登录或被限制: {hint[:120]}")
    rows = parse_weibo_payload(data)
    if not rows:
        raise WebError("微博 API 无结果")
    return rows[:max_results]


def parse_sogou_weixin(html: str, base_url: str = "") -> list[dict[str, str]]:
    soup = BeautifulSoup(html or "", "lxml")
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in soup.select("ul.news-list li"):
        link = item.select_one("h3 a")
        if link is None:
            continue
        title = _clean_text(link.get_text(" ", strip=True))
        url = real_url(link.get("href"), base_url)
        if not title or not url or url in seen:
            continue
        summary = item.select_one(".txt-info") or item.select_one(".txt-box p")
        snippet = (
            _clean_text(summary.get_text(" ", strip=True))
            if summary is not None
            else ""
        )
        date_node = item.select_one("span.s2") or item.select_one(".s2")
        date = _clean_text(date_node.get_text(" ", strip=True)) if date_node else ""
        published = extract_date_from_text(date) or extract_date_from_text(snippet)
        seen.add(url)
        results.append(
            _row(title, url, snippet, "weixin-sogou", published)
        )
    return results


def search_weixin(
    client: WebClient, query: str, max_results: int = 10
) -> list[dict[str, str]]:
    try:
        response = client._request(
            "GET",
            client.weixin_search_url,
            params={
                "type": 2,
                "query": query,
                "ie": "utf8",
                "page": 1,
            },
            headers={
                "Referer": "https://weixin.sogou.com/",
                "Accept": "text/html,application/xhtml+xml,*/*",
            },
            timeout=client.search_timeout,
        )
    except requests.RequestException as exc:
        raise WebError(f"搜狗微信网络错误: {type(exc).__name__}") from exc
    try:
        if response.status_code >= 400:
            raise WebError(f"搜狗微信 HTTP {response.status_code}")
        html = response.text
    finally:
        response.close()
    if not html or len(html) < 500 or "请输入验证码" in html:
        raise WebError("搜狗微信无结果或触发验证码")
    rows = parse_sogou_weixin(html, client.weixin_search_url)
    if not rows:
        raise WebError("搜狗微信无结果")
    return rows[:max_results]


def parse_bilibili_search(data: Any) -> list[dict[str, str]]:
    if not isinstance(data, dict) or data.get("code") != 0:
        return []
    body = data.get("data")
    if not isinstance(body, dict) or not isinstance(body.get("result"), list):
        return []
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in body["result"]:
        if not isinstance(item, dict):
            continue
        title = _clean_text(item.get("title") or "")
        bvid = str(item.get("bvid") or "")
        url = real_url(
            item.get("arcurl")
            or (f"https://www.bilibili.com/video/{bvid}" if bvid else "")
        )
        if not title or not url or url in seen:
            continue
        parts: list[str] = []
        if item.get("author"):
            parts.append(f"UP主：{_clean_text(item.get('author'))}")
        if item.get("play") is not None:
            parts.append(f"播放：{item.get('play')}")
        if item.get("like") is not None:
            parts.append(f"点赞：{item.get('like')}")
        if item.get("duration"):
            parts.append(f"时长：{_clean_text(item.get('duration'))}")
        description = _clean_text(item.get("description") or "")
        if description:
            parts.append(description)
        if item.get("tag"):
            parts.append("标签：" + _clean_text(item.get("tag")))
        published = _timestamp_date(item.get("pubdate"))
        seen.add(url)
        results.append(
            _row(
                title,
                url,
                "；".join(parts),
                "bilibili-api",
                published,
            )
        )
    return results


def search_bilibili(
    client: WebClient, query: str, max_results: int = 10
) -> list[dict[str, str]]:
    data = _request_json(
        client,
        "GET",
        client.bilibili_search_url,
        name="Bilibili",
        params={
            "search_type": "video",
            "keyword": query,
            "page": 1,
            "page_size": max_results,
        },
        headers={
            "Referer": "https://search.bilibili.com/",
            "Accept": "application/json, text/plain, */*",
        },
        timeout=client.search_timeout,
    )
    if isinstance(data, dict) and data.get("code") not in (0, None):
        raise WebError(
            f"Bilibili API 错误: {_clean_text(data.get('message') or '')}"
        )
    rows = parse_bilibili_search(data)
    if not rows:
        raise WebError("Bilibili API 无结果")
    return rows[:max_results]


def format_bilibili_view(
    data: Any, url: str = ""
) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("code") != 0:
        raise WebError("Bilibili 视频详情 API 无结果")
    body = data.get("data")
    if not isinstance(body, dict):
        raise WebError("Bilibili 视频详情 API 无结果")
    title = _clean_text(body.get("title") or "") or "Bilibili 视频"
    bvid = str(body.get("bvid") or "")
    canonical = f"https://www.bilibili.com/video/{bvid}" if bvid else url
    owner = body.get("owner") if isinstance(body.get("owner"), dict) else {}
    stat = body.get("stat") if isinstance(body.get("stat"), dict) else {}
    published = _timestamp_date(body.get("pubdate"))
    lines = [f"# {title}", f"URL: {canonical}"]
    if owner.get("name"):
        lines.append(
            f"UP主: {_clean_text(owner.get('name'))}（mid: {owner.get('mid', '')}）"
        )
    if published:
        lines.append(f"发布时间: {published}")
    if body.get("duration") is not None:
        lines.append(f"时长: {body.get('duration')} 秒")
    stat_names = (
        ("view", "播放"),
        ("danmaku", "弹幕"),
        ("reply", "评论"),
        ("favorite", "收藏"),
        ("coin", "投币"),
        ("share", "分享"),
        ("like", "点赞"),
    )
    stat_units = {
        "view": "次",
        "danmaku": "条",
        "reply": "条",
        "favorite": "个",
        "coin": "个",
        "share": "次",
        "like": "个",
    }
    stats = [
        f"{label}: {stat[key]} {stat_units.get(key, '个')}"
        for key, label in stat_names
        if stat.get(key) is not None
    ]
    if stats:
        lines.append("数据: " + "；".join(stats))
    if body.get("tname"):
        lines.append(f"分区: {_clean_text(body.get('tname'))}")
    if body.get("desc"):
        lines.append("简介:\n" + _clean_text(body.get("desc")))
    metrics, metric_labels = _metrics(stat, stat_names)
    page = {
        "url": canonical,
        "status": 200,
        "title": title,
        "published_at": published,
        "content": "\n".join(lines),
        "content_type": "text/plain",
        "source": "bilibili-api",
        "observed_at": today_iso(),
    }
    if metrics:
        page["metrics"] = metrics
        page["metric_labels"] = metric_labels
        page["metric_units"] = {
            key: stat_units.get(key, "个") for key in metrics
        }
    return page


def _fetch_bilibili_view(
    client: WebClient, bvid: str, url: str
) -> dict[str, Any]:
    data = _request_json(
        client,
        "GET",
        client.bilibili_view_url,
        name="Bilibili",
        params={"bvid": bvid},
        headers={
            "Referer": "https://www.bilibili.com/",
            "Accept": "application/json, text/plain, */*",
        },
        timeout=client.search_timeout,
    )
    return format_bilibili_view(data, url)


def format_zhihu_entity(
    data: Any, url: str = ""
) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise WebError("知乎 API 返回格式异常")
    title = _clean_text(
        data.get("title")
        or (data.get("question") or {}).get("title")
        or ""
    )
    body = _clean_text(data.get("content") or data.get("excerpt") or "")
    author = data.get("author") if isinstance(data.get("author"), dict) else {}
    published = _timestamp_date(
        data.get("created_time") or data.get("created") or data.get("updated_time")
    )
    if not title and not body:
        raise WebError("知乎 API 无正文")
    lines = []
    if title:
        lines.append(f"# {title}")
    if url:
        lines.append(f"URL: {url}")
    if author.get("name"):
        lines.append(f"作者: {_clean_text(author.get('name'))}")
    if published:
        lines.append(f"发布时间: {published}")
    if body:
        lines.append("")
        lines.append(body)
    return {
        "url": url,
        "status": 200,
        "title": title,
        "published_at": published,
        "content": "\n".join(lines),
        "content_type": "text/plain",
        "source": "zhihu-api",
    }


def format_zhihu_member(
    data: Any, url: str = ""
) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise WebError("知乎成员 API 返回格式异常")
    body = data.get("data") if isinstance(data.get("data"), dict) else data
    name = _clean_text(body.get("name") or "")
    token = str(body.get("url_token") or body.get("id") or "")
    if not name and not token:
        raise WebError("知乎成员 API 无资料")
    canonical = (
        f"https://www.zhihu.com/people/{token}" if token else url
    )
    lines = [f"# 知乎用户：{name or token}", f"URL: {canonical}"]
    fields: list[tuple[str, str]] = [
        ("回答数", "answer_count"),
        ("提问数", "question_count"),
        ("文章数", "articles_count"),
        ("关注者数", "follower_count"),
        ("关注者数", "followers_count"),
        ("关注数", "following_count"),
        ("获赞数", "voteup_count"),
        ("感谢数", "thanks_count"),
        ("收藏数", "favlists_count"),
    ]
    units = {
        "answer_count": "个",
        "question_count": "个",
        "articles_count": "篇",
        "follower_count": "人",
        "followers_count": "人",
        "following_count": "个",
        "voteup_count": "个",
        "thanks_count": "个",
        "favlists_count": "个",
    }
    seen_labels: set[str] = set()
    for label, key in fields:
        if label in seen_labels or body.get(key) is None:
            continue
        seen_labels.add(label)
        lines.append(f"{label}: {body.get(key)} {units.get(key, '个')}")
    headline = _clean_text(body.get("headline") or "")
    description = _clean_text(body.get("description") or "")
    if headline:
        lines.append("简介: " + headline)
    elif description:
        lines.append("简介: " + description)
    metrics, metric_labels = _metrics(
        body, tuple((key, label) for label, key in fields)
    )
    page = {
        "url": canonical,
        "status": 200,
        "title": name or token,
        "published_at": "",
        "content": "\n".join(lines),
        "content_type": "text/plain",
        "source": "zhihu-api",
        "observed_at": today_iso(),
    }
    if metrics:
        page["metrics"] = metrics
        page["metric_labels"] = metric_labels
        page["metric_units"] = {
            key: units.get(key, "个") for key in metrics
        }
    return page


def _fetch_zhihu_member(
    client: WebClient, token: str, url: str
) -> dict[str, Any]:
    data = _request_json(
        client,
        "GET",
        f"{client.zhihu_api_base}/members/{token}",
        name="知乎成员",
        params={
            "include": (
                "answer_count,question_count,articles_count,"
                "follower_count,following_count,voteup_count,"
                "thanks_count,favlists_count,headline,description,"
                "name,url_token"
            )
        },
        headers={
            "Referer": "https://www.zhihu.com/",
            "Accept": "application/json, text/plain, */*",
        },
        timeout=client.search_timeout,
    )
    return format_zhihu_member(data, url)


def _fetch_zhihu_entity(
    client: WebClient, entity: str, ident: str, url: str
) -> dict[str, Any]:
    data = _request_json(
        client,
        "GET",
        f"{client.zhihu_api_base}/{entity}/{ident}",
        name="知乎",
        params={
            "include": "content,excerpt,title,created_time,updated_time,author.name"
        },
        headers={
            "Referer": "https://www.zhihu.com/",
            "Accept": "application/json, text/plain, */*",
        },
        timeout=client.search_timeout,
    )
    return format_zhihu_entity(data, url)


def format_weibo_status(
    data: Any, url: str = ""
) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("ok") != 1:
        raise WebError("微博状态 API 无结果或需要登录")
    body = data.get("data")
    if not isinstance(body, dict):
        raise WebError("微博状态 API 无结果")
    text = _clean_text(body.get("text") or body.get("longText") or "")
    user = body.get("user") if isinstance(body.get("user"), dict) else {}
    user_name = _clean_text(user.get("screen_name") or "")
    published = _parse_weibo_date(body.get("created_at"))
    ident = str(body.get("id") or body.get("mid") or body.get("idstr") or "")
    canonical = f"https://m.weibo.cn/detail/{ident}" if ident else url
    stats = []
    stat_units = {
        "reposts_count": "次",
        "comments_count": "条",
        "attitudes_count": "个",
    }
    for key, label in (
        ("reposts_count", "转发"),
        ("comments_count", "评论"),
        ("attitudes_count", "赞"),
    ):
        if body.get(key) is not None:
            stats.append(f"{label}: {body[key]} {stat_units.get(key, '个')}")
    lines = [f"# 微博（{user_name or '未知用户'}）", f"URL: {canonical}"]
    if user_name:
        lines.append(f"作者: {user_name}")
    if published:
        lines.append(f"发布时间: {published}")
    if stats:
        lines.append("数据: " + "；".join(stats))
    if text:
        lines.append("")
        lines.append(text)
    metric_fields = (
        ("reposts_count", "转发"),
        ("comments_count", "评论"),
        ("attitudes_count", "赞"),
    )
    metrics, metric_labels = _metrics(body, metric_fields)
    page = {
        "url": canonical,
        "status": 200,
        "title": f"{user_name}：{text[:80]}" if user_name else text[:120],
        "published_at": published,
        "content": "\n".join(lines),
        "content_type": "text/plain",
        "source": "weibo-api",
        "observed_at": today_iso(),
    }
    if metrics:
        page["metrics"] = metrics
        page["metric_labels"] = metric_labels
        page["metric_units"] = {
            key: stat_units.get(key, "个") for key in metrics
        }
    return page


def _fetch_weibo_status(
    client: WebClient, ident: str, url: str
) -> dict[str, Any]:
    data = _request_json(
        client,
        "GET",
        client.weibo_status_url,
        name="微博",
        params={"id": ident},
        headers=_MOBILE_HEADERS,
        timeout=client.search_timeout,
    )
    return format_weibo_status(data, url)


def _fetch_weibo_user(
    client: WebClient, uid: str, url: str
) -> dict[str, Any]:
    data = _request_json(
        client,
        "GET",
        client.weibo_api_url,
        name="微博",
        params={"type": "uid", "value": uid},
        headers=_MOBILE_HEADERS,
        timeout=client.search_timeout,
    )
    body = data.get("data") if isinstance(data, dict) else None
    user = body.get("userInfo") if isinstance(body, dict) else None
    if not isinstance(user, dict):
        raise WebError("微博用户 API 无结果")
    name = _clean_text(user.get("screen_name") or "")
    description = _clean_text(user.get("description") or "")
    lines = [f"# 微博用户：{name or uid}", f"URL: {url}"]
    user_fields = (
        ("followers_count", "粉丝"),
        ("follow_count", "关注"),
        ("statuses_count", "微博数"),
    )
    user_units = {
        "followers_count": "人",
        "follow_count": "个",
        "statuses_count": "条",
    }
    for key, label in user_fields:
        if user.get(key) is not None:
            lines.append(f"{label}: {user[key]} {user_units.get(key, '个')}")
    if description:
        lines.append("简介: " + description)
    metrics, metric_labels = _metrics(user, user_fields)
    page = {
        "url": url,
        "status": 200,
        "title": name or uid,
        "published_at": "",
        "content": "\n".join(lines),
        "content_type": "text/plain",
        "source": "weibo-api",
        "observed_at": today_iso(),
    }
    if metrics:
        page["metrics"] = metrics
        page["metric_labels"] = metric_labels
        page["metric_units"] = {
            key: user_units.get(key, "个") for key in metrics
        }
    return page


def search_platform(
    client: WebClient,
    platform: str,
    query: str,
    max_results: int = 10,
) -> list[dict[str, str]]:
    key = PLATFORM_ALIASES.get(platform.lower(), PLATFORM_ALIASES.get(platform, platform))
    if key == "zhihu":
        return search_zhihu(client, query, max_results)
    if key == "weibo":
        return search_weibo(client, query, max_results)
    if key == "weixin":
        return search_weixin(client, query, max_results)
    if key == "bilibili":
        return search_bilibili(client, query, max_results)
    raise WebError(f"平台 {platform} 暂无原生搜索适配器")


def fetch_platform_url(
    client: WebClient, url: str
) -> dict[str, Any] | None:
    url = real_url(url)
    if not url:
        return None
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    if host.endswith("bilibili.com"):
        match = _BVID_RE.search(url)
        if not match:
            return None
        return _fetch_bilibili_view(client, match.group(0), url)
    if host.endswith("zhihu.com"):
        match = re.search(r"/question/(\d+)/answer/(\d+)", path)
        if match:
            return _fetch_zhihu_entity(
                client, "answers", match.group(2), url
            )
        match = re.search(r"/question/(\d+)", path)
        if match:
            return _fetch_zhihu_entity(
                client, "questions", match.group(1), url
            )
        if host == "zhuanlan.zhihu.com":
            match = re.search(r"/p/(\d+)", path)
            if match:
                return _fetch_zhihu_entity(
                    client, "articles", match.group(1), url
                )
        parts = [part for part in path.split("/") if part]
        token = ""
        if (
            len(parts) >= 4
            and parts[:2] == ["api", "v4"]
            and parts[2] in {"members", "people", "org"}
        ):
            token = parts[3]
        elif (
            len(parts) >= 2
            and parts[0] in {"people", "org", "members"}
        ):
            token = parts[1]
        if token:
            return _fetch_zhihu_member(client, token, url)
        return None
    if host.endswith("weibo.com") or host.endswith("weibo.cn"):
        match = re.search(r"/(?:detail|status)/([A-Za-z0-9]+)", path)
        if not match:
            match = re.search(r"^/\d+/([A-Za-z0-9]+)", path)
        if match:
            return _fetch_weibo_status(client, match.group(1), url)
        match = re.search(r"/u/(\d+)", path)
        if match:
            return _fetch_weibo_user(client, match.group(1), url)
        return None
    return None
