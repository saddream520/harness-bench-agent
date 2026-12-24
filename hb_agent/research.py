from __future__ import annotations

import re
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .platforms import (
    NATIVE_PLATFORMS,
    PLATFORM_DOMAINS,
    PLATFORM_SITE_QUERIES,
    normalize_platforms,
    search_platform,
)
from .evidence_gate import (
    assess_evidence,
    build_profile,
    content_checks,
    is_official_host,
)
from .providers.base import TERMINAL_ERROR_CODES
from .timeutil import (
    extract_any_date,
    extract_cutoff_hint,
    is_after,
    normalize_date,
    today_iso,
)
from .webtools import (
    WebClient,
    WebError,
    _clean_text,
    query_matches_text,
    query_terms,
    relevance_score,
    site_from_query,
)

MAX_QUERY_PLANS = 4
MAX_OPEN_PAGES = 5
MAX_RESEARCH_RESULTS = 12
MAX_EXCERPT_CHARS = 1700
MIN_EVIDENCE_RELEVANCE = 0.15
DEFAULT_RESEARCH_TIMEOUT = 45.0
_SITE_OPERATOR_RE = re.compile(r"(?<![\w-])site:([^\s]+)", re.IGNORECASE)
_HAN_RE = re.compile(r"[\u3400-\u9fff]")
_PLATFORM_NAMES = {
    "zhihu": "知乎",
    "weibo": "微博",
    "weixin": "微信公众号",
    "bilibili": "B站",
    "douyin": "抖音",
    "xiaohongshu": "小红书",
    "toutiao": "头条",
    "official": "官网",
    "news": "新闻",
}
_TRUST_RANK = {
    "primary-api": 0,
    "official": 1,
    "platform": 2,
    "news": 3,
    "third-party": 4,
}


def _jina_engine_available(web: Any, engine: str) -> bool:
    checker = getattr(web, "jina_available", None)
    if callable(checker):
        return bool(checker(engine))
    return not bool(getattr(web, "_jina_disabled", False))


def _tavily_available(web: Any) -> bool:
    checker = getattr(web, "tavily_available", None)
    if callable(checker):
        return bool(checker())
    return bool(
        getattr(web, "tavily_api_key", "")
        or getattr(web, "tavily_keyless", False)
    ) and not bool(
        getattr(web, "_tavily_disabled", False)
    )


def _provider_available(web: Any, engine: str) -> bool:
    checker = getattr(web, "search_provider_status", None)
    if callable(checker):
        try:
            available, _reason, _code = checker(engine)
        except Exception:  # noqa: BLE001 - fall back to legacy flags
            available = None
        if available is not None:
            return bool(available)
    if engine == "anysearch":
        return not bool(getattr(web, "_anysearch_disabled", False))
    if engine == "tavily":
        return _tavily_available(web)
    if engine.startswith("jina-"):
        return _jina_engine_available(web, engine)
    if engine == "baidu":
        return not bool(getattr(web, "baidu_disabled", False))
    if engine == "bing-direct":
        return not bool(getattr(web, "bing_disabled", False))
    if engine == "toutiao":
        return not bool(getattr(web, "toutiao_disabled", False))
    return True


_OFFICIAL_SUFFIXES = (".gov.cn", ".gov", ".edu.cn", ".edu", ".int", ".mil")
_NEWS_DOMAINS = (
    "news.cn",
    "xinhuanet.com",
    "people.com.cn",
    "chinadaily.com.cn",
    "thepaper.cn",
    "caixin.com",
    "yicai.com",
    "cls.cn",
    "stcn.com",
    "jiemian.com",
    "bjnews.com.cn",
    "guancha.cn",
    "ifeng.com",
    "sina.com.cn",
    "163.com",
    "qq.com",
    "huxiu.com",
    "36kr.com",
    "tmtpost.com",
    "ithome.com",
)
_CN_DIGITS = {
    "零": 0,
    "〇": 0,
    "一": 1,
    "二": 2,
    "两": 2,
    "三": 3,
    "四": 4,
    "五": 5,
    "六": 6,
    "七": 7,
    "八": 8,
    "九": 9,
}
_CN_UNITS = {"十": 10, "百": 100, "千": 1000}
_NUM_CONTEXT = (
    "届|周年|年|月|日|号|亿|万|千|百|元|人|个|次|名|部|集|期|场|"
    "家|座|张|首|天|小时|分钟|秒|条|篇|位|岁|层|楼|倍|折|%|％"
)
_CN_NUMBER_RE = re.compile(
    rf"(第?)([一二两三四五六七八九十百千零]+)(?=(?:{_NUM_CONTEXT}))"
)
_ARABIC_NUMBER_RE = re.compile(
    rf"(?<![\d.])(\d{{1,3}})(?![\d.])(?=(?:{_NUM_CONTEXT}))"
)


def _clean_query(value: Any) -> str:
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value)).strip()[:500]


def _has_han(text: str) -> bool:
    return bool(_HAN_RE.search(text or ""))


def _dedupe(values: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        cleaned = _clean_query(value)
        key = cleaned.lower()
        if cleaned and key not in seen:
            seen.add(key)
            result.append(cleaned)
    return result


def _extract_sites(texts: list[str]) -> list[str]:
    sites: list[str] = []
    for text in texts:
        for match in _SITE_OPERATOR_RE.finditer(text or ""):
            raw = match.group(1).strip().strip("\"'")
            host = site_from_query(f"site:{raw}")
            if host and host not in sites:
                sites.append(host)
    return sites


def _core_query(query: str) -> str:
    core = _SITE_OPERATOR_RE.sub(" ", query or "")
    core = re.sub(
        r"^\s*(?:请问|请帮我|帮我|麻烦|请)\s*", "", core
    )
    core = re.sub(
        r"(?:是多少|是什么|有哪些|怎么样|怎么办|如何|为什么|吗|呢|？|\?)\s*$",
        "",
        core,
    )
    core = re.sub(r"\s+", " ", core).strip(" ，,。.;；:：")
    return core or _clean_query(query)


def _cn_to_int(text: str) -> int | None:
    total = 0
    section = 0
    number = 0
    for char in text:
        if char in _CN_DIGITS:
            number = _CN_DIGITS[char]
        elif char in _CN_UNITS:
            unit = _CN_UNITS[char]
            if number == 0:
                number = 1
            section += number * unit
            number = 0
        elif char == "万":
            section += number
            if section == 0:
                section = 1
            total += section * 10000
            section = 0
            number = 0
        else:
            return None
    return total + section + number


def _int_to_cn(number: int) -> str:
    digits = "零一二三四五六七八九"
    if number < 10:
        return digits[number]
    if number < 20:
        rest = number % 10
        return "十" + (digits[rest] if rest else "")
    if number < 100:
        rest = number % 10
        return digits[number // 10] + "十" + (digits[rest] if rest else "")
    if number < 1000:
        rest = number % 100
        head = digits[number // 100] + "百"
        if not rest:
            return head
        if rest < 10:
            return head + "零" + digits[rest]
        return head + _int_to_cn(rest)
    return str(number)


def _number_variants(query: str) -> list[str]:
    variants: list[str] = []
    if _CN_NUMBER_RE.search(query):
        def cn_repl(match: re.Match[str]) -> str:
            value = _cn_to_int(match.group(2))
            if value is None:
                return match.group(0)
            return f"{match.group(1)}{value}"
        converted = _CN_NUMBER_RE.sub(cn_repl, query)
        if converted != query:
            variants.append(converted)
    if _ARABIC_NUMBER_RE.search(query):
        def arabic_repl(match: re.Match[str]) -> str:
            value = int(match.group(1))
            return _int_to_cn(value)
        converted = _ARABIC_NUMBER_RE.sub(arabic_repl, query)
        if converted != query:
            variants.append(converted)
    return variants


def _time_variants(core: str, as_of: str) -> list[str]:
    if not as_of:
        return []
    variants: list[str] = []
    year = as_of[:4]
    if year not in core:
        variants.append(f"{core} {year}年")
    if as_of not in core:
        variants.append(f"{core} 截至 {as_of}")
    return variants


def plan_queries(
    query: str,
    queries: list[str] | tuple[str, ...] | None = None,
    platforms: list[str] | tuple[str, ...] | None = None,
    as_of: str | None = None,
) -> dict[str, Any]:
    original = _clean_query(query)
    supplied = [_clean_query(item) for item in (queries or [])]
    supplied = _dedupe([item for item in supplied if item])
    platform_list = normalize_platforms(platforms, original + " " + " ".join(supplied))
    core = _core_query(original)
    as_of_value = normalize_date(as_of) if as_of else ""
    as_of_invalid = bool(as_of and not as_of_value)
    if not as_of_value:
        as_of_value = extract_cutoff_hint(original)
    if not as_of_value:
        for item in supplied:
            as_of_value = extract_cutoff_hint(item)
            if as_of_value:
                break
    planned: list[str] = []
    origins: list[str] = []
    seen: set[str] = set()

    def add(value: str, origin: str) -> None:
        cleaned = _clean_query(value)
        if not cleaned:
            return
        key = cleaned.lower()
        if key in seen or len(planned) >= MAX_QUERY_PLANS:
            return
        seen.add(key)
        planned.append(cleaned)
        origins.append(origin)

    add(original, "original")
    add(core, "core")
    for item in supplied:
        add(item, "model")
    mentioned_sites = _extract_sites([original] + supplied)
    for platform in platform_list:
        for site in PLATFORM_SITE_QUERIES.get(platform, ()):
            host = site_from_query(site)
            if host and host not in mentioned_sites:
                mentioned_sites.append(host)
    for host in mentioned_sites:
        add(f"site:{host} {core}", "site")
    for variant in _time_variants(core, as_of_value):
        add(variant, "time")
    if '"' not in core and len(core) >= 2:
        add(f'"{core}"', "quoted")
    for variant in _number_variants(core):
        add(variant, "number")
    for platform in platform_list:
        name = _PLATFORM_NAMES.get(platform, "")
        if name and name.lower() not in core.lower():
            add(f"{core} {name}", "platform")
    if len(planned) < 2:
        add(f"{core} 数据", "fallback")
    if len(planned) < 3:
        add(f"{core} 官方", "fallback")
    return {
        "original": original,
        "core": core,
        "queries": planned,
        "origins": origins,
        "platforms": platform_list,
        "as_of": as_of_value,
        "as_of_invalid": as_of_invalid,
    }


def _domain(url: str) -> str:
    try:
        host = (urlparse(url).hostname or "").lower().strip(".")
    except ValueError:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def _canonical_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        query = [
            (key, value)
            for key, value in parse_qsl(parsed.query, keep_blank_values=True)
            if not key.lower().startswith(("utm_", "spm", "share_"))
            and key.lower() not in {"from", "isappinstalled"}
        ]
        return urlunparse(
            (
                parsed.scheme.lower(),
                host,
                parsed.path.rstrip("/") or "/",
                "",
                urlencode(query),
                "",
            )
        )
    except ValueError:
        return url.strip()


def _site_matches(url: str, site: str) -> bool:
    if not site:
        return True
    host = _domain(url)
    if host in {"baidu.com"} and urlparse(url).path.startswith("/link"):
        return True
    return host == site or host.endswith("." + site)


def _platform_for_host(host: str) -> str:
    for platform, suffixes in PLATFORM_DOMAINS.items():
        if any(host == suffix or host.endswith("." + suffix) for suffix in suffixes):
            return platform
    return ""


def _trust_for(candidate: dict[str, Any]) -> str:
    if candidate.get("platform_api"):
        return "primary-api"
    host = candidate.get("domain") or ""
    if not host:
        return "third-party"
    if host.endswith(_OFFICIAL_SUFFIXES) or is_official_host(host):
        return "official"
    if _platform_for_host(host):
        return "platform"
    if any(host == item or host.endswith("." + item) for item in _NEWS_DOMAINS):
        return "news"
    return "third-party"


def _refresh_candidate(candidate: dict[str, Any], as_of: str) -> None:
    candidate["domain"] = _domain(candidate.get("url", ""))
    candidate["trust"] = _trust_for(candidate)
    if not candidate.get("published_at"):
        candidate["published_at"] = extract_any_date(
            f"{candidate.get('title', '')} {candidate.get('snippet', '')}"
        )
    candidate["after_cutoff"] = (
        is_after(candidate["published_at"], as_of)
        if as_of and candidate.get("published_at")
        else None
    )
    if not candidate.get("platform"):
        candidate["platform"] = _platform_for_host(candidate["domain"])


def _select_excerpt(content: str, queries: list[str], limit: int) -> str:
    text = (content or "").strip()
    if len(text) <= limit:
        return text
    terms: list[str] = []
    for query in queries:
        for term in query_terms(query):
            if term not in terms:
                terms.append(term)
    paragraphs = [part.strip() for part in re.split(r"\n+", text) if part.strip()]
    if len(paragraphs) <= 1:
        return text[:limit]
    scored: list[tuple[float, int, str]] = []
    for index, paragraph in enumerate(paragraphs):
        lowered = paragraph.lower()
        score = 0.0
        score += sum(2.0 for term in terms if term in lowered)
        score += min(len(re.findall(r"\d[\d,.%年月日]?", paragraph)), 8) * 0.15
        if re.search(r"(?:19|20)\d{2}[-/年]\d{1,2}", paragraph):
            score += 0.6
        if index == 0:
            score += 2.0
        score += min(len(paragraph), 300) / 1500
        scored.append((score, index, paragraph))
    selected: list[tuple[int, str]] = []
    used = 0
    for _score, index, paragraph in sorted(scored, key=lambda item: (-item[0], item[1])):
        if used >= limit or len(selected) >= 6:
            break
        take = paragraph[: limit - used]
        selected.append((index, take))
        used += len(take)
    if not selected:
        return text[:limit]
    selected.sort(key=lambda item: item[0])
    joined = "\n…\n".join(part for _index, part in selected)
    return joined[:limit]


def _short_error(exc: Exception, limit: int = 160) -> str:
    message = _clean_text(str(exc))[:limit]
    return f"{type(exc).__name__}: {message}" if message else type(exc).__name__


def _execute_job(
    web: WebClient, engine: str, query: str
) -> list[dict[str, str]]:
    if engine.startswith("platform:"):
        platform = engine.split(":", 1)[1]
        return search_platform(web, platform, query, 10)
    return web.search_engine(engine, query, 10)


def _primary_jobs(
    web: WebClient, plan: dict[str, Any], platforms: list[str]
) -> list[tuple[str, str]]:
    jobs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    def add(engine: str, query: str) -> None:
        key = (engine, query)
        if key not in seen:
            seen.add(key)
            jobs.append(key)

    queries = plan["queries"]
    for index, query in enumerate(queries):
        if index < 2 and _provider_available(web, "tavily"):
            add("tavily", query)
        if index < 4 and _provider_available(web, "anysearch"):
            add("anysearch", query)
        if (_has_han(query) or index == 0) and _provider_available(web, "baidu"):
            add("baidu", query)
        if _has_han(query) and _provider_available(web, "toutiao"):
            add("toutiao", query)
        if (
            index < 2 or "site:" in query.lower()
        ) and _provider_available(web, "bing-direct"):
            add("bing-direct", query)
    for platform in platforms:
        if platform in NATIVE_PLATFORMS:
            add(f"platform:{platform}", plan["core"])
    return jobs


def _fallback_jobs(
    web: WebClient,
    plan: dict[str, Any],
    tried_jobs: set[tuple[str, str]],
) -> list[tuple[str, str]]:
    jobs: list[tuple[str, str]] = []
    queries = plan["queries"]
    for index, query in enumerate(queries):
        engines: list[str] = []
        if index < 2 and _provider_available(web, "jina-bing"):
            engines.append("jina-bing")
        if index == 0 and _provider_available(web, "jina-ddg"):
            engines.append("jina-ddg")
        if _has_han(query) and index < 3 and _provider_available(web, "toutiao"):
            engines.append("toutiao")
        if (
            not _has_han(query)
            and index < 3
            and _provider_available(web, "baidu")
        ):
            engines.append("baidu")
        if index < 4 and _provider_available(web, "anysearch"):
            engines.append("anysearch")
        for engine in engines:
            pair = (engine, query)
            if pair not in tried_jobs and pair not in jobs:
                jobs.append(pair)
            if len(jobs) >= 10:
                return jobs
    return jobs


class ResearchEngine:
    def __init__(self, web: WebClient | None = None) -> None:
        self.web = web or WebClient()
        self._deadline: float | None = None
        self._run_deadline: float | None = None
        raw_timeout = os.environ.get(
            "HB_RESEARCH_TIMEOUT", str(DEFAULT_RESEARCH_TIMEOUT)
        )
        try:
            self._research_timeout = max(8.0, min(float(raw_timeout), 90.0))
        except ValueError:
            self._research_timeout = DEFAULT_RESEARCH_TIMEOUT
        self._blocked_engines: set[str] = set()

    @property
    def timeout_seconds(self) -> float:
        """Per-run research timeout before it is clamped to the global deadline."""
        return self._research_timeout

    def set_deadline(self, deadline: float | None) -> None:
        self._deadline = None if deadline is None else float(deadline)

    def run(
        self,
        query: str,
        queries: list[str] | tuple[str, ...] | None = None,
        platforms: list[str] | tuple[str, ...] | None = None,
        as_of: str | None = None,
        max_results: int = 6,
        open_pages: int = 2,
    ) -> str:
        deadline = time.monotonic() + self._research_timeout
        if self._deadline is not None:
            deadline = min(deadline, self._deadline)
        setter = getattr(self.web, "set_deadline", None)
        if callable(setter):
            setter(deadline)
        self._run_deadline = deadline
        try:
            return self._run_impl(
                query, queries, platforms, as_of, max_results, open_pages
            )
        finally:
            self._run_deadline = None
            if callable(setter):
                setter(self._deadline)

    def _merge_rows(
        self,
        candidates: dict[str, dict[str, Any]],
        engine: str,
        query: str,
        rows: list[dict[str, str]],
    ) -> None:
        site = site_from_query(query)
        platform_job = engine.startswith("platform:")
        platform_name = engine.split(":", 1)[1] if platform_job else ""
        for row in rows:
            raw_url = str(row.get("url") or "")
            if not raw_url or not _site_matches(raw_url, site):
                continue
            key = _canonical_url(raw_url)
            title = _clean_text(row.get("title") or "")
            snippet = _clean_text(row.get("snippet") or "")
            source_label = str(row.get("source") or engine)
            published = str(row.get("published_at") or "")
            if not published:
                published = extract_any_date(f"{title} {snippet}")
            candidate = candidates.get(key)
            if candidate is None:
                candidate = {
                    "url": raw_url,
                    "title": title,
                    "snippet": snippet,
                    "published_at": published,
                    "sources": set(),
                    "engines": set(),
                    "queries": [],
                    "matched_queries": [],
                    "platform_api": False,
                    "api_platforms": set(),
                    "relevance": 0.0,
                    "fetched": False,
                    "fetch_route": "",
                    "fetch_error": "",
                    "fetch_note": "",
                    "excerpt": "",
                    "after_cutoff": None,
                    "archive_snapshot": "",
                    "observed_at": "",
                    "observations": [],
                    "platform": "",
                    "domain": "",
                    "trust": "third-party",
                }
                candidates[key] = candidate
            if not candidate["title"] or candidate["title"].startswith("http"):
                if title:
                    candidate["title"] = title
            if snippet:
                if not candidate["snippet"]:
                    candidate["snippet"] = snippet
                elif (
                    snippet not in candidate["snippet"]
                    and len(candidate["snippet"]) < 520
                ):
                    candidate["snippet"] = (
                        candidate["snippet"] + " … " + snippet
                    )[:700]
            if published and not candidate["published_at"]:
                candidate["published_at"] = published
            candidate["sources"].add(source_label)
            candidate["engines"].add(engine)
            if query not in candidate["queries"]:
                candidate["queries"].append(query)
            score = relevance_score(query, title, snippet)
            if score > candidate["relevance"]:
                candidate["relevance"] = score
            if (score > 0 or not query_terms(query)) and query not in candidate["matched_queries"]:
                candidate["matched_queries"].append(query)
            if platform_job:
                candidate["platform_api"] = True
                candidate["api_platforms"].add(platform_name)
                if platform_name:
                    candidate["platform"] = platform_name
            if not candidate.get("platform"):
                candidate["platform"] = _platform_for_host(_domain(raw_url))

    def _run_jobs(
        self,
        jobs: list[tuple[str, str]],
        candidates: dict[str, dict[str, Any]],
        stats: dict[str, dict[str, Any]],
    ) -> None:
        jobs = [job for job in jobs if job[0] not in self._blocked_engines]
        if not jobs:
            return
        workers = min(8, len(jobs))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {
                pool.submit(_execute_job, self.web, engine, query): (
                    engine,
                    query,
                )
                for engine, query in jobs
            }
            for future in as_completed(future_map):
                engine, query = future_map[future]
                entry = stats.setdefault(
                    engine,
                    {"calls": 0, "ok": 0, "results": 0, "errors": []},
                )
                entry["calls"] += 1
                try:
                    rows = future.result()
                except Exception as exc:  # noqa: BLE001 - a failed source must not kill research
                    message = _short_error(exc)
                    code = str(getattr(exc, "code", "") or "")
                    entry["errors"].append(
                        f"[{code}] {message}" if code else message
                    )
                    if code:
                        codes = entry.setdefault("error_codes", [])
                        if code not in codes:
                            codes.append(code)
                        if code in TERMINAL_ERROR_CODES:
                            self._blocked_engines.add(engine)
                    continue
                entry["ok"] += 1
                entry["results"] += len(rows)
                self._merge_rows(candidates, engine, query, rows)

    def _fetch_open(
        self,
        selected: list[dict[str, Any]],
        attempted: set[str],
        as_of: str,
        profile: dict[str, Any] | None = None,
    ) -> int:
        if not selected:
            return 0
        for candidate in selected:
            attempted.add(candidate["url"])
        fetched_count = 0
        workers = min(4, len(selected))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {
                pool.submit(
                    self.web.fetch_detail,
                    candidate["url"],
                    6500,
                    as_of,
                ): candidate
                for candidate in selected
            }
            for future in as_completed(future_map):
                candidate = future_map[future]
                try:
                    detail = future.result()
                except Exception as exc:  # noqa: BLE001 - try other sources/pages
                    candidate["fetch_error"] = _short_error(exc)
                    continue
                content = str(detail.get("content") or "").strip()
                if not content:
                    candidate["fetch_error"] = "抓取结果为空"
                    continue
                candidate["fetched"] = True
                candidate["fetch_error"] = ""
                candidate["fetch_route"] = str(detail.get("source") or "")
                candidate["fetch_note"] = str(detail.get("note") or "")
                final_url = str(detail.get("url") or candidate["url"])
                if final_url:
                    candidate["url"] = final_url
                if detail.get("published_at"):
                    candidate["published_at"] = str(detail["published_at"])
                candidate["observed_at"] = str(
                    detail.get("observed_at") or ""
                )
                candidate["observations"] = list(
                    detail.get("observations") or []
                )
                if detail.get("title"):
                    fetched_title = _clean_text(detail["title"])
                    if fetched_title and (
                        not candidate["title"]
                        or len(candidate["title"]) < 8
                    ):
                        candidate["title"] = fetched_title
                if "after_cutoff" in detail:
                    candidate["after_cutoff"] = detail["after_cutoff"]
                if detail.get("archive_snapshot"):
                    candidate["archive_snapshot"] = str(
                        detail["archive_snapshot"]
                    )
                if candidate["fetch_route"].endswith("-api"):
                    candidate["platform_api"] = True
                    platform_name = _platform_for_host(
                        _domain(candidate["url"])
                    )
                    if platform_name:
                        candidate["platform"] = platform_name
                        candidate["api_platforms"].add(platform_name)
                candidate["excerpt"] = _select_excerpt(
                    content, candidate["queries"], MAX_EXCERPT_CHARS
                )
                if profile:
                    candidate["content_checks"] = content_checks(
                        profile,
                        f"{candidate.get('title', '')}\n{content}",
                    )
                fetched_score = max(
                    (
                        relevance_score(
                            query,
                            candidate["title"],
                            candidate["excerpt"],
                        )
                        for query in candidate["queries"]
                    ),
                    default=0.0,
                )
                candidate["relevance"] = max(
                    candidate["relevance"], fetched_score
                )
                _refresh_candidate(candidate, as_of)
                fetched_count += 1
        return fetched_count

    def _select_open(
        self,
        candidates: dict[str, dict[str, Any]],
        count: int,
        attempted: set[str],
    ) -> list[dict[str, Any]]:
        pool = [
            candidate
            for candidate in candidates.values()
            if candidate["url"] not in attempted and not candidate["fetched"]
            and (
                float(candidate.get("relevance", 0.0))
                >= MIN_EVIDENCE_RELEVANCE
                or (
                    candidate.get("platform_api")
                    and float(candidate.get("relevance", 0.0)) > 0
                )
            )
        ]
        pool.sort(
            key=lambda candidate: (
                -self._score(candidate),
                candidate["url"],
            )
        )
        selected: list[dict[str, Any]] = []
        domains: set[str] = set()
        for candidate in pool:
            if len(selected) >= count:
                break
            if not selected or candidate["domain"] not in domains:
                selected.append(candidate)
                domains.add(candidate["domain"])
        if len(selected) < count:
            for candidate in pool:
                if candidate in selected:
                    continue
                selected.append(candidate)
                if len(selected) >= count:
                    break
        return selected[:count]

    def _score(self, candidate: dict[str, Any]) -> float:
        rank = _TRUST_RANK.get(candidate.get("trust", "third-party"), 4)
        score = (
            3.0 * float(candidate.get("relevance", 0.0))
            + (4 - rank) * 0.7
            + min(len(candidate.get("engines", ())), 3) * 0.15
        )
        if candidate.get("fetched"):
            score += 0.4
        if candidate.get("platform"):
            score += 0.2
            if candidate["platform"] not in getattr(
                self, "_requested_platforms", set()
            ):
                # Social/video pages are useful evidence, but when the user did
                # not ask for a platform they often block anonymous readers and
                # waste the limited page-opening budget.
                score -= 1.1
        if candidate.get("after_cutoff") is True:
            score -= 2.5
        return score

    def _recovery_jobs(
        self,
        failed: list[dict[str, Any]],
        tried_jobs: set[tuple[str, str]],
    ) -> list[tuple[str, str]]:
        jobs: list[tuple[str, str]] = []
        queries: list[str] = []
        for candidate in failed:
            title = _clean_query(candidate.get("title", ""))
            if len(title) < 4 or title.startswith("http"):
                continue
            query = title if '"' in title else f'"{title}"'
            if query.lower() not in {item.lower() for item in queries}:
                queries.append(query)
            if len(queries) >= 2:
                break
        for query in queries:
            engines = [
                engine
                for engine in (
                    "jina-bing",
                    "jina-ddg",
                    "baidu",
                    "toutiao",
                    "bing-direct",
                )
                if _provider_available(self.web, engine)
            ]
            if _provider_available(self.web, "anysearch"):
                engines.insert(0, "anysearch")
            for engine in engines:
                if engine in {"baidu", "toutiao"} and not _has_han(query):
                    continue
                pair = (engine, query)
                if pair not in tried_jobs and pair not in jobs:
                    jobs.append(pair)
                if len(jobs) >= 8:
                    return jobs
        return jobs

    def _run_impl(
        self,
        query: str,
        queries: list[str] | tuple[str, ...] | None = None,
        platforms: list[str] | tuple[str, ...] | None = None,
        as_of: str | None = None,
        max_results: int = 6,
        open_pages: int = 2,
    ) -> str:
        original = _clean_query(query)
        if not original:
            raise WebError("检索问题不能为空")
        try:
            max_results = max(1, min(int(max_results), MAX_RESEARCH_RESULTS))
        except (TypeError, ValueError):
            max_results = 6
        try:
            open_pages = max(0, min(int(open_pages), MAX_OPEN_PAGES))
        except (TypeError, ValueError):
            open_pages = 2
        plan = plan_queries(original, queries, platforms, as_of)
        platform_list = plan["platforms"]
        as_of_value = plan["as_of"]
        self._requested_platforms = set(platform_list)
        self._blocked_engines = set()
        profile = build_profile(
            original, plan["core"], as_of_value, platform_list
        )
        candidates: dict[str, dict[str, Any]] = {}
        stats: dict[str, dict[str, Any]] = {}
        tried_jobs: set[tuple[str, str]] = set()
        deadline = self._run_deadline
        timed_out = False

        def has_time(minimum: float = 1.5) -> bool:
            return deadline is None or (deadline - time.monotonic()) > minimum

        def run_batch(jobs: list[tuple[str, str]]) -> None:
            new_jobs = [
                job
                for job in jobs
                if job not in tried_jobs
                and job[0] not in self._blocked_engines
            ]
            if not new_jobs:
                return
            tried_jobs.update(new_jobs)
            self._run_jobs(new_jobs, candidates, stats)

        if has_time(1.0):
            run_batch(_primary_jobs(self.web, plan, platform_list))
        else:
            timed_out = True
        if len(candidates) < max_results and not timed_out:
            if not has_time(2.0):
                timed_out = True
        if len(candidates) < max_results and not timed_out:
            run_batch(
                _fallback_jobs(
                    self.web,
                    plan,
                    tried_jobs,
                )
            )
        for candidate in candidates.values():
            _refresh_candidate(candidate, as_of_value)

        attempted: set[str] = set()
        fetched_count = 0
        if open_pages > 0:
            for round_index in range(2):
                if not has_time(1.5):
                    timed_out = True
                    break
                remaining = open_pages - fetched_count
                if remaining <= 0:
                    break
                selected = self._select_open(
                    candidates, remaining, attempted
                )
                if not selected:
                    break
                fetched_now = self._fetch_open(
                    selected, attempted, as_of_value, profile
                )
                fetched_count += fetched_now
                if fetched_count >= open_pages:
                    break
                if round_index == 0:
                    failed = [
                        candidate
                        for candidate in selected
                        if candidate.get("fetch_error")
                    ]
                    if failed and has_time(2.0):
                        recovery = self._recovery_jobs(
                            failed, tried_jobs
                        )
                        if recovery:
                            before = len(candidates)
                            run_batch(recovery)
                            if len(candidates) == before:
                                continue
                            for candidate in candidates.values():
                                _refresh_candidate(candidate, as_of_value)
        for candidate in candidates.values():
            _refresh_candidate(candidate, as_of_value)
        if deadline is not None and time.monotonic() >= deadline - 0.5:
            timed_out = True

        ordered = sorted(
            candidates.values(),
            key=lambda candidate: (
                -self._score(candidate),
                candidate["url"],
            ),
        )
        before_filter = len(ordered)
        ordered = [
            candidate
            for candidate in ordered
            if float(candidate.get("relevance", 0.0))
            >= MIN_EVIDENCE_RELEVANCE
        ]
        dropped_low_relevance = before_filter - len(ordered)
        evidence: list[dict[str, Any]] = []
        for index, candidate in enumerate(ordered[:max_results], start=1):
            sources = sorted(
                source for source in candidate["sources"] if source
            )
            item: dict[str, Any] = {
                "id": f"E{index}",
                "title": candidate["title"],
                "url": candidate["url"],
                "domain": candidate["domain"],
                "source": " / ".join(sources),
                "trust": candidate["trust"],
                "platform": candidate["platform"],
                "queries": candidate["queries"][:6],
                "fetched": candidate["fetched"],
                "fetch_route": candidate["fetch_route"],
                "relevance": round(
                    float(candidate.get("relevance", 0.0)), 4
                ),
            }
            if candidate["published_at"]:
                item["published_at"] = candidate["published_at"]
            if as_of_value:
                item["after_cutoff"] = candidate["after_cutoff"]
            if candidate["archive_snapshot"]:
                item["archive_snapshot"] = candidate["archive_snapshot"]
            if candidate.get("observed_at"):
                item["observed_at"] = candidate["observed_at"]
            if candidate.get("observations"):
                item["observations"] = candidate["observations"]
            if candidate["fetched"]:
                item["excerpt"] = candidate["excerpt"]
                if candidate.get("content_checks"):
                    item["content_checks"] = candidate["content_checks"]
            else:
                item["snippet"] = candidate["snippet"]
            if candidate["fetch_error"]:
                item["fetch_error"] = candidate["fetch_error"]
            if candidate["fetch_note"]:
                item["fetch_note"] = candidate["fetch_note"]
            evidence.append(item)

        evidence_fetched_count = sum(
            1 for item in evidence if item.get("fetched")
        )
        domains = sorted(
            {item["domain"] for item in evidence if item.get("domain")}
        )
        gate = assess_evidence(profile, evidence)
        for item in evidence:
            verdict = gate["items"].get(item["id"], {})
            item["accepted"] = bool(verdict.get("accepted"))
            reasons = list(verdict.get("reasons") or [])
            if reasons:
                item["acceptance_reasons"] = reasons
        accepted_evidence = [
            item for item in evidence if item.get("accepted")
        ]
        accepted_count = len(accepted_evidence)
        accepted_fetched_count = sum(
            1 for item in accepted_evidence if item.get("fetched")
        )
        accepted_domains = sorted(
            {
                item["domain"]
                for item in accepted_evidence
                if item.get("domain")
            }
        )
        gaps: list[str] = []
        if timed_out:
            gaps.append("检索时间预算不足，已提前结束并返回现有证据")
        if dropped_low_relevance:
            gaps.append(f"已过滤 {dropped_low_relevance} 条低相关候选")
        if plan["as_of_invalid"]:
            gaps.append("as_of 无法解析，已忽略该截止日期")
        platform_gaps: list[str] = []
        for platform in platform_list:
            platform_items = [
                item
                for item in evidence
                if item.get("platform") == platform
                and item.get("accepted")
            ]
            if not platform_items:
                platform_gaps.append(
                    f"未找到来自{_PLATFORM_NAMES.get(platform, platform)}的有效证据"
                )
        gaps.extend(platform_gaps)
        if evidence and not accepted_evidence:
            details = "；".join(
                f"{reason}×{count}"
                for reason, count in sorted(
                    gate["rejected_reason_counts"].items(),
                    key=lambda item: (-item[1], item[0]),
                )[:3]
            )
            gaps.append(
                "证据验收未通过：没有条目同时满足正文、来源和截止日期要求"
                + (f"（{details}）" if details else "")
            )
        elif accepted_count < len(evidence):
            gaps.append(
                f"证据验收：{accepted_count} 条通过，"
                f"{len(evidence) - accepted_count} 条未通过"
            )
        if gate.get("conflict"):
            conflict_details: list[str] = []
            for group in gate.get("conflicts", [])[:3]:
                values = "；".join(
                    f"{source.get('id')}={'/'.join(str(value) for value in source.get('values', []))}"
                    for source in group.get("sources", [])
                )
                conflict_details.append(f"{group.get('unit', '')}：{values}")
            gaps.append(
                "证据验收：不同来源的同一指标数值冲突"
                + (
                    f"（{'｜'.join(conflict_details)}）"
                    if conflict_details
                    else ""
                )
            )
        engine_errors: list[str] = []
        for engine, entry in stats.items():
            for error in entry.get("errors", []):
                label = f"{engine}: {error}"
                if label not in engine_errors:
                    engine_errors.append(label)
        if any(
            "AnySearch" in error
            and ("额度" in error or "quota" in error.lower())
            for error in engine_errors
        ):
            gaps.append("AnySearch 不可用（免费额度或凭据），已使用其他检索源")
        failed_fetches = sum(
            1
            for candidate in candidates.values()
            if candidate.get("fetch_error")
        )
        if open_pages > 0 and fetched_count == 0 and candidates:
            gaps.append("本轮未成功打开原文，仅有搜索摘要或未取得正文")
        elif open_pages > 0 and evidence_fetched_count == 0 and evidence:
            gaps.append("已打开的原文未进入当前证据列表，返回证据仅有搜索摘要")
        if failed_fetches:
            gaps.append(f"有 {failed_fetches} 个候选页面抓取失败")
        if accepted_count > 0 and len(accepted_domains) < 2:
            gaps.append("通过验收的独立来源域名不足 2 个，关键事实需额外核验")
        if (
            as_of_value
            and evidence
            and all(
                item.get("published_at")
                and item.get("after_cutoff") is True
                for item in evidence
            )
        ):
            gaps.append("现有证据日期均晚于截止日，需查历史快照或按当前值与增量推导")

        next_queries: list[str] = []

        def suggest(value: str) -> None:
            cleaned = _clean_query(value)
            if cleaned and cleaned.lower() not in {item.lower() for item in next_queries}:
                next_queries.append(cleaned)

        if platform_gaps:
            for platform in platform_list:
                if not any(
                    item.get("platform") == platform
                    and item.get("accepted")
                    for item in evidence
                ):
                    for site in PLATFORM_SITE_QUERIES.get(platform, ())[:1]:
                        suggest(f"{site} {plan['core']}")
        if failed_fetches:
            for candidate in sorted(
                (
                    candidate
                    for candidate in candidates.values()
                    if candidate.get("fetch_error") and candidate.get("title")
                ),
                key=lambda candidate: -self._score(candidate),
            )[:2]:
                title = _clean_query(candidate["title"])
                if title and not title.startswith("http"):
                    suggest(f'"{title}"')
        if len(evidence) == 0:
            suggest(f'"{plan["core"]}"')
            for platform in platform_list:
                for site in PLATFORM_SITE_QUERIES.get(platform, ())[:1]:
                    suggest(f"{site} {plan['core']}")
        if (
            as_of_value
            and evidence
            and all(
                item.get("published_at")
                and item.get("after_cutoff") is True
                for item in evidence
            )
        ):
            suggest(f"{plan['core']} {as_of_value[:4]}年")
            suggest(f"{plan['core']} 历史数据")
        next_queries = next_queries[:3]

        ready = (
            accepted_count > 0
            and accepted_fetched_count > 0
            and len(accepted_domains) >= 2
            and not platform_gaps
            and not timed_out
            and not gate.get("conflict")
        )
        status = "ready" if ready else "partial"
        payload: dict[str, Any] = {
            "query": original,
            "status": status,
            "today": today_iso(),
            "as_of": as_of_value,
            "platforms": platform_list,
            "query_plan": plan["queries"],
            "coverage": {
                "evidence_count": len(evidence),
                "fetched_count": evidence_fetched_count,
                "opened_count": fetched_count,
                "independent_domains": len(domains),
                "domains": domains[:10],
                "accepted_count": accepted_count,
                "accepted_fetched_count": accepted_fetched_count,
                "accepted_domains": accepted_domains[:10],
            },
            "evidence": evidence,
            "engine_stats": stats,
            "gaps": gaps[:7],
            "next_queries": next_queries,
            "conflict": bool(gate.get("conflict")),
        }
        if gate.get("conflict"):
            payload["conflicts"] = gate.get("conflicts", [])[:5]
        if engine_errors:
            payload["engine_errors"] = engine_errors[:6]
        return json.dumps(payload, ensure_ascii=False)


RESEARCH_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "research",
            "description": (
                "深度联网检索：自动拆解问题、生成互补查询、多引擎召回，"
                "定向查询知乎/微博/微信公众号/B站，打开候选原文并检查日期。"
                "返回 evidence 证据包（E1、E2…，包含来源、摘要/原文片段和发布时间）、"
                "coverage、gaps 与 next_queries。回答热点、文娱、实时数据或需要核验的问题前先用它。"
                "最多自动生成 4 条互补查询，并受本次运行时间预算约束；"
                "结果可能不完整：status=partial 时只按 gaps/next_queries 做一次定向补查，"
                "status=ready 表示至少有一条已打开原文通过主体、所求数值/日期、"
                "来源权威性和截止日期验收，且证据覆盖至少两个独立域名；"
                "数字题还要求证据能绑定主体、指标、数值、单位、观测日期和来源；"
                "不同来源的同一指标数值冲突时 status=partial 且 conflict=true；"
                "evidence 中 accepted=false 的条目只能作为检索线索，不能当作已核实事实；"
                "不要用相同参数反复调用 research；优先打开原始来源，"
                "不要编造未在证据中出现的事实。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "用户问题或核心检索问题",
                    },
                    "queries": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "可选：你已规划的 2-4 条互补查询，"
                            "包含精确短语、site:、平台别名、账号 token、时间词、中英文或数字变体"
                        ),
                    },
                    "platforms": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "可选平台提示：zhihu/weibo/weixin/bilibili/"
                            "douyin/xiaohongshu/official/news"
                        ),
                    },
                    "as_of": {
                        "type": "string",
                        "description": (
                            "可选：题目截止日期，格式 YYYY-MM-DD。"
                            "题目有“截至/截止到/as of”时务必传入，只使用该日期之前的事实"
                        ),
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "返回证据数量，1-12，默认 6",
                    },
                    "open_pages": {
                        "type": "integer",
                        "description": "自动打开原文的候选数，0-5，默认 2",
                    },
                },
                "required": ["query"],
            },
        },
    },
]
