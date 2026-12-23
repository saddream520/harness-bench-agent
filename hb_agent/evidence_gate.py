"""Query-aware acceptance rules for retrieved evidence.

The gate is deliberately deterministic and source-agnostic.  It turns a
question into a small profile (expected fields, authority requirement,
requested sites/platforms and cutoff date) and checks whether fetched pages
actually satisfy that profile before the research engine may call its result
"ready".
"""

from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import urlparse

from .timeutil import normalize_date
from .webtools import query_terms


_OFFICIAL_HOST_SUFFIXES = (
    ".gov",
    ".gov.cn",
    ".edu",
    ".edu.cn",
    ".int",
    ".mil",
)
_OFFICIAL_HOSTS = frozenset(
    {
        "unesco.org",
        "un.org",
        "who.int",
        "worldbank.org",
        "imf.org",
        "wto.org",
        "oecd.org",
        "bipm.org",
        "rfc-editor.org",
        "ietf.org",
        "iso.org",
        "nobelprize.org",
        "europa.eu",
        "sec.gov",
        "hkexnews.hk",
        "hkex.com.hk",
    }
)
_AUTHORITATIVE_RE = re.compile(
    r"官网|官方网站|官方|公告|年报|年度报告|半年报|中期报告|中期业绩|业绩公告|"
    r"业绩报告|财报|财务报告|招股书|招股说明书|政府|部委|教育部|统计局|国务院|"
    r"法规|条例|名录|编号|批文|原文|项目页面|详情页|白皮书|决议|标准文本|"
    r"正式文件|原始来源|official|annual\s+report|filing|press\s+release|"
    r"prospectus|whitepaper|gazette|registry|resolution",
    re.IGNORECASE,
)
_NUMERIC_FIELD_RE = re.compile(
    r"多少|几(?:个|位|条|次|岁|年|月|日|人|家|名|项|成)|数量|总数|共计|总计|"
    r"一共|合计|累计|人数|次数|金额|费用|收入|支出|利润|营收|市值|估值|"
    r"票价|票房|粉丝|播放|阅读|点赞|评论|转发|回答数|问题数|排名"
)
_DATE_FIELD_RE = re.compile(
    r"哪一年|哪年|何年|何时|什么时候|哪一天|哪日|几月|几号|日期|年份|时间|"
    r"成立于|成立时间|上市时间|发布时间|发布日期|生日|出生(?:年|日期)|"
    r"\bwhen\b|what\s+year|\bdate\b",
    re.IGNORECASE,
)
_DATE_IN_TEXT_RE = re.compile(
    r"(?:19|20)\d{2}\s*年|(?:19|20)\d{2}[-/.]\d{1,2}(?:[-/.]\d{1,2})?"
)
_SITE_OPERATOR_RE = re.compile(r"\bsite:([A-Za-z0-9._-]+)", re.IGNORECASE)
_HOST_RE = re.compile(
    r"(?<![\w.-])((?:[a-z0-9-]+\.)+(?:com|cn|org|net|edu|gov|int|io|co|jp|de|"
    r"fr|uk|info|me|tv|ai|dev|app|top|xyz))(?:[/\s]|$)",
    re.IGNORECASE,
)


def _host_from_url(url: str) -> str:
    try:
        return (urlparse(url or "").hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def is_official_host(host: str) -> bool:
    normalized = (host or "").strip().lower().rstrip(".")
    if normalized.startswith("www."):
        normalized = normalized[4:]
    if not normalized:
        return False
    if normalized in _OFFICIAL_HOSTS:
        return True
    if any(normalized.endswith(suffix) for suffix in _OFFICIAL_HOST_SUFFIXES):
        return True
    return any(
        normalized.endswith("." + candidate) for candidate in _OFFICIAL_HOSTS
    )


def _explicit_sites(question: str) -> list[str]:
    sites: list[str] = []
    for match in _SITE_OPERATOR_RE.finditer(question):
        host = match.group(1).strip().lower().rstrip(".")
        if host and host not in sites:
            sites.append(host)
    for match in _HOST_RE.finditer(question):
        host = match.group(1).strip().lower().rstrip(".")
        if host and host not in sites:
            sites.append(host)
    return sites


def build_profile(
    question: str,
    core: str = "",
    as_of: str = "",
    platforms: Iterable[str] = (),
) -> dict[str, Any]:
    """Derive deterministic acceptance requirements from a question."""
    question_text = str(question or "").strip()
    core_text = str(core or "").strip()
    terms = query_terms(core_text or question_text)
    if not terms:
        terms = query_terms(question_text)
    platform_set = tuple(
        str(item or "").strip().lower() for item in platforms if str(item or "").strip()
    )
    return {
        "question": question_text,
        "core": core_text,
        "terms": terms,
        "as_of": normalize_date(as_of) if as_of else "",
        "platforms": platform_set,
        "explicit_sites": _explicit_sites(question_text),
        "requires_numeric": bool(_NUMERIC_FIELD_RE.search(question_text)),
        "requires_date": bool(_DATE_FIELD_RE.search(question_text)),
        "requires_authoritative": bool(_AUTHORITATIVE_RE.search(question_text)),
    }


def content_checks(profile: dict[str, Any], text: str) -> dict[str, Any]:
    """Check body-level signals without looking at search snippets."""
    raw = str(text or "")
    lowered = raw.lower()
    terms = [str(term).lower() for term in profile.get("terms", []) if str(term)]
    hits = [term for term in terms if term in lowered]
    needed = 2 if len(terms) >= 3 else 1
    subject_match = not terms or len(hits) >= needed
    # Years and dates are calendar context, not the numeric field being asked
    # for (for example "2024年春节档总票房" must not satisfy a "票房是多少"
    # question merely because the year contains digits).
    number_text = _DATE_IN_TEXT_RE.sub(" ", raw)
    number_text = re.sub(
        r"(?:19|20)\d{2}\s*[-/.]\s*\d{1,2}\s*[-/.]\s*\d{1,2}", " ", number_text
    )
    return {
        "subject_match": bool(subject_match),
        "term_hits": hits[:20],
        "has_number": bool(re.search(r"\d", number_text)),
        "has_date": bool(_DATE_IN_TEXT_RE.search(raw)),
    }


def _item_text(item: dict[str, Any]) -> str:
    excerpt = item.get("excerpt") or item.get("snippet") or ""
    return "\n".join(
        [str(item.get("title") or ""), str(excerpt)]
    )


def _item_domain(item: dict[str, Any]) -> str:
    domain = str(item.get("domain") or "").strip().lower().removeprefix("www.")
    if domain:
        return domain
    return _host_from_url(str(item.get("url") or ""))


def _source_verdict(
    profile: dict[str, Any], item: dict[str, Any], domain: str
) -> tuple[bool, str]:
    explicit_sites = profile.get("explicit_sites") or []
    if explicit_sites and not any(
        domain == site or domain.endswith("." + site) for site in explicit_sites
    ):
        return False, "来源不在题目指定站点"
    if profile.get("requires_authoritative"):
        trust = str(item.get("trust") or "")
        platform = str(item.get("platform") or "").lower()
        if trust == "official" or is_official_host(domain):
            return True, ""
        if (
            trust in {"primary-api", "platform"}
            and platform
            and platform in (profile.get("platforms") or ())
        ):
            return True, ""
        return False, "来源未达到题目要求的官方/权威口径"
    return True, ""


def _snapshot_date(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return ""
        digits = re.sub(r"\D", "", stripped)
        if len(digits) >= 8:
            normalized = normalize_date(
                f"{digits[:4]}-{digits[4:6]}-{digits[6:8]}"
            )
            if normalized:
                return normalized
        return normalize_date(stripped)
    if isinstance(value, (int, float)):
        digits = re.sub(r"\D", "", str(int(value)))
        if len(digits) >= 8:
            return normalize_date(
                f"{digits[:4]}-{digits[4:6]}-{digits[6:8]}"
            )
    return ""


def _cutoff_verdict(
    profile: dict[str, Any], item: dict[str, Any]
) -> tuple[bool, str]:
    as_of = profile.get("as_of") or ""
    if not as_of:
        return True, ""
    published = normalize_date(str(item.get("published_at") or ""))
    snapshot = _snapshot_date(item.get("archive_snapshot"))
    if published and published <= as_of:
        return True, ""
    if snapshot and snapshot <= as_of:
        return True, ""
    if published or snapshot:
        return False, "可核验日期晚于截止日且无合规历史快照"
    return False, "缺少可核验的发布日期或历史快照"


def assess_item(profile: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    """Return the acceptance verdict and human-readable reasons for one item."""
    reasons: list[str] = []
    checks = item.get("content_checks")
    if not isinstance(checks, dict) or not checks:
        checks = content_checks(profile, _item_text(item))
    fetched = bool(item.get("fetched"))
    if not fetched:
        reasons.append("未取得原文正文")
    if not checks.get("subject_match"):
        reasons.append("正文未命中检索主体")
    if profile.get("requires_numeric") and not checks.get("has_number"):
        reasons.append("正文未包含所求数值")
    if profile.get("requires_date") and not checks.get("has_date"):
        reasons.append("正文未包含所求日期")
    domain = _item_domain(item)
    source_ok, source_reason = _source_verdict(profile, item, domain)
    if not source_ok:
        reasons.append(source_reason)
    cutoff_ok, cutoff_reason = _cutoff_verdict(profile, item)
    if not cutoff_ok:
        reasons.append(cutoff_reason)
    return {
        "accepted": not reasons,
        "reasons": reasons,
        "domain": domain,
    }


def assess_evidence(
    profile: dict[str, Any], evidence: list[dict[str, Any]]
) -> dict[str, Any]:
    """Assess a list of research evidence items collectively."""
    items: dict[str, dict[str, Any]] = {}
    accepted_ids: list[str] = []
    accepted_domains: set[str] = set()
    rejected_reasons: dict[str, int] = {}
    for index, item in enumerate(evidence, start=1):
        verdict = assess_item(profile, item)
        item_id = str(item.get("id") or f"E{index}")
        items[item_id] = verdict
        if verdict["accepted"]:
            accepted_ids.append(item_id)
            if verdict["domain"]:
                accepted_domains.add(verdict["domain"])
        else:
            for reason in verdict["reasons"]:
                rejected_reasons[reason] = rejected_reasons.get(reason, 0) + 1
    return {
        "accepted_ids": accepted_ids,
        "accepted_domains": sorted(accepted_domains),
        "items": items,
        "rejected_reason_counts": rejected_reasons,
    }
