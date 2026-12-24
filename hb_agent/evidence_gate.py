"""Query-aware acceptance rules for retrieved evidence.

The gate is deliberately deterministic and source-agnostic.  It turns a
question into a small profile (expected fields, authority requirement,
requested sites/platforms and cutoff date) and checks whether fetched pages
actually satisfy that profile before the research engine may call its result
"ready".
"""

from __future__ import annotations

import math
import re
from typing import Any, Iterable
from urllib.parse import urlparse

from .observations import METRIC_TERMS, make_observation, metric_family
from .timeutil import normalize_date
from .webtools import query_terms, real_url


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

_SCALE_PREFIXES = (
    ("万亿", 1e12),
    ("十亿", 1e9),
    ("千万", 1e7),
    ("百万", 1e6),
    ("亿", 1e8),
    ("万", 1e4),
    ("千", 1e3),
    ("百", 1e2),
)
_CURRENCY_UNITS = {
    "美元": "USD",
    "美金": "USD",
    "usd": "USD",
    "港元": "HKD",
    "港币": "HKD",
    "hkd": "HKD",
    "人民币": "CNY",
    "元": "CNY",
    "rmb": "CNY",
    "cny": "CNY",
    "欧元": "EUR",
    "eur": "EUR",
    "日元": "JPY",
    "jpy": "JPY",
    "英镑": "GBP",
    "gbp": "GBP",
}
_COUNT_UNITS = {
    "个",
    "人",
    "名",
    "位",
    "家",
    "次",
    "条",
    "项",
    "部",
    "篇",
    "张",
    "所",
    "辆",
    "台",
    "架",
    "户",
    "只",
    "座",
    "件",
    "套",
    "本",
    "首",
    "倍",
    "场",
    "票",
    "人次",
    "轮",
    "封",
    "份",
    "笔",
    "股",
}
_PERCENT_UNITS = {"%", "％", "个百分点", "百分点"}
_NUMBER_TOKEN = r"[-+]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?"
_DATE_MASK_PATTERNS = (
    re.compile(
        r"(?:19|20)\d{2}\s*年"
        r"(?:\s*\d{1,2}\s*月(?:\s*\d{1,2}\s*[日号])?)?"
    ),
    re.compile(
        r"(?:19|20)\d{2}\s*[-/.]\s*\d{1,2}(?:\s*[-/.]\s*\d{1,2})?"
    ),
    re.compile(r"\d{1,2}\s*月\s*\d{1,2}\s*[日号]"),
)
_CLAUSE_BREAKS = "。！？!?；;\n，,"


def _build_metric_aliases() -> tuple[dict[str, tuple[str, ...]], dict[str, str]]:
    aliases: dict[str, tuple[str, ...]] = {}
    lookup: dict[str, str] = {}
    for family, terms in METRIC_TERMS.items():
        cleaned = tuple(
            sorted(
                {
                    str(term).strip().lower()
                    for term in terms
                    if str(term).strip()
                }
            )
        )
        aliases[family] = cleaned
        for term in cleaned:
            lookup[term] = family
    return aliases, lookup


_METRIC_ALIASES, _METRIC_TERM_FAMILIES = _build_metric_aliases()
_QUERY_METRIC_RE = re.compile(
    "|".join(
        re.escape(term)
        for term in sorted(_METRIC_TERM_FAMILIES, key=lambda item: (-len(item), item))
    ),
    re.IGNORECASE,
)


def _build_unit_tokens() -> list[str]:
    tokens = set(_CURRENCY_UNITS) | set(_COUNT_UNITS) | set(_PERCENT_UNITS)
    for prefix, _factor in _SCALE_PREFIXES:
        tokens.add(prefix)
        for base in set(_CURRENCY_UNITS) | set(_COUNT_UNITS):
            tokens.add(prefix + base)
    return sorted(tokens, key=lambda item: (-len(item), item))


_UNIT_ALTERNATIVES = "|".join(
    re.escape(token) for token in _build_unit_tokens()
)
_QUESTION_UNIT_RE = re.compile(
    rf"(?:多少|几)\s*(?P<unit>{_UNIT_ALTERNATIVES})", re.IGNORECASE
)
_NUMERIC_CLAIM_RE = re.compile(
    rf"(?<![\d.,])(?P<num>{_NUMBER_TOKEN})\s*"
    rf"(?P<unit>{_UNIT_ALTERNATIVES})",
    re.IGNORECASE,
)
_FALLBACK_TERM_NOISE_RE = re.compile(
    r"截至|截止到|截止|目前|现在|请问|请|帮我|查询|查一下|"
    r"是多少|多少|什么|怎么样|如何|吗|呢|[，,。！？!?；;]"
)
_TERM_PARTICLES = "的是为在了吗呢和与及或的"


def _fallback_query_terms(text: str) -> list[str]:
    """Recover subject/metric terms when generic query cleaning drops them all."""
    cleaned = _FALLBACK_TERM_NOISE_RE.sub(" ", _mask_dates(str(text or "")))
    terms: list[str] = []
    seen: set[str] = set()

    def add(term: str) -> None:
        value = term.lower()
        if value and value not in seen:
            seen.add(value)
            terms.append(value)

    for token in re.findall(
        r"[A-Za-z][A-Za-z0-9_.-]*|[\u3400-\u9fff]+", cleaned
    ):
        if re.search(r"[\u3400-\u9fff]", token):
            token = token.strip(_TERM_PARTICLES)
            if not token:
                continue
            if 2 <= len(token) <= 8:
                add(token)
            for index in range(len(token) - 1):
                add(token[index : index + 2])
        else:
            add(token)
    return terms[:32]


def _unit_descriptor(raw: Any) -> dict[str, Any] | None:
    text = str(raw or "").strip()
    if not text:
        return None
    normalized = text.replace("％", "%")
    if normalized in _PERCENT_UNITS:
        return {
            "raw": text,
            "dimension": "percent",
            "canonical": "percent",
            "scale": 1.0,
        }
    scale = 1.0
    remainder = normalized
    for prefix, factor in _SCALE_PREFIXES:
        if remainder.startswith(prefix):
            scale = factor
            remainder = remainder[len(prefix) :]
            break
    if not remainder:
        return {
            "raw": text,
            "dimension": "scale",
            "canonical": "",
            "scale": scale,
        }
    currency = _CURRENCY_UNITS.get(remainder) or _CURRENCY_UNITS.get(
        remainder.lower()
    )
    if currency:
        return {
            "raw": text,
            "dimension": "currency",
            "canonical": currency,
            "scale": scale,
        }
    if remainder in _COUNT_UNITS:
        return {
            "raw": text,
            "dimension": "count",
            "canonical": remainder,
            "scale": scale,
        }
    return None


def _units_compatible(
    expected: dict[str, Any], claim: dict[str, Any]
) -> bool:
    expected_dimension = expected.get("dimension")
    claim_dimension = claim.get("dimension")
    if expected_dimension == "percent":
        return claim_dimension == "percent"
    if expected_dimension in {"currency", "count"}:
        return (
            claim_dimension == expected_dimension
            and expected.get("canonical") == claim.get("canonical")
        )
    if expected_dimension == "scale":
        return (
            claim_dimension == "scale"
            and math.isclose(
                float(expected.get("scale") or 1.0),
                float(claim.get("scale") or 1.0),
                rel_tol=1e-9,
            )
        )
    return False


def _mask_dates(text: str) -> str:
    chars = list(text)
    for pattern in _DATE_MASK_PATTERNS:
        for match in pattern.finditer(text):
            for index in range(match.start(), match.end()):
                chars[index] = " "
    return "".join(chars)


def _query_metric_fields(question: str) -> list[dict[str, Any]]:
    """Identify asked-for metric families from the query wording."""
    text = _mask_dates(str(question or ""))
    fields: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for match in _QUERY_METRIC_RE.finditer(text):
        label = match.group(0).strip()
        term = label.lower()
        family = _METRIC_TERM_FAMILIES.get(term)
        if not family:
            continue
        if family not in fields:
            fields[family] = {
                "key": family,
                "label": label,
                "terms": [],
                "aliases": list(_METRIC_ALIASES.get(family, ())),
            }
            order.append(family)
        if term not in fields[family]["terms"]:
            fields[family]["terms"].append(term)
    return [fields[family] for family in order]


def _metric_keys_for_text(
    profile: dict[str, Any], text: str
) -> list[str]:
    """Return the question metric families present in a claim context."""
    fields = [
        field
        for field in (profile.get("metric_fields") or [])
        if isinstance(field, dict)
    ]
    if not fields:
        return []
    lowered = str(text or "").lower()
    keys: list[str] = []
    for field in fields:
        key = str(field.get("key") or "").strip().lower()
        if not key:
            continue
        aliases = field.get("aliases") or field.get("terms") or []
        if any(str(alias).lower() in lowered for alias in aliases):
            if key not in keys:
                keys.append(key)
    return keys


def _clause_around(text: str, start: int, end: int) -> str:
    left = 0
    for char in _CLAUSE_BREAKS:
        index = text.rfind(char, 0, start)
        if index >= left:
            left = index + 1
    right = len(text)
    for char in _CLAUSE_BREAKS:
        index = text.find(char, end)
        if index != -1 and index < right:
            right = index
    return text[left:right].strip()


def _extract_numeric_claims(
    profile: dict[str, Any], text: str
) -> list[dict[str, Any]]:
    """Bind numbers to the asked-for metric and an explicit unit string."""
    raw = str(text or "")
    terms = [
        str(term).lower()
        for term in profile.get("terms", [])
        if str(term)
    ]
    metric_fields = [
        field
        for field in (profile.get("metric_fields") or [])
        if isinstance(field, dict)
    ]
    if not raw or (not terms and not metric_fields):
        return []
    masked = _mask_dates(raw)
    claims: list[dict[str, Any]] = []
    seen: set[tuple[float, str, tuple[str, ...]]] = set()
    for match in _NUMERIC_CLAIM_RE.finditer(masked):
        number_text = match.group("num")
        unit = _unit_descriptor(match.group("unit"))
        if unit is None:
            continue
        try:
            value = float(number_text.replace(",", ""))
        except ValueError:
            continue
        clause = _clause_around(raw, match.start(), match.end())
        lowered_clause = clause.lower()
        matched_terms = [term for term in terms if term in lowered_clause]
        metric_keys = _metric_keys_for_text(profile, clause)
        if metric_fields and not metric_keys:
            continue
        if not metric_fields and not matched_terms:
            continue
        dedupe = (round(value, 6), unit["raw"], tuple(metric_keys))
        if dedupe in seen:
            continue
        seen.add(dedupe)
        claims.append(
            {
                "value": value,
                "value_text": number_text,
                "unit": unit["raw"],
                "unit_dimension": unit["dimension"],
                "unit_canonical": unit["canonical"],
                "unit_scale": unit["scale"],
                "normalized_value": value * float(unit["scale"]),
                "context": clause[:240],
                "matched_terms": matched_terms[:12],
                "metric_keys": metric_keys,
            }
        )
        if len(claims) >= 20:
            break
    return claims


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
    if not terms:
        terms = _fallback_query_terms(core_text or question_text)
    platform_set = tuple(
        str(item or "").strip().lower() for item in platforms if str(item or "").strip()
    )
    expected_units: list[dict[str, Any]] = []
    seen_units: set[tuple[Any, ...]] = set()
    for match in _QUESTION_UNIT_RE.finditer(question_text):
        unit = _unit_descriptor(match.group("unit"))
        if unit is None:
            continue
        key = (
            unit["dimension"],
            unit["canonical"],
            unit["scale"],
        )
        if key in seen_units:
            continue
        seen_units.add(key)
        expected_units.append(unit)
    requires_numeric = bool(_NUMERIC_FIELD_RE.search(question_text))
    metric_fields = _query_metric_fields(question_text) if requires_numeric else []
    return {
        "question": question_text,
        "core": core_text,
        "terms": terms,
        "as_of": normalize_date(as_of) if as_of else "",
        "platforms": platform_set,
        "explicit_sites": _explicit_sites(question_text),
        "requires_numeric": requires_numeric,
        "requires_date": bool(_DATE_FIELD_RE.search(question_text)),
        "requires_authoritative": bool(_AUTHORITATIVE_RE.search(question_text)),
        "expected_units": expected_units,
        "metric_fields": metric_fields,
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
    numeric_claims = (
        _extract_numeric_claims(profile, raw)
        if profile.get("requires_numeric")
        else []
    )
    return {
        "subject_match": bool(subject_match),
        "term_hits": hits[:20],
        "has_number": bool(re.search(r"\d", number_text)),
        "has_date": bool(_DATE_IN_TEXT_RE.search(raw)),
        "numeric_claims": numeric_claims,
        "has_unit": bool(numeric_claims),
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


def _latest_date(*values: Any) -> str:
    dates: list[str] = []
    for value in values:
        normalized = normalize_date(str(value or ""))
        if normalized:
            dates.append(normalized)
    return max(dates) if dates else ""


def _cutoff_verdict(
    profile: dict[str, Any], selected_date: str
) -> tuple[bool, str]:
    """Check the one date selected for this evidence item.

    Do not search all available dates for one that happens to be before the
    cutoff: an early publication date must not mask a later observation date.
    """
    as_of = profile.get("as_of") or ""
    if not as_of:
        return True, ""
    date_value = normalize_date(str(selected_date or ""))
    if date_value and date_value <= as_of:
        return True, ""
    if date_value:
        return False, "可核验日期晚于截止日且无合规历史快照"
    return False, "缺少可核验的发布日期或历史快照"


def _source_url(item: dict[str, Any]) -> str:
    return real_url(
        str(item.get("url") or item.get("source_url") or "")
    )


def _claim_unit(claim: dict[str, Any]) -> dict[str, Any] | None:
    parsed = _unit_descriptor(claim.get("unit"))
    if parsed is not None:
        return parsed
    dimension = str(claim.get("unit_dimension") or "")
    if not dimension:
        return None
    return {
        "raw": str(claim.get("unit") or ""),
        "dimension": dimension,
        "canonical": str(claim.get("unit_canonical") or ""),
        "scale": float(claim.get("unit_scale") or 1.0),
    }


def _pretty_value(value: float) -> int | float:
    rounded = round(float(value), 6)
    if rounded == int(rounded):
        return int(rounded)
    return rounded


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(str(value).replace(",", "").replace("，", ""))
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return number


def _structured_claim(
    profile: dict[str, Any],
    item: dict[str, Any],
    observation: Any,
) -> tuple[dict[str, Any] | None, str]:
    """Validate one structured observation against the question profile."""
    if not isinstance(observation, dict):
        return None, "结构化观测格式无效"
    subject_id = str(observation.get("subject_id") or "").strip()
    subject_name = str(observation.get("subject_name") or "").strip()
    if not subject_id:
        return None, "结构化观测缺少主体 ID"
    if not subject_name:
        return None, "结构化观测缺少主体名称"
    terms = [
        str(term).lower()
        for term in (profile.get("terms") or [])
        if str(term)
    ]
    subject_text = f"{subject_name} {subject_id}".lower()
    if terms and not any(term in subject_text for term in terms):
        return None, "结构化观测主体与题目不匹配"

    metric_key = str(observation.get("metric_key") or "").strip()
    metric_label = str(observation.get("metric_label") or "").strip()
    if not metric_key:
        return None, "结构化观测缺少指标"
    family = str(
        observation.get("metric_family")
        or metric_family(metric_key, metric_label)
    ).strip().lower()
    fields = [
        field
        for field in (profile.get("metric_fields") or [])
        if isinstance(field, dict)
    ]
    wanted = {
        str(field.get("key") or "").strip().lower()
        for field in fields
    }
    if wanted and family not in wanted:
        return None, "结构化观测未匹配题目指标"

    number = _finite_number(observation.get("value"))
    if number is None:
        return None, "结构化观测缺少有效数值"
    unit = _unit_descriptor(observation.get("unit"))
    if unit is None:
        return None, "结构化观测缺少可验证单位"
    expected_units = profile.get("expected_units") or []
    if expected_units and not any(
        _units_compatible(expected, unit)
        for expected in expected_units
        if isinstance(expected, dict)
    ):
        return None, "结构化观测单位与题目所问单位不一致"

    observed_at = normalize_date(str(observation.get("observed_at") or ""))
    if not observed_at:
        return None, "结构化观测缺少观测日期"
    as_of = str(profile.get("as_of") or "")
    if as_of and observed_at > as_of:
        return None, "结构化观测日期晚于截止日"
    source_url = real_url(
        str(observation.get("source_url") or item.get("url") or "")
    )
    if not source_url:
        return None, "结构化观测缺少来源 URL"
    source_type = str(observation.get("source_type") or "").strip().lower()
    if not source_type or source_type == "unknown":
        return None, "结构化观测缺少来源类型"

    label = metric_label or metric_key
    quote = str(observation.get("quote") or "").strip()
    context = f"{label}: {number} {unit['raw']}"
    if quote:
        context = f"{context}；{quote}"
    return (
        {
            "value": number,
            "value_text": str(observation.get("value")),
            "unit": unit["raw"],
            "unit_dimension": unit["dimension"],
            "unit_canonical": unit["canonical"],
            "unit_scale": unit["scale"],
            "normalized_value": number * float(unit["scale"]),
            "context": context[:240],
            "matched_terms": [
                term
                for term in terms
                if term in subject_text
            ][:12],
            "metric_keys": [family],
            "metric_label": label,
            "structured": True,
            "subject_id": subject_id,
            "subject_name": subject_name,
            "observed_at": observed_at,
            "source_url": source_url,
            "source_type": source_type,
        },
        "",
    )


def assess_item(profile: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    """Return the acceptance verdict and human-readable reasons for one item."""
    reasons: list[str] = []
    checks = item.get("content_checks")
    if not isinstance(checks, dict) or not checks:
        checks = content_checks(profile, _item_text(item))
    elif profile.get("requires_numeric") and not isinstance(
        checks.get("numeric_claims"), list
    ):
        recomputed = content_checks(profile, _item_text(item))
        checks = dict(checks)
        checks["numeric_claims"] = recomputed.get("numeric_claims", [])
        checks["has_unit"] = recomputed.get("has_unit", False)
    fetched = bool(item.get("fetched"))
    if not fetched:
        reasons.append("未取得原文正文")
    if not checks.get("subject_match"):
        reasons.append("正文未命中检索主体")
    numeric_claims: list[dict[str, Any]] = []
    observed_date = ""
    source_url = _source_url(item)
    if profile.get("requires_numeric"):
        raw_claims = checks.get("numeric_claims")
        claims = raw_claims if isinstance(raw_claims, list) else []
        metric_fields = [
            field
            for field in (profile.get("metric_fields") or [])
            if isinstance(field, dict)
        ]
        allowed_metrics = {
            str(field.get("key") or "").strip().lower()
            for field in metric_fields
        }
        expected_units = profile.get("expected_units") or []
        unit_mismatch = False
        metric_mismatch = False
        for claim in claims:
            if not isinstance(claim, dict):
                continue
            unit = _claim_unit(claim)
            if unit is None:
                unit_mismatch = True
                continue
            if expected_units and not any(
                _units_compatible(expected, unit)
                for expected in expected_units
                if isinstance(expected, dict)
            ):
                unit_mismatch = True
                continue
            metric_keys = [
                str(key).strip().lower()
                for key in (claim.get("metric_keys") or [])
                if str(key).strip()
            ]
            if metric_fields:
                if metric_keys:
                    metric_keys = [
                        key for key in metric_keys if key in allowed_metrics
                    ]
                else:
                    metric_keys = _metric_keys_for_text(
                        profile, str(claim.get("context") or "")
                    )
                if not metric_keys:
                    metric_mismatch = True
                    continue
            normalized = dict(claim)
            normalized.update(
                {
                    "unit": unit["raw"],
                    "unit_dimension": unit["dimension"],
                    "unit_canonical": unit["canonical"],
                    "unit_scale": unit["scale"],
                    "metric_keys": metric_keys,
                }
            )
            try:
                normalized["normalized_value"] = float(
                    claim.get("value", 0) or 0
                ) * float(unit["scale"])
            except (TypeError, ValueError):
                normalized["normalized_value"] = 0.0
            numeric_claims.append(normalized)

        raw_observations = item.get("observations")
        observations = (
            raw_observations if isinstance(raw_observations, list) else []
        )
        observation_claims: list[dict[str, Any]] = []
        observation_reasons: list[str] = []
        relevant_observations = 0
        for observation in observations:
            if not isinstance(observation, dict):
                observation_reasons.append("结构化观测格式无效")
                continue
            if allowed_metrics:
                family = str(
                    observation.get("metric_family")
                    or metric_family(
                        observation.get("metric_key"),
                        observation.get("metric_label"),
                    )
                ).strip().lower()
                if family not in allowed_metrics:
                    continue
            relevant_observations += 1
            structured, reason = _structured_claim(
                profile, item, observation
            )
            if reason:
                observation_reasons.append(reason)
                continue
            if structured is not None:
                observation_claims.append(structured)
        numeric_claims.extend(observation_claims)
        if not numeric_claims:
            if claims:
                if metric_mismatch:
                    reasons.append("正文数字未绑定题目所问指标")
                if unit_mismatch or not metric_mismatch:
                    reasons.append("正文数字与题目所问单位不一致")
            elif relevant_observations == 0:
                reasons.append("正文未包含所求数值")
        for reason in observation_reasons:
            if reason not in reasons:
                reasons.append(reason)
        if not observed_date and observation_claims:
            observed_date = str(
                observation_claims[0].get("observed_at") or ""
            )
        if not source_url and observation_claims:
            source_url = str(
                observation_claims[0].get("source_url") or ""
            )
        observation_dates = [
            normalize_date(str(claim.get("observed_at") or ""))
            for claim in observation_claims
        ]
        observation_dates = [value for value in observation_dates if value]
        if observation_dates:
            observed_date = max(observation_dates)
        else:
            observed_date = (
                _snapshot_date(item.get("archive_snapshot"))
                or normalize_date(str(item.get("observed_at") or ""))
            )
        if not observed_date:
            reasons.append("缺少可核验的观测日期")
        if not source_url:
            reasons.append("缺少可核验的来源 URL")
    else:
        observed_date = (
            _snapshot_date(item.get("archive_snapshot"))
            or normalize_date(str(item.get("published_at") or ""))
            or normalize_date(str(item.get("observed_at") or ""))
        )
    if profile.get("requires_date") and not checks.get("has_date"):
        reasons.append("正文未包含所求日期")
    domain = _item_domain(item)
    if not domain and source_url:
        domain = _host_from_url(source_url)
    source_ok, source_reason = _source_verdict(profile, item, domain)
    if not source_ok:
        reasons.append(source_reason)
    cutoff_ok, cutoff_reason = _cutoff_verdict(profile, observed_date)
    if not cutoff_ok:
        if not (
            profile.get("requires_numeric") and not observed_date
        ):
            reasons.append(cutoff_reason)
    return {
        "accepted": not reasons,
        "reasons": reasons,
        "domain": domain,
        "observed_at": observed_date,
        "source_url": source_url,
        "numeric_claims": numeric_claims,
    }


def assess_evidence(
    profile: dict[str, Any], evidence: list[dict[str, Any]]
) -> dict[str, Any]:
    """Assess a list of research evidence items collectively."""
    items: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(evidence, start=1):
        verdict = assess_item(profile, item)
        item_id = str(item.get("id") or f"E{index}")
        items[item_id] = verdict
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item_id, verdict in items.items():
        if not verdict.get("accepted"):
            continue
        for claim in verdict.get("numeric_claims") or []:
            if not isinstance(claim, dict):
                continue
            metric_keys = [
                str(key).strip().lower()
                for key in (claim.get("metric_keys") or [])
                if str(key).strip()
            ]
            metric = metric_keys[0] if metric_keys else "numeric"
            dimension = str(claim.get("unit_dimension") or "")
            canonical = str(claim.get("unit_canonical") or "")
            if dimension not in {"currency", "percent"}:
                canonical = ""
            key = (metric, dimension, canonical)
            group = groups.setdefault(
                key,
                {
                    "metric": metric,
                    "metric_label": str(
                        claim.get("metric_label") or metric
                    ),
                    "unit": str(claim.get("unit") or canonical or dimension),
                    "items": {},
                },
            )
            try:
                value = float(claim.get("normalized_value"))
            except (TypeError, ValueError):
                continue
            if not math.isfinite(value):
                continue
            group["items"].setdefault(item_id, []).append(value)

    conflicts: list[dict[str, Any]] = []
    conflicting_ids: set[str] = set()
    for (_metric, _dimension, _canonical), group in groups.items():
        values_by_item: dict[str, list[float]] = group["items"]
        item_ids = list(values_by_item)
        if len(item_ids) < 2:
            continue
        conflict = False
        for left_index, left_id in enumerate(item_ids):
            for right_id in item_ids[left_index + 1 :]:
                overlap = any(
                    math.isclose(
                        left,
                        right,
                        rel_tol=1e-6,
                        abs_tol=1e-9,
                    )
                    for left in values_by_item[left_id]
                    for right in values_by_item[right_id]
                )
                if not overlap:
                    conflict = True
                    break
            if conflict:
                break
        if not conflict:
            continue
        sources = []
        for item_id in item_ids:
            verdict = items[item_id]
            sources.append(
                {
                    "id": item_id,
                    "values": [
                        _pretty_value(value)
                        for value in sorted(set(values_by_item[item_id]))
                    ],
                    "domain": verdict.get("domain", ""),
                    "source_url": verdict.get("source_url", ""),
                }
            )
        conflicts.append(
            {
                "metric": group["metric"],
                "metric_label": group["metric_label"],
                "unit": group["unit"],
                "sources": sources,
            }
        )
        conflicting_ids.update(item_ids)
    for item_id in conflicting_ids:
        verdict = items[item_id]
        if verdict.get("accepted"):
            verdict["accepted"] = False
            reason = "不同来源的同一指标数值冲突"
            if reason not in verdict["reasons"]:
                verdict["reasons"].append(reason)

    accepted_ids: list[str] = []
    accepted_domains: set[str] = set()
    rejected_reasons: dict[str, int] = {}
    for item_id, verdict in items.items():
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
        "conflict": bool(conflicts),
        "conflicts": conflicts,
    }
