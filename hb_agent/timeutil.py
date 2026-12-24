from __future__ import annotations

import calendar
import re
from datetime import date, datetime, timedelta
from typing import Any

_YMD_RE = re.compile(
    r"(?<!\d)((?:19|20)\d{2})\s*(?:[-/.]\s*(\d{1,2})\s*[-/.]\s*(\d{1,2})|"
    r"年\s*(\d{1,2})\s*月\s*(\d{1,2})\s*[日号])"
)
_EN_MONTH_RE = re.compile(
    r"(?i)\b(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|"
    r"Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|"
    r"Nov(?:ember)?|Dec(?:ember)?)\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+"
    r"((?:19|20)\d{2})\b"
)
_EN_DAY_MONTH_RE = re.compile(
    r"(?i)\b(\d{1,2})(?:st|nd|rd|th)?\s+"
    r"(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|"
    r"Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|"
    r"Nov(?:ember)?|Dec(?:ember)?)\.?,?\s+((?:19|20)\d{2})\b"
)
_RELATIVE_RE = re.compile(
    r"(\d+)\s*(分钟|小时|天|日|周|个?月|年)\s*之?前"
)
_CUTOFF_FULL_RE = re.compile(
    r"(?:截至|截止到?|截至到|as\s+of|before|until)\s*[为是:：]?\s*"
    r"((?:19|20)\d{2})\s*[-/.年]\s*(\d{1,2})\s*[-/.月]\s*(\d{1,2})\s*[日号]?",
    re.IGNORECASE,
)
_CUTOFF_MONTH_RE = re.compile(
    r"(?:截至|截止到?|截至到|as\s+of|before|until)\s*[为是:：]?\s*"
    r"((?:19|20)\d{2})\s*年\s*(\d{1,2})\s*月?",
    re.IGNORECASE,
)
_CUTOFF_YEAR_RE = re.compile(
    r"(?:截至|截止到?|截至到|as\s+of|before|until)\s*[为是:：]?\s*"
    r"((?:19|20)\d{2})\s*年\s*(年底|年末|年中|上半年|下半年)?",
    re.IGNORECASE,
)
_CUTOFF_ISO_YEAR_RE = re.compile(
    r"(?:截至|截止到?|截至到|as\s+of|before|until)\s*[为是:：]?\s*"
    r"((?:19|20)\d{2})(?!\d)",
    re.IGNORECASE,
)
_WAYBACK_TIMESTAMP_RE = re.compile(
    r"/web/(\d{14})(?:[a-z]+_)?/", re.IGNORECASE
)
_MONTHS = {
    "jan": 1, "january": 1, "feb": 2, "february": 2,
    "mar": 3, "march": 3, "apr": 4, "april": 4, "may": 5,
    "jun": 6, "june": 6, "jul": 7, "july": 7,
    "aug": 8, "august": 8, "sep": 9, "september": 9,
    "oct": 10, "october": 10, "nov": 11, "november": 11,
    "dec": 12, "december": 12,
}


def _safe_date(year: int, month: int, day: int) -> str:
    try:
        return date(year, month, day).isoformat()
    except ValueError:
        return ""


def _month_end(year: int, month: int) -> str:
    last = calendar.monthrange(year, month)[1]
    return _safe_date(year, month, last)


def normalize_date(value: Any, *, end_of_period: bool = True) -> str:
    """Normalize a date-ish value to YYYY-MM-DD.

    Month-only inputs use the last day of the month and year-only inputs use
    December 31 by default, which is what a cutoff such as “截至 2024 年” means.
    """
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = str(value).strip()
    if not text:
        return ""
    match = re.match(
        r"^((?:19|20)\d{2})[-/.](\d{1,2})[-/.](\d{1,2})(?:[ T].*)?$", text
    )
    if match:
        return _safe_date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    match = re.match(
        r"^((?:19|20)\d{2})年\s*(\d{1,2})月\s*(\d{1,2})[日号]?(?:\s+.*)?$",
        text,
    )
    if match:
        return _safe_date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    match = re.match(r"^((?:19|20)\d{2})[-/.](\d{1,2})$", text)
    if match:
        year, month = int(match.group(1)), int(match.group(2))
        if month < 1 or month > 12:
            return ""
        return _month_end(year, month) if end_of_period else _safe_date(year, month, 1)
    match = re.match(r"^((?:19|20)\d{2})年\s*(\d{1,2})月?$", text)
    if match:
        year, month = int(match.group(1)), int(match.group(2))
        if month < 1 or month > 12:
            return ""
        return _month_end(year, month) if end_of_period else _safe_date(year, month, 1)
    match = re.match(r"^((?:19|20)\d{2})(?:年)?$", text)
    if match:
        year = int(match.group(1))
        return _safe_date(year, 12, 31) if end_of_period else _safe_date(year, 1, 1)
    # Timestamps are occasionally returned instead of ISO strings.
    if re.fullmatch(r"\d{10}", text):
        try:
            return datetime.fromtimestamp(int(text)).date().isoformat()
        except (OverflowError, OSError, ValueError):
            return ""
    return ""


def extract_wayback_timestamp(url: Any) -> str:
    """Return the actual 14-digit snapshot timestamp encoded in a Wayback URL."""
    match = _WAYBACK_TIMESTAMP_RE.search(str(url or ""))
    return match.group(1) if match else ""


def wayback_timestamp_date(timestamp: Any) -> str:
    """Convert an actual Wayback timestamp (or date) to YYYY-MM-DD."""
    digits = re.sub(r"\D", "", str(timestamp or ""))
    if len(digits) < 8:
        return ""
    return normalize_date(
        f"{digits[:4]}-{digits[4:6]}-{digits[6:8]}"
    )


def extract_cutoff_hint(text: str) -> str:
    """Extract an explicit cutoff (截至/截止/as of) from a task statement."""
    if not text:
        return ""
    match = _CUTOFF_FULL_RE.search(text)
    if match:
        return normalize_date(
            f"{match.group(1)}-{match.group(2)}-{match.group(3)}"
        )
    match = _CUTOFF_MONTH_RE.search(text)
    if match:
        return normalize_date(f"{match.group(1)}年{match.group(2)}月")
    match = _CUTOFF_YEAR_RE.search(text)
    if match:
        suffix = match.group(2) or ""
        if suffix == "年中" or suffix == "上半年":
            return _safe_date(int(match.group(1)), 6, 30)
        if suffix == "下半年":
            return _safe_date(int(match.group(1)), 12, 31)
        return normalize_date(match.group(1))
    match = _CUTOFF_ISO_YEAR_RE.search(text)
    if match:
        return normalize_date(match.group(1))
    return ""


def _date_from_match(match: re.Match[str]) -> str:
    if match.group(4) is not None:
        return _safe_date(
            int(match.group(1)), int(match.group(4)), int(match.group(5))
        )
    return _safe_date(
        int(match.group(1)), int(match.group(2)), int(match.group(3))
    )


def extract_date_from_text(text: str) -> str:
    """Find the earliest absolute date in a short text, as YYYY-MM-DD."""
    if not text:
        return ""
    candidates: list[tuple[int, str]] = []
    for match in _YMD_RE.finditer(text):
        value = _date_from_match(match)
        if value:
            candidates.append((match.start(), value))
    for match in _EN_MONTH_RE.finditer(text):
        month = _MONTHS.get(match.group(1).lower().rstrip("."))
        if month:
            value = _safe_date(int(match.group(3)), month, int(match.group(2)))
            if value:
                candidates.append((match.start(), value))
    for match in _EN_DAY_MONTH_RE.finditer(text):
        month = _MONTHS.get(match.group(2).lower().rstrip("."))
        if month:
            value = _safe_date(int(match.group(3)), month, int(match.group(1)))
            if value:
                candidates.append((match.start(), value))
    if not candidates:
        return ""
    candidates.sort(key=lambda item: item[0])
    return candidates[0][1]


def extract_relative_date(text: str, now: datetime | None = None) -> str:
    if not text:
        return ""
    base = (now or datetime.now().astimezone()).date()
    if "前天" in text:
        return (base - timedelta(days=2)).isoformat()
    if "昨天" in text:
        return (base - timedelta(days=1)).isoformat()
    if "今天" in text or "刚刚" in text:
        return base.isoformat()
    match = _RELATIVE_RE.search(text)
    if not match:
        return ""
    amount = int(match.group(1))
    unit = match.group(2)
    if unit in {"分钟", "小时"}:
        return base.isoformat()
    if unit in {"天", "日"}:
        return (base - timedelta(days=amount)).isoformat()
    if unit == "周":
        return (base - timedelta(days=amount * 7)).isoformat()
    if unit in {"月", "个月"}:
        return (base - timedelta(days=amount * 30)).isoformat()
    if unit == "年":
        return (base - timedelta(days=amount * 365)).isoformat()
    return ""


def extract_any_date(text: str) -> str:
    return extract_date_from_text(text) or extract_relative_date(text)


def is_after(date_value: Any, cutoff: Any) -> bool | None:
    left = normalize_date(date_value)
    right = normalize_date(cutoff)
    if not left or not right:
        return None
    return left > right


def today_iso() -> str:
    return datetime.now().astimezone().date().isoformat()
