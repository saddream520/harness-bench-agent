from __future__ import annotations

import math
import re
from typing import Any

from .verification import VerificationContext, VerifierResult

_CONFLICT_MARKERS = (
    "冲突",
    "不一致",
    "矛盾",
    "分歧",
    "不统一",
    "无法消解",
    "各有",
    "不同来源",
    "conflict",
    "conflicting",
    "contradict",
    "inconsistent",
    "discrepancy",
    "disagree",
)
_NUMBER_RE = re.compile(r"(?<![\d.])-?\d[\d,]*(?:\.\d+)?")


def _to_number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(str(value).replace(",", "").replace("，", ""))
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return number


def _answer_numbers(text: str) -> set[float]:
    values: set[float] = set()
    for match in _NUMBER_RE.finditer(text):
        value = _to_number(match.group(0))
        if value is not None:
            values.add(value)
    return values


def _same_number(left: float, right: float) -> bool:
    return math.isclose(left, right, rel_tol=1e-6, abs_tol=1e-9)


class ResearchConflictVerifier:
    """Require one-sided numeric answers to acknowledge research conflicts.

    The web research gate already detects conflicts between numeric claims.
    This finish-time checks that a conflict in the latest research payload was
    not silently collapsed into a single value.  It intentionally only applies
    when the latest research payload actually records a conflict.
    """

    name = "research_evidence"

    def applies(self, context: VerificationContext) -> bool:
        payload = self._latest_payload(context)
        return bool(payload and payload.get("conflict"))

    def _latest_payload(self, context: VerificationContext) -> dict[str, Any] | None:
        return context.ledger.latest_json("research")

    def verify(self, context: VerificationContext) -> VerifierResult:
        payload = self._latest_payload(context)
        if not payload:
            return VerifierResult(self.name, "passed")
        answer = context.answer or ""
        lowered = answer.lower()
        if any(marker in lowered for marker in _CONFLICT_MARKERS):
            return VerifierResult(
                self.name,
                "passed",
                details={"conflict_acknowledged": True},
            )
        present_numbers = _answer_numbers(answer)
        blockers: list[str] = []
        for group in payload.get("conflicts") or []:
            if not isinstance(group, dict):
                continue
            values: list[float] = []
            for source in group.get("sources") or []:
                if not isinstance(source, dict):
                    continue
                raw_values = source.get("values") or []
                if not isinstance(raw_values, list):
                    raw_values = [raw_values]
                for raw in raw_values:
                    number = _to_number(raw)
                    if number is not None:
                        values.append(number)
            distinct: list[float] = []
            for value in values:
                if not any(_same_number(value, existing) for existing in distinct):
                    distinct.append(value)
            if len(distinct) < 2:
                continue
            present = [
                value
                for value in distinct
                if any(_same_number(value, candidate) for candidate in present_numbers)
            ]
            if not present or len(present) == len(distinct):
                continue
            label = str(
                group.get("metric_label")
                or group.get("metric")
                or "数值指标"
            )
            rendered = "、".join(
                f"{value:g}" for value in sorted(distinct)
            )
            blockers.append(
                f"{label} 存在冲突候选值（{rendered}），但最终回答只采用了"
                f"其中一个值且未标注冲突"
            )
        if not blockers:
            return VerifierResult(self.name, "passed")
        return VerifierResult(
            self.name,
            "blocked",
            tuple(blockers)
            + (
                "请按已有证据交付 partial，或在回答中明确说明同口径候选值"
                "冲突/并列，不能把其中一个值当作无争议结论。",
            ),
            details={"conflict": True},
        )


__all__ = ["ResearchConflictVerifier"]
