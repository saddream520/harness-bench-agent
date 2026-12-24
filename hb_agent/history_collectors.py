"""Collector interface for independent historical evidence collection.

The collector only turns external sources into dated readings/changes and
explicit coverage declarations.  It must never present a current observation as
the value at an earlier cutoff date.  `HistoryResolver` remains the authority
that derives a value from the collected evidence.
"""
from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .history import (
    CHANGE_AGGREGATIONS,
    PERIOD_AGGREGATIONS,
    VALID_MODES,
    Change,
    Coverage,
    HistoryError,
    HistoryResolver,
    Reading,
    _decimal,
    _json_number,
    _parse_changes,
    _parse_coverage,
    _parse_readings,
)
from .timeutil import normalize_date


def _as_text(value: Any, label: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise HistoryError(f"{label} 必须是字符串")
    return value.strip()


def _as_date(value: Any, label: str) -> str:
    text = _as_text(value, label)
    normalized = normalize_date(text) if text else ""
    if not normalized:
        raise HistoryError(f"{label} 必须是有效日期: {value!r}")
    return normalized


@dataclass(frozen=True)
class HistoryQuery:
    """A normalized request for historical evidence.

    Platform/platform identity fields are optional now and give future
    collectors a stable place for routing without changing the evidence schema.
    """

    mode: str
    target: str
    as_of: str = ""
    metric: str = ""
    unit: str = ""
    period_start: str = ""
    period_end: str = ""
    aggregation: str = ""
    basis: str = ""
    platform: str = ""
    subject_url: str = ""

    def __post_init__(self) -> None:
        mode = _as_text(self.mode, "mode").lower()
        if mode not in VALID_MODES:
            raise HistoryError("mode 必须是 point_in_time 或 period")
        target = _as_text(self.target, "target")
        if not target:
            raise HistoryError("target 不能为空")
        metric = _as_text(self.metric, "metric")
        unit = _as_text(self.unit, "unit")
        platform = _as_text(self.platform, "platform")
        subject_url = _as_text(self.subject_url, "subject_url")
        as_of = _as_date(self.as_of, "as_of") if self.as_of else ""
        period_start = (
            _as_date(self.period_start, "period_start")
            if self.period_start
            else ""
        )
        period_end = (
            _as_date(self.period_end, "period_end")
            if self.period_end
            else ""
        )
        aggregation = _as_text(self.aggregation, "aggregation").lower()
        basis = _as_text(self.basis, "basis").lower()
        if mode == "point_in_time":
            if not as_of:
                raise HistoryError("point_in_time 查询必须提供 as_of")
            if period_start or period_end or aggregation or basis:
                raise HistoryError(
                    "point_in_time 查询不能同时指定 period/aggregation/basis"
                )
        else:
            if as_of:
                raise HistoryError("period 查询不能指定 as_of")
            if not period_start or not period_end:
                raise HistoryError(
                    "period 查询必须提供 period_start 和 period_end"
                )
            if period_start > period_end:
                raise HistoryError("period_start 不能晚于 period_end")
            if aggregation not in PERIOD_AGGREGATIONS:
                raise HistoryError(
                    "period 查询的 aggregation 必须是合法聚合方式"
                )
            if basis not in {"readings", "changes"}:
                raise HistoryError("period 查询必须明确 basis=readings 或 changes")
            if basis == "changes" and aggregation not in CHANGE_AGGREGATIONS:
                raise HistoryError("basis=changes 只支持 sum/average/count/max/min")
        object.__setattr__(self, "mode", mode)
        object.__setattr__(self, "target", target)
        object.__setattr__(self, "metric", metric)
        object.__setattr__(self, "unit", unit)
        object.__setattr__(self, "platform", platform)
        object.__setattr__(self, "subject_url", subject_url)
        object.__setattr__(self, "as_of", as_of)
        object.__setattr__(self, "period_start", period_start)
        object.__setattr__(self, "period_end", period_end)
        object.__setattr__(self, "aggregation", aggregation)
        object.__setattr__(self, "basis", basis)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "mode": self.mode,
            "target": self.target,
        }
        for key in (
            "metric",
            "unit",
            "as_of",
            "aggregation",
            "basis",
            "platform",
            "subject_url",
        ):
            value = getattr(self, key)
            if value:
                payload[key] = value
        if self.mode == "period":
            payload["period_start"] = self.period_start
            payload["period_end"] = self.period_end
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "HistoryQuery":
        if not isinstance(payload, dict):
            raise HistoryError("history query 必须是对象")
        period = payload.get("period")
        if period is not None and not isinstance(period, dict):
            raise HistoryError("query.period 必须是对象")
        period = period or {}
        return cls(
            mode=payload.get("mode", ""),
            target=payload.get("target", ""),
            metric=payload.get("metric", ""),
            unit=payload.get("unit", ""),
            as_of=payload.get("as_of", ""),
            period_start=payload.get("period_start", "")
            or period.get("start", ""),
            period_end=payload.get("period_end", "") or period.get("end", ""),
            aggregation=payload.get("aggregation", ""),
            basis=payload.get("basis", ""),
            platform=payload.get("platform", ""),
            subject_url=payload.get("subject_url", ""),
        )


@dataclass
class HistoryEvidence:
    readings: list[Reading] = field(default_factory=list)
    changes: list[Change] = field(default_factory=list)
    series_coverage: Coverage | None = None
    changes_coverage: Coverage | None = None
    warnings: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def validate(self) -> None:
        for label, value in (
            ("readings", self.readings),
            ("changes", self.changes),
        ):
            if not isinstance(value, list):
                raise HistoryError(f"{label} 必须是数组")
        for index, reading in enumerate(self.readings):
            if not isinstance(reading, Reading):
                raise HistoryError(f"readings[{index}] 必须是 Reading")
            number = _decimal(reading.value, f"readings[{index}].value")
            if not number.is_finite():
                raise HistoryError(f"readings[{index}].value 必须是有限数值")
            if reading.date:
                if not normalize_date(reading.date):
                    raise HistoryError(f"readings[{index}].date 不是有效日期")
            if reading.period_start or reading.period_end:
                if not reading.period_start or not reading.period_end:
                    raise HistoryError(
                        f"readings[{index}] 必须同时提供 period_start 和 period_end"
                    )
                if reading.date:
                    raise HistoryError(
                        f"readings[{index}] 不能同时提供 date 和期间"
                    )
                if not normalize_date(reading.period_start):
                    raise HistoryError(
                        f"readings[{index}].period_start 不是有效日期"
                    )
                if not normalize_date(reading.period_end):
                    raise HistoryError(
                        f"readings[{index}].period_end 不是有效日期"
                    )
                if reading.period_start > reading.period_end:
                    raise HistoryError(
                        f"readings[{index}] 的 period_start 晚于 period_end"
                    )
            if not reading.date and not reading.period_start:
                raise HistoryError(
                    f"readings[{index}] 需要 date 或 period_start/period_end"
                )
        for index, change in enumerate(self.changes):
            if not isinstance(change, Change):
                raise HistoryError(f"changes[{index}] 必须是 Change")
            if not normalize_date(change.date):
                raise HistoryError(f"changes[{index}].date 不是有效日期")
            number = _decimal(change.delta, f"changes[{index}].delta")
            if not number.is_finite():
                raise HistoryError(f"changes[{index}].delta 必须是有限数值")
        for name, coverage in (
            ("series_coverage", self.series_coverage),
            ("changes_coverage", self.changes_coverage),
        ):
            if coverage is not None:
                if not isinstance(coverage, Coverage):
                    raise HistoryError(f"{name} 必须是 Coverage")
                coverage.validate()
        for label, values in (
            ("warnings", self.warnings),
            ("missing", self.missing),
            ("sources", self.sources),
        ):
            if not isinstance(values, list) or not all(
                isinstance(item, str) for item in values
            ):
                raise HistoryError(f"{label} 必须是字符串数组")

    def to_arguments(self, query: HistoryQuery) -> dict[str, Any]:
        if not isinstance(query, HistoryQuery):
            raise HistoryError("query 必须是 HistoryQuery")
        self.validate()
        arguments: dict[str, Any] = {
            "mode": query.mode,
            "target": query.target,
        }
        arguments["readings"] = [
            _reading_argument(reading) for reading in self.readings
        ]
        arguments["changes"] = [_change_argument(change) for change in self.changes]
        if self.series_coverage is not None:
            arguments["series_coverage"] = self.series_coverage.as_dict()
        if self.changes_coverage is not None:
            arguments["changes_coverage"] = self.changes_coverage.as_dict()
        if query.mode == "point_in_time":
            arguments["as_of"] = query.as_of
        else:
            arguments["period"] = {
                "start": query.period_start,
                "end": query.period_end,
            }
            arguments["aggregation"] = query.aggregation
            arguments["basis"] = query.basis
        units = sorted({item.unit for item in self.readings if item.unit})
        if query.unit:
            if any(unit != query.unit for unit in units):
                raise HistoryError(
                    f"查询单位 {query.unit!r} 与读数单位 {units!r} 不一致"
                )
            arguments["unit"] = query.unit
        elif len(units) == 1:
            arguments["unit"] = units[0]
        return arguments

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "HistoryEvidence":
        if not isinstance(payload, dict):
            raise HistoryError("history evidence 必须是对象")
        data = payload.get("evidence", payload)
        if not isinstance(data, dict):
            raise HistoryError("evidence 必须是对象")
        series_raw = data.get("series_coverage")
        changes_raw = data.get("changes_coverage")
        evidence = cls(
            readings=_parse_readings(data.get("readings")),
            changes=_parse_changes(data.get("changes")),
            series_coverage=(
                _parse_coverage(series_raw, "series_coverage")
                if series_raw is not None
                else None
            ),
            changes_coverage=(
                _parse_coverage(changes_raw, "changes_coverage")
                if changes_raw is not None
                else None
            ),
            warnings=list(data.get("warnings") or []),
            missing=list(data.get("missing") or []),
            sources=list(data.get("sources") or []),
        )
        evidence.validate()
        return evidence


def _reading_argument(reading: Reading) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "value": _json_number(_decimal(reading.value, "reading.value")),
    }
    for key in (
        "date",
        "period_start",
        "period_end",
        "source",
        "url",
        "note",
        "unit",
    ):
        value = getattr(reading, key)
        if value:
            payload[key] = value
    return payload


def _change_argument(change: Change) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "date": change.date,
        "delta": _json_number(_decimal(change.delta, "change.delta")),
    }
    for key in ("source", "url", "note"):
        value = getattr(change, key)
        if value:
            payload[key] = value
    return payload


class HistoryCollector(ABC):
    """Source-specific adapter that returns evidence, not a final answer."""

    name: str = ""

    @abstractmethod
    def collect(self, query: HistoryQuery) -> HistoryEvidence:
        raise NotImplementedError


class FixtureHistoryCollector(HistoryCollector):
    """A deterministic collector backed by a JSON fixture for tests and demos."""

    def __init__(
        self,
        name: str,
        query: HistoryQuery,
        evidence: HistoryEvidence,
    ) -> None:
        if not isinstance(name, str) or not name.strip():
            raise HistoryError("collector name 不能为空")
        self.name = name.strip()
        self.query = query
        self.evidence = evidence

    @classmethod
    def from_dict(cls, name: str, payload: dict[str, Any]) -> "FixtureHistoryCollector":
        if not isinstance(payload, dict):
            raise HistoryError("fixture 必须是对象")
        query_payload = payload.get("query")
        evidence_payload = payload.get("evidence", payload)
        if not isinstance(query_payload, dict) or not isinstance(
            evidence_payload, dict
        ):
            raise HistoryError("fixture 必须包含对象 query 和 evidence")
        return cls(
            name=name,
            query=HistoryQuery.from_dict(query_payload),
            evidence=HistoryEvidence.from_dict(evidence_payload),
        )

    @classmethod
    def from_file(cls, name: str, path: str | Path) -> "FixtureHistoryCollector":
        file_path = Path(path)
        try:
            payload = json.loads(file_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise HistoryError(f"无法读取历史 fixture {file_path}: {exc}") from None
        return cls.from_dict(name, payload)

    def collect(self, query: HistoryQuery) -> HistoryEvidence:
        if not isinstance(query, HistoryQuery):
            raise HistoryError("query 必须是 HistoryQuery")
        if query != self.query:
            raise HistoryError(
                f"fixture collector {self.name!r} 不支持该查询（查询不匹配）"
            )
        return self.evidence


class HistoryCollectorRegistry:
    def __init__(self) -> None:
        self._collectors: dict[str, HistoryCollector] = {}

    def register(self, collector: HistoryCollector) -> None:
        if not isinstance(collector, HistoryCollector):
            raise HistoryError("collector 必须实现 HistoryCollector 接口")
        name = collector.name.strip() if isinstance(collector.name, str) else ""
        if not name:
            raise HistoryError("collector.name 不能为空")
        if name in self._collectors:
            raise HistoryError(f"collector {name!r} 已注册")
        self._collectors[name] = collector

    def names(self) -> list[str]:
        return sorted(self._collectors)

    def get(self, name: str) -> HistoryCollector:
        collector = self._collectors.get(name)
        if collector is None:
            available = "、".join(self.names()) or "无"
            raise HistoryError(
                f"未知的历史 collector {name!r}；可用 collector: {available}"
            )
        return collector

    def collect(self, name: str, query: HistoryQuery) -> HistoryEvidence:
        evidence = self.get(name).collect(query)
        if not isinstance(evidence, HistoryEvidence):
            raise HistoryError(
                f"collector {name!r} 返回了无效的历史证据对象"
            )
        evidence.validate()
        return evidence


def apply_evidence_findings(
    payload: dict[str, Any], evidence: HistoryEvidence
) -> dict[str, Any]:
    """Merge collector diagnostics and make declared gaps fail closed."""
    warnings = list(payload.get("warnings") or [])
    missing = list(payload.get("missing") or [])
    for item in evidence.warnings:
        if item not in warnings:
            warnings.append(item)
    for item in evidence.missing:
        if item not in missing:
            missing.append(item)
    if warnings:
        payload["warnings"] = warnings
    if missing:
        payload["missing"] = missing
    if evidence.missing and payload.get("status") in {"exact", "derived"}:
        payload["status"] = "partial"
        payload["value"] = None
        payload.pop("formula", None)
        payload["method"] = "incomplete_collection"
    return payload


def resolve_collected_evidence(
    resolver: HistoryResolver,
    query: HistoryQuery,
    evidence: HistoryEvidence,
) -> dict[str, Any]:
    """Resolve collected evidence and carry collector gaps into the result.

    A collector-declared missing gap must never leave an exact/derived value in
    the result, even when the supplied coverage happened to look complete.
    """
    findings = evidence.to_arguments(query)
    try:
        payload = json.loads(resolver.resolve(findings))
    except (TypeError, ValueError) as exc:
        raise HistoryError(f"历史推导返回了无效 JSON: {exc}") from None
    if not isinstance(payload, dict):
        raise HistoryError("历史推导返回了无效结果")
    return apply_evidence_findings(payload, evidence)
