from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any

from .platform_registry import PlatformRegistry
from .timeutil import normalize_date, today_iso
from .webtools import real_url

MAX_HISTORY_ITEMS = 5000
VALID_MODES = {"point_in_time", "period"}
PERIOD_AGGREGATIONS = {
    "reported",
    "latest",
    "first",
    "max",
    "min",
    "sum",
    "average",
    "count",
}
CHANGE_AGGREGATIONS = {"sum", "average", "count", "max", "min"}


class HistoryError(Exception):
    pass


@dataclass
class Reading:
    value: Decimal
    date: str = ""
    period_start: str = ""
    period_end: str = ""
    source: str = ""
    url: str = ""
    note: str = ""
    unit: str = ""


@dataclass
class Change:
    date: str
    delta: Decimal
    source: str = ""
    url: str = ""
    note: str = ""


@dataclass
class Coverage:
    start: str = ""
    end: str = ""
    complete: bool = False
    provided: bool = False

    def covers(self, start: str, end: str) -> bool:
        return (
            self.complete
            and bool(self.start)
            and bool(self.end)
            and self.start <= start
            and self.end >= end
        )

    def validate(self) -> None:
        if self.complete and (not self.start or not self.end):
            raise HistoryError("complete=true 的 coverage 必须提供 start 和 end")
        if self.start and self.end and self.start > self.end:
            raise HistoryError("coverage.start 不能晚于 coverage.end")

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"complete": self.complete}
        if self.start:
            payload["start"] = self.start
        if self.end:
            payload["end"] = self.end
        return payload


@dataclass
class Candidate:
    value: Decimal
    method: str
    anchor: Reading | None = None
    change_sum: Decimal = Decimal(0)
    change_count: int = 0
    change_first: str = ""
    change_last: str = ""
    change_sources: list[str] = field(default_factory=list)
    direct_readings: list[Reading] = field(default_factory=list)


def _text(value: Any, label: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise HistoryError(f"{label} 必须是字符串")
    return value.strip()


def _date(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HistoryError(f"{label} 必须是日期字符串")
    normalized = normalize_date(value)
    if not normalized:
        raise HistoryError(f"{label} 无法解析为日期: {value}")
    return normalized


def _decimal(value: Any, label: str) -> Decimal:
    if value is None or isinstance(value, bool):
        raise HistoryError(f"{label} 必须是数值")
    try:
        if isinstance(value, str):
            text = value.strip().replace(",", "")
        else:
            text = str(value)
        number = Decimal(text)
    except (InvalidOperation, ValueError):
        raise HistoryError(f"{label} 必须是数值: {value!r}") from None
    if not number.is_finite():
        raise HistoryError(f"{label} 必须是有限数值")
    return number


def _number_text(value: Decimal) -> str:
    if value == value.to_integral_value():
        return str(value.to_integral_value())
    return format(value, "f").rstrip("0").rstrip(".")


def _json_number(value: Decimal) -> int | float:
    if value == value.to_integral_value():
        return int(value.to_integral_value())
    return float(value)


def _json_text(value: Decimal) -> str:
    return _number_text(value)


def _parse_readings(raw: Any) -> list[Reading]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise HistoryError("readings 必须是数组")
    if len(raw) > MAX_HISTORY_ITEMS:
        raise HistoryError(f"readings 数量超过上限 {MAX_HISTORY_ITEMS}")
    result: list[Reading] = []
    for index, item in enumerate(raw):
        prefix = f"readings[{index}]"
        if not isinstance(item, dict):
            raise HistoryError(f"{prefix} 必须是对象")
        if "value" not in item:
            raise HistoryError(f"{prefix}.value 不能为空")
        value = _decimal(item.get("value"), f"{prefix}.value")
        date_text = _text(item.get("date"), f"{prefix}.date")
        period_start_text = _text(
            item.get("period_start"), f"{prefix}.period_start"
        )
        period_end_text = _text(item.get("period_end"), f"{prefix}.period_end")
        if date_text and (period_start_text or period_end_text):
            raise HistoryError(
                f"{prefix} 不能同时提供 date 和 period_start/period_end"
            )
        date_value = _date(date_text, f"{prefix}.date") if date_text else ""
        period_start = ""
        period_end = ""
        if period_start_text or period_end_text:
            if not period_start_text or not period_end_text:
                raise HistoryError(
                    f"{prefix} 必须同时提供 period_start 和 period_end"
                )
            period_start = _date(
                period_start_text, f"{prefix}.period_start"
            )
            period_end = _date(period_end_text, f"{prefix}.period_end")
            if period_start > period_end:
                raise HistoryError(f"{prefix} 的 period_start 晚于 period_end")
        if not date_value and not period_start:
            raise HistoryError(
                f"{prefix} 需要 date，或者同时提供 period_start/period_end"
            )
        result.append(
            Reading(
                value=value,
                date=date_value,
                period_start=period_start,
                period_end=period_end,
                source=_text(item.get("source"), f"{prefix}.source"),
                url=_text(item.get("url"), f"{prefix}.url"),
                note=_text(item.get("note"), f"{prefix}.note"),
                unit=_text(item.get("unit"), f"{prefix}.unit"),
            )
        )
    return result


def _parse_changes(raw: Any) -> list[Change]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise HistoryError("changes 必须是数组")
    if len(raw) > MAX_HISTORY_ITEMS:
        raise HistoryError(f"changes 数量超过上限 {MAX_HISTORY_ITEMS}")
    result: list[Change] = []
    for index, item in enumerate(raw):
        prefix = f"changes[{index}]"
        if not isinstance(item, dict):
            raise HistoryError(f"{prefix} 必须是对象")
        if "delta" not in item:
            raise HistoryError(f"{prefix}.delta 不能为空")
        result.append(
            Change(
                date=_date(item.get("date"), f"{prefix}.date"),
                delta=_decimal(item.get("delta"), f"{prefix}.delta"),
                source=_text(item.get("source"), f"{prefix}.source"),
                url=_text(item.get("url"), f"{prefix}.url"),
                note=_text(item.get("note"), f"{prefix}.note"),
            )
        )
    return result


def _parse_coverage(raw: Any, label: str) -> Coverage:
    if raw is None:
        return Coverage()
    if not isinstance(raw, dict):
        raise HistoryError(f"{label} 必须是对象")
    complete = raw.get("complete")
    if not isinstance(complete, bool):
        raise HistoryError(f"{label}.complete 必须是布尔值")
    start = _text(raw.get("start"), f"{label}.start")
    end = _text(raw.get("end"), f"{label}.end")
    start_value = _date(start, f"{label}.start") if start else ""
    end_value = _date(end, f"{label}.end") if end else ""
    if complete and (not start_value or not end_value):
        raise HistoryError(f"{label} 为 complete=true 时必须提供 start 和 end")
    if start_value and end_value and start_value > end_value:
        raise HistoryError(f"{label}.start 晚于 {label}.end")
    return Coverage(
        start=start_value,
        end=end_value,
        complete=complete,
        provided=True,
    )


def _covers(coverage: Coverage, start: str, end: str) -> bool:
    return coverage.covers(start, end)


def _resolve_unit(top_unit: str, readings: list[Reading]) -> str:
    units = {item.unit for item in readings if item.unit}
    if top_unit:
        for item in readings:
            if item.unit and item.unit != top_unit:
                raise HistoryError(
                    f"单位不一致: 顶层单位为 {top_unit!r}，但存在读数单位 {item.unit!r}"
                )
        return top_unit
    if len(units) > 1:
        raise HistoryError("readings 中存在多个不一致的单位")
    return next(iter(units), "")


def _add_warning(warnings: list[str], message: str) -> None:
    if message and message not in warnings:
        warnings.append(message)


def _reading_evidence(item: Reading) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "type": "reading",
        "value": _json_number(item.value),
    }
    if item.date:
        payload["date"] = item.date
    if item.period_start and item.period_end:
        payload["period_start"] = item.period_start
        payload["period_end"] = item.period_end
    if item.source:
        payload["source"] = item.source
    if item.url:
        payload["url"] = item.url
    if item.note:
        payload["note"] = item.note[:500]
    return payload


def _changes_evidence(
    changes: list[Change], coverage: Coverage | None = None
) -> dict[str, Any]:
    total = sum((item.delta for item in changes), Decimal(0))
    sources = sorted({item.source for item in changes if item.source})
    payload: dict[str, Any] = {
        "type": "changes",
        "count": len(changes),
        "sum": _json_number(total),
    }
    if changes:
        payload["date_range"] = [changes[0].date, changes[-1].date]
    if sources:
        payload["sources"] = sources[:10]
    if coverage is not None and coverage.provided:
        payload["coverage"] = {
            "start": coverage.start,
            "end": coverage.end,
            "complete": coverage.complete,
        }
    return payload


def _candidate_payload(candidate: Candidate) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "value": _json_number(candidate.value),
        "method": candidate.method,
    }
    if candidate.anchor is not None:
        payload["anchor_date"] = candidate.anchor.date
        payload["anchor_value"] = _json_number(candidate.anchor.value)
    if candidate.method == "reading_plus_changes":
        payload["change_count"] = candidate.change_count
        payload["change_sum"] = _json_number(candidate.change_sum)
    if candidate.direct_readings and len(candidate.direct_readings) > 1:
        payload["observation_count"] = len(candidate.direct_readings)
    return payload


class HistoryResolver:
    def __init__(
        self,
        web: Any,
        platform_registry: PlatformRegistry | None = None,
    ) -> None:
        self.web = web
        self.platform_registry = platform_registry or PlatformRegistry.default(web)
        self._platform_cache: dict[
            str, tuple[dict[str, Any] | None, str | None]
        ] = {}

    def _observe_platform(
        self, url: str, metric: str
    ) -> tuple[Reading | None, str | None]:
        normalized = real_url(url)
        if not normalized:
            raise HistoryError("source_url 必须是有效的 http/https URL")
        if normalized in self._platform_cache:
            page, cached_error = self._platform_cache[normalized]
            if cached_error:
                return None, cached_error
        else:
            try:
                observation = self.platform_registry.observe(normalized)
            except Exception as exc:
                message = f"平台当前观测获取失败: {type(exc).__name__}: {exc}"
                self._platform_cache[normalized] = (None, message)
                return None, message
            if not isinstance(observation, dict):
                raise HistoryError("平台观测适配器返回了无效结果")
            status = str(observation.get("status") or "")
            if status != "ok":
                detail = str(observation.get("detail") or status)
                if status == "unsupported":
                    self._platform_cache.pop(normalized, None)
                    raise HistoryError(
                        f"{detail}；请用 web_fetch/run_python 取得证据后以 readings/changes 传入"
                    )
                message = f"平台当前观测获取失败: {detail}"
                self._platform_cache[normalized] = (None, message)
                return None, message
            page = observation
            self._platform_cache[normalized] = (page, None)
        if not isinstance(page, dict):
            raise HistoryError(
                "该 URL 没有可用的平台结构化观测适配器；请用 web_fetch/run_python 取得证据后以 readings/changes 传入"
            )
        metrics = page.get("metrics")
        if not isinstance(metrics, dict) or not metrics:
            raise HistoryError(
                "该平台页面没有可用的结构化指标；不能直接作为历史推导的当前观测"
            )
        labels_raw = page.get("metric_labels")
        labels = labels_raw if isinstance(labels_raw, dict) else {}
        metric_key = self._resolve_metric(metrics, labels, metric)
        try:
            value = _decimal(metrics[metric_key], f"平台指标 {metric_key}")
        except HistoryError:
            raise HistoryError(
                f"平台指标 {metric_key} 不是数值，不能用于历史统计推导"
            ) from None
        observed_at = page.get("observed_at")
        if isinstance(observed_at, str) and observed_at.strip():
            observed_date = normalize_date(observed_at) or today_iso()
        else:
            observed_date = today_iso()
        label = labels.get(metric_key)
        source = str(page.get("source") or "platform-observation")
        note = f"平台当前观测指标 {metric_key}"
        if isinstance(label, str) and label.strip():
            note += f"（{label.strip()}）"
        note += "；该值只代表本次抓取时点，不是历史值"
        reading = Reading(
            value=value,
            date=observed_date,
            source=source,
            url=str(page.get("source_url") or normalized),
            note=note,
        )
        return reading, None

    @staticmethod
    def _resolve_metric(
        metrics: dict[str, Any], labels: dict[str, Any], metric: str
    ) -> str:
        if metric in metrics:
            return metric
        lower = {str(key).lower(): str(key) for key in metrics}
        if metric.lower() in lower:
            return lower[metric.lower()]
        reverse: dict[str, str] = {}
        for key, label in labels.items():
            if str(key) in metrics and isinstance(label, str):
                reverse[label.strip().lower()] = str(key)
        if metric.lower() in reverse:
            return reverse[metric.lower()]
        available = "、".join(
            f"{key}（{labels[key]}）" if isinstance(labels.get(key), str) else str(key)
            for key in metrics
        )
        raise HistoryError(
            f"平台观测不存在指标 {metric!r}；可用指标: {available}"
        )

    def resolve(self, arguments: dict[str, Any]) -> str:
        if not isinstance(arguments, dict):
            raise HistoryError("history 工具参数必须是对象")
        mode = str(arguments.get("mode") or "").strip().lower()
        if mode not in VALID_MODES:
            raise HistoryError(
                "mode 必须是 point_in_time 或 period"
            )
        target = _text(arguments.get("target"), "target")
        if not target:
            raise HistoryError("target 不能为空")
        top_unit = _text(arguments.get("unit"), "unit")

        readings = _parse_readings(arguments.get("readings"))
        changes = _parse_changes(arguments.get("changes"))
        explicit_readings = len(readings)
        explicit_changes = len(changes)

        source_url = _text(arguments.get("source_url"), "source_url")
        metric = _text(arguments.get("metric"), "metric")
        if bool(source_url) != bool(metric):
            raise HistoryError("source_url 与 metric 必须同时提供")
        warnings: list[str] = []
        platform_observation: dict[str, Any] | None = None
        if source_url:
            observation, error = self._observe_platform(source_url, metric)
            if error:
                _add_warning(warnings, error)
            elif observation is not None:
                readings.append(observation)
                platform_observation = _reading_evidence(observation)

        unit = _resolve_unit(top_unit, readings)
        if mode == "point_in_time":
            payload = self._resolve_point(
                target=target,
                arguments=arguments,
                readings=readings,
                changes=changes,
                unit=unit,
                warnings=warnings,
                platform_observation=platform_observation,
            )
        else:
            payload = self._resolve_period(
                target=target,
                arguments=arguments,
                readings=readings,
                changes=changes,
                explicit_readings=explicit_readings,
                explicit_changes=explicit_changes,
                unit=unit,
                warnings=warnings,
                platform_observation=platform_observation,
            )
        return json.dumps(payload, ensure_ascii=False)

    def _resolve_point(
        self,
        *,
        target: str,
        arguments: dict[str, Any],
        readings: list[Reading],
        changes: list[Change],
        unit: str,
        warnings: list[str],
        platform_observation: dict[str, Any] | None,
    ) -> dict[str, Any]:
        as_of = _date(arguments.get("as_of"), "as_of")
        coverage = _parse_coverage(
            arguments.get("changes_coverage"), "changes_coverage"
        )
        for item in readings:
            if not item.date:
                raise HistoryError(
                    "point_in_time 模式的 readings 必须提供 date，不能只有 period_start/period_end"
                )
        base: dict[str, Any] = {
            "mode": "point_in_time",
            "target": target,
            "as_of": as_of,
        }
        if platform_observation is not None:
            base["platform_observation"] = platform_observation

        candidates: list[Candidate] = []
        direct_groups: dict[Decimal, list[Reading]] = {}
        for item in readings:
            if item.date == as_of:
                direct_groups.setdefault(item.value, []).append(item)
        for value, items in direct_groups.items():
            candidates.append(
                Candidate(
                    value=value,
                    method="direct_reading",
                    direct_readings=items,
                )
            )

        for anchor in readings:
            if anchor.date == as_of:
                continue
            anchor_date = date.fromisoformat(anchor.date)
            target_date = date.fromisoformat(as_of)
            if anchor_date < target_date:
                needed_start = (anchor_date + timedelta(days=1)).isoformat()
                needed_end = as_of
            else:
                needed_start = (target_date + timedelta(days=1)).isoformat()
                needed_end = anchor.date
            if not _covers(coverage, needed_start, needed_end):
                continue
            if anchor_date < target_date:
                selected = [
                    item
                    for item in changes
                    if anchor.date < item.date <= as_of
                ]
                candidate_value = anchor.value + sum(
                    (item.delta for item in selected), Decimal(0)
                )
            else:
                selected = [
                    item
                    for item in changes
                    if as_of < item.date <= anchor.date
                ]
                candidate_value = anchor.value - sum(
                    (item.delta for item in selected), Decimal(0)
                )
            change_sum = sum((item.delta for item in selected), Decimal(0))
            sources = sorted({item.source for item in selected if item.source})
            candidate = Candidate(
                value=candidate_value,
                method="reading_plus_changes",
                anchor=anchor,
                change_sum=change_sum,
                change_count=len(selected),
                change_first=selected[0].date if selected else "",
                change_last=selected[-1].date if selected else "",
                change_sources=sources,
            )
            signature = (
                candidate.value,
                candidate.anchor.date,
                candidate.anchor.value,
                candidate.change_sum,
            )
            if not any(
                existing.method == "reading_plus_changes"
                and existing.value == signature[0]
                and existing.anchor is not None
                and existing.anchor.date == signature[1]
                and existing.anchor.value == signature[2]
                and existing.change_sum == signature[3]
                for existing in candidates
            ):
                candidates.append(candidate)

        distinct_values = {item.value for item in candidates}
        if len(distinct_values) > 1:
            base.update(
                {
                    "status": "conflict",
                    "value": None,
                    "missing": ["不同证据推导出的截止日值不一致，不能确认精确值"],
                    "warnings": warnings,
                    "candidates": [
                        _candidate_payload(item)
                        for item in candidates[:40]
                    ],
                }
            )
            if unit:
                base["unit"] = unit
            return base

        if not candidates:
            if not readings:
                reason = f"没有可用于 {as_of} 的读数"
            else:
                reason = (
                    f"缺少 {as_of} 当天的直接读数，且没有可覆盖完整区间的 "
                    "changes_coverage 来从其他日期读数推导"
                )
            base.update(
                {
                    "status": "partial",
                    "value": None,
                    "missing": [reason],
                    "warnings": warnings,
                }
            )
            if unit:
                base["unit"] = unit
            return base

        direct = next(
            (item for item in candidates if item.method == "direct_reading"),
            None,
        )
        if direct is not None:
            evidence = [
                _reading_evidence(item) for item in direct.direct_readings
            ]
            base.update(
                {
                    "status": "exact",
                    "value": _json_number(direct.value),
                    "method": "direct_reading",
                    "formula": (
                        f"截至 {as_of} 的直接读数 = "
                        f"{_number_text(direct.value)}"
                    ),
                    "evidence": evidence,
                    "missing": [],
                    "warnings": warnings,
                }
            )
            if unit:
                base["unit"] = unit
            return base

        chosen = sorted(
            candidates,
            key=lambda item: (
                abs(
                    (
                        date.fromisoformat(item.anchor.date)
                        - date.fromisoformat(as_of)
                    ).days
                ),
                item.anchor.date if item.anchor else "",
            ),
        )[0]
        assert chosen.anchor is not None
        if chosen.anchor.date < as_of:
            selected = [
                item
                for item in changes
                if chosen.anchor.date < item.date <= as_of
            ]
            sign = "+"
            interval = f"{chosen.anchor.date} 之后到 {as_of}"
        else:
            selected = [
                item
                for item in changes
                if as_of < item.date <= chosen.anchor.date
            ]
            sign = "-"
            interval = f"{as_of} 之后到 {chosen.anchor.date}"
        formula = (
            f"{chosen.anchor.date} 读数 {_number_text(chosen.anchor.value)} "
            f"{sign} {interval}净变化 {_number_text(chosen.change_sum)} = "
            f"{_number_text(chosen.value)}"
        )
        base.update(
            {
                "status": "derived",
                "value": _json_number(chosen.value),
                "method": "reading_plus_changes",
                "formula": formula,
                "evidence": [
                    _reading_evidence(chosen.anchor),
                    _changes_evidence(selected, coverage),
                ],
                "missing": [],
                "warnings": warnings,
            }
        )
        if unit:
            base["unit"] = unit
        return base

    def _resolve_period(
        self,
        *,
        target: str,
        arguments: dict[str, Any],
        readings: list[Reading],
        changes: list[Change],
        explicit_readings: int,
        explicit_changes: int,
        unit: str,
        warnings: list[str],
        platform_observation: dict[str, Any] | None,
    ) -> dict[str, Any]:
        period_raw = arguments.get("period")
        if not isinstance(period_raw, dict):
            raise HistoryError("period 模式需要 period.start 和 period.end")
        start = _date(period_raw.get("start"), "period.start")
        end = _date(period_raw.get("end"), "period.end")
        if start > end:
            raise HistoryError("period.start 不能晚于 period.end")
        aggregation = str(arguments.get("aggregation") or "").strip().lower()
        if aggregation not in PERIOD_AGGREGATIONS:
            raise HistoryError(
                "aggregation 必须是 reported/latest/first/max/min/sum/average/count 之一"
            )
        basis_raw = _text(arguments.get("basis"), "basis").lower()
        if basis_raw:
            if basis_raw not in {"readings", "changes"}:
                raise HistoryError("basis 必须是 readings 或 changes")
            basis = basis_raw
        else:
            if explicit_readings > 0 and explicit_changes > 0:
                raise HistoryError(
                    "同时提供 readings 和 changes 时必须明确指定 basis"
                )
            if explicit_changes > 0 and explicit_readings == 0:
                basis = "changes"
            else:
                basis = "readings"
        if aggregation == "reported" and basis == "changes":
            raise HistoryError("reported 聚合只能使用 basis=readings")
        if basis == "changes" and aggregation not in CHANGE_AGGREGATIONS:
            raise HistoryError(
                "basis=changes 只支持 sum/average/count/max/min"
            )

        series_coverage = _parse_coverage(
            arguments.get("series_coverage"), "series_coverage"
        )
        changes_coverage = _parse_coverage(
            arguments.get("changes_coverage"), "changes_coverage"
        )
        base: dict[str, Any] = {
            "mode": "period",
            "target": target,
            "period": {"start": start, "end": end},
            "aggregation": aggregation,
            "basis": basis,
        }
        if platform_observation is not None:
            base["platform_observation"] = platform_observation

        if "platform_observation" in base and aggregation == "reported":
            _add_warning(
                warnings,
                "平台当前观测是日期读数，不参与 reported 报告值聚合",
            )
        if unit:
            base["unit"] = unit

        if aggregation == "reported":
            relevant = [
                item
                for item in readings
                if item.period_start == start and item.period_end == end
            ]
            if not relevant:
                base.update(
                    {
                        "status": "partial",
                        "value": None,
                        "missing": [
                            f"没有 period_start={start} 且 period_end={end} 的报告值"
                        ],
                        "warnings": warnings,
                    }
                )
                return base
            values = {item.value for item in relevant}
            if len(values) > 1:
                base.update(
                    {
                        "status": "conflict",
                        "value": None,
                        "missing": ["同一报告期的多个报告值不一致"],
                        "warnings": warnings,
                        "candidates": [
                            {
                                "value": _json_number(item.value),
                                "source": item.source or item.url,
                            }
                            for item in relevant[:40]
                        ],
                    }
                )
                return base
            value = relevant[0].value
            base.update(
                {
                    "status": "exact",
                    "value": _json_number(value),
                    "method": "reported_period_reading",
                    "formula": (
                        f"报告期 {start} 至 {end} 的报告值 = "
                        f"{_number_text(value)}"
                    ),
                    "evidence": [
                        _reading_evidence(item) for item in relevant
                    ],
                    "missing": [],
                    "warnings": warnings,
                }
            )
            return base

        if basis == "readings":
            if not _covers(series_coverage, start, end):
                base.update(
                    {
                        "status": "partial",
                        "value": None,
                        "missing": [
                            f"缺少覆盖 {start} 至 {end} 的完整 series_coverage，不能保证读数序列完整"
                        ],
                        "warnings": warnings,
                    }
                )
                return base
            dated = [
                item
                for item in readings
                if item.date and start <= item.date <= end
            ]
            if any(item.period_start for item in readings):
                _add_warning(warnings, "period 读数不参与 basis=readings 的序列聚合")
            by_date: dict[str, list[Reading]] = {}
            for item in dated:
                by_date.setdefault(item.date, []).append(item)
            conflict_rows: list[dict[str, Any]] = []
            selected: list[Reading] = []
            for day in sorted(by_date):
                items = by_date[day]
                values = {item.value for item in items}
                if len(values) > 1:
                    conflict_rows.extend(
                        {
                            "date": day,
                            "value": _json_number(item.value),
                            "source": item.source or item.url,
                        }
                        for item in items
                    )
                else:
                    selected.append(items[0])
            if conflict_rows:
                base.update(
                    {
                        "status": "conflict",
                        "value": None,
                        "missing": ["同一日期的多个读数不一致"],
                        "warnings": warnings,
                        "candidates": conflict_rows[:40],
                    }
                )
                return base
            if not selected and aggregation not in {"count", "sum"}:
                base.update(
                    {
                        "status": "partial",
                        "value": None,
                        "missing": [
                            f"期间 {start} 至 {end} 内没有可用于 {aggregation} 的读数"
                        ],
                        "warnings": warnings,
                    }
                )
                return base
            values = [item.value for item in selected]
            if aggregation == "count":
                result_value = Decimal(len(values))
            elif aggregation == "sum":
                result_value = sum(values, Decimal(0))
            elif aggregation == "average":
                result_value = (sum(values, Decimal(0)) / Decimal(len(values))).quantize(
                    Decimal("0.000000000001"), rounding=ROUND_HALF_UP
                )
            elif aggregation == "max":
                result_value = max(values)
            elif aggregation == "min":
                result_value = min(values)
            elif aggregation == "first":
                result_value = values[0]
            else:  # latest
                result_value = values[-1]
            evidence = {
                "type": "series",
                "aggregation": aggregation,
                "count": len(selected),
                "coverage": {
                    "start": series_coverage.start,
                    "end": series_coverage.end,
                    "complete": series_coverage.complete,
                },
                "sources": sorted(
                    {item.source for item in selected if item.source}
                )[:10],
                "sample": [
                    _reading_evidence(item) for item in selected[:5]
                ],
            }
            base.update(
                {
                    "status": "derived",
                    "value": _json_number(result_value),
                    "method": "aggregate_dated_readings",
                    "formula": (
                        f"{aggregation}({len(selected)} 条 {start} 至 {end} 的读数) = "
                        f"{_number_text(result_value)}"
                    ),
                    "evidence": [evidence],
                    "missing": [],
                    "warnings": warnings,
                }
            )
            return base

        # basis == "changes"
        if not _covers(changes_coverage, start, end):
            base.update(
                {
                    "status": "partial",
                    "value": None,
                    "missing": [
                        f"缺少覆盖 {start} 至 {end} 的完整 changes_coverage，不能保证变化记录完整"
                    ],
                    "warnings": warnings,
                }
            )
            return base
        selected_changes = sorted(
            [
                item
                for item in changes
                if start <= item.date <= end
            ],
            key=lambda item: item.date,
        )
        if not selected_changes and aggregation not in {"count", "sum"}:
            base.update(
                {
                    "status": "partial",
                    "value": None,
                    "missing": [
                        f"期间 {start} 至 {end} 内没有可用于 {aggregation} 的变化记录"
                    ],
                    "warnings": warnings,
                }
            )
            return base
        deltas = [item.delta for item in selected_changes]
        if aggregation == "count":
            result_value = Decimal(len(deltas))
        elif aggregation == "sum":
            result_value = sum(deltas, Decimal(0))
        elif aggregation == "average":
            result_value = (sum(deltas, Decimal(0)) / Decimal(len(deltas))).quantize(
                Decimal("0.000000000001"), rounding=ROUND_HALF_UP
            )
        elif aggregation == "max":
            result_value = max(deltas)
        else:
            result_value = min(deltas)
        base.update(
            {
                "status": "derived",
                "value": _json_number(result_value),
                "method": "aggregate_changes",
                "formula": (
                    f"{aggregation}({len(selected_changes)} 条 {start} 至 {end} 的变化) = "
                    f"{_number_text(result_value)}"
                ),
                "evidence": [
                    _changes_evidence(selected_changes, changes_coverage)
                ],
                "missing": [],
                "warnings": warnings,
            }
        )
        return base


HISTORY_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "history",
            "description": (
                "通用历史统计推导工具，不联网搜索，只对传入证据做可复核计算。"
                "point_in_time：给出某日读数 readings 与日变化 changes，以及覆盖所需区间的 changes_coverage，"
                "求 as_of 当天的值时点；日期为日粒度，读数视为当日结束值。"
                "只有 status=exact 或 derived 且 value 非 null 才可用于精确回答；"
                "partial 表示证据不足，conflict 表示证据矛盾，此时 value=null。"
                "period：reported 用 period_start/period_end 的报告值；"
                "latest/first/max/min/sum/average/count 用 basis=readings 的带日期读数序列，"
                "需完整 series_coverage；sum/average/count/max/min 也可用 basis=changes，需完整 changes_coverage。"
                "source_url 与 metric 可通过平台适配器读取今天的当前结构化指标"
                "（例如知乎成员 answer_count、B站 view/like、微博 reposts_count），"
                "它只作为日期为今天的当前观测，不能冒充历史值。"
                "大量 changes 可先由 run_python 写成 JSON 文件，再通过 input_file 传入；"
                "顶层参数会覆盖文件中的同名字段。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": ["point_in_time", "period"],
                        "description": "point_in_time=某日时点值；period=期间指标",
                    },
                    "target": {"type": "string", "description": "要统计的指标名称"},
                    "as_of": {
                        "type": "string",
                        "description": "point_in_time 的截止日期 YYYY-MM-DD（含当天）",
                    },
                    "period": {
                        "type": "object",
                        "properties": {
                            "start": {"type": "string", "description": "开始日期，含当天"},
                            "end": {"type": "string", "description": "结束日期，含当天"},
                        },
                        "required": ["start", "end"],
                        "description": "period 模式的统计期间",
                    },
                    "aggregation": {
                        "type": "string",
                        "enum": [
                            "reported",
                            "latest",
                            "first",
                            "max",
                            "min",
                            "sum",
                            "average",
                            "count",
                        ],
                        "description": "period 模式的聚合方式；reported=直接使用报告值",
                    },
                    "basis": {
                        "type": "string",
                        "enum": ["readings", "changes"],
                        "description": "period 模式使用读数序列还是变化序列",
                    },
                    "unit": {"type": "string", "description": "结果单位，例如 个、美元"},
                    "source_url": {
                        "type": "string",
                        "description": "平台页面/成员 URL，用于读取今天的当前指标作为一条读数",
                    },
                    "metric": {
                        "type": "string",
                        "description": "平台指标名或标签，如 answer_count / 回答数；必须与 source_url 同时提供",
                    },
                    "input_file": {
                        "type": "string",
                        "description": "可选 JSON 文件路径，文件内容为本工具参数对象；顶层参数覆盖文件字段",
                    },
                    "readings": {
                        "type": "array",
                        "description": "历史读数。每个读数要么有 date（日末读数值），要么同时有 period_start+period_end 的报告值",
                        "items": {
                            "type": "object",
                            "properties": {
                                "date": {"type": "string"},
                                "value": {"type": "number"},
                                "period_start": {"type": "string"},
                                "period_end": {"type": "string"},
                                "unit": {"type": "string"},
                                "source": {"type": "string"},
                                "url": {"type": "string"},
                                "note": {"type": "string"},
                            },
                            "required": ["value"],
                        },
                    },
                    "changes": {
                        "type": "array",
                        "description": "按日期记录的净变化（正数增加、负数减少），日期为变化生效的日末",
                        "items": {
                            "type": "object",
                            "properties": {
                                "date": {"type": "string"},
                                "delta": {"type": "number"},
                                "source": {"type": "string"},
                                "url": {"type": "string"},
                                "note": {"type": "string"},
                            },
                            "required": ["date", "delta"],
                        },
                    },
                    "series_coverage": {
                        "type": "object",
                        "description": "读数序列的覆盖范围；complete=true 时必须提供 start/end",
                        "properties": {
                            "start": {"type": "string"},
                            "end": {"type": "string"},
                            "complete": {"type": "boolean"},
                        },
                        "required": ["complete"],
                    },
                    "changes_coverage": {
                        "type": "object",
                        "description": "变化记录的覆盖范围；complete=true 时必须提供 start/end",
                        "properties": {
                            "start": {"type": "string"},
                            "end": {"type": "string"},
                            "complete": {"type": "boolean"},
                        },
                        "required": ["complete"],
                    },
                },
                "required": ["mode", "target"],
            },
        },
    }
]
