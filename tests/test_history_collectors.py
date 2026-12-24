from __future__ import annotations

import unittest
from decimal import Decimal
from pathlib import Path

from hb_agent.history import (
    Change,
    Coverage,
    HistoryError,
    HistoryResolver,
    Reading,
)
from hb_agent.history_collectors import (
    FixtureHistoryCollector,
    HistoryCollector,
    HistoryCollectorRegistry,
    HistoryEvidence,
    HistoryQuery,
    resolve_collected_evidence,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "history"


class HistoryCollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.resolver = HistoryResolver(object())

    def _registry(self, collector: HistoryCollector) -> HistoryCollectorRegistry:
        registry = HistoryCollectorRegistry()
        registry.register(collector)
        return registry

    def test_fixture_collector_declares_complete_coverage_and_derives_value(self) -> None:
        collector = FixtureHistoryCollector.from_file(
            "fixture_point", FIXTURES / "point_in_time_complete.json"
        )
        registry = self._registry(collector)
        evidence = registry.collect("fixture_point", collector.query)
        self.assertIsNotNone(evidence.changes_coverage)
        self.assertTrue(evidence.changes_coverage.complete)
        self.assertTrue(
            evidence.changes_coverage.covers("2026-12-10", "2026-12-20")
        )
        arguments = evidence.to_arguments(collector.query)
        self.assertEqual(arguments["as_of"], "2026-12-09")
        self.assertEqual(arguments["unit"], "个")
        result = resolve_collected_evidence(
            self.resolver, collector.query, evidence
        )
        self.assertEqual(result["status"], "derived")
        self.assertEqual(result["value"], 87)
        self.assertEqual(result["unit"], "个")
        self.assertEqual(result["method"], "reading_plus_changes")
        self.assertIn("2026-12-20", result["formula"])

    def test_incomplete_coverage_never_returns_cutoff_value(self) -> None:
        collector = FixtureHistoryCollector.from_file(
            "fixture_incomplete",
            FIXTURES / "point_in_time_incomplete.json",
        )
        evidence = self._registry(collector).collect(
            "fixture_incomplete", collector.query
        )
        self.assertFalse(evidence.changes_coverage.complete)
        result = resolve_collected_evidence(
            self.resolver, collector.query, evidence
        )
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["value"])
        self.assertTrue(result["missing"])
        self.assertTrue(any("缺少" in item for item in result["missing"]))

    def test_declared_gap_downgrades_direct_reading(self) -> None:
        query = HistoryQuery(
            mode="point_in_time",
            target="某账号粉丝数",
            metric="follower_count",
            unit="个",
            as_of="2026-12-09",
        )
        evidence = HistoryEvidence(
            readings=[
                Reading(
                    value=Decimal("123"),
                    date="2026-12-09",
                    source="fixture",
                    url="https://example.test/snapshot",
                    unit="个",
                )
            ],
            missing=["快照未完成校验"],
        )
        result = resolve_collected_evidence(self.resolver, query, evidence)
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["value"])
        self.assertEqual(result["method"], "incomplete_collection")
        self.assertNotIn("formula", result)
        self.assertIn("快照未完成校验", result["missing"])

    def test_period_collector_arguments_preserve_basis_and_coverage(self) -> None:
        query = HistoryQuery(
            mode="period",
            target="某账号粉丝数",
            metric="follower_count",
            period_start="2026-12-10",
            period_end="2026-12-20",
            aggregation="max",
            basis="changes",
        )
        evidence = HistoryEvidence(
            changes=[
                Change(date="2026-12-10", delta=Decimal("5")),
                Change(date="2026-12-20", delta=Decimal("9")),
            ],
            changes_coverage=Coverage(
                start="2026-12-10",
                end="2026-12-20",
                complete=True,
                provided=True,
            ),
        )
        arguments = evidence.to_arguments(query)
        self.assertEqual(arguments["mode"], "period")
        self.assertEqual(arguments["aggregation"], "max")
        self.assertEqual(arguments["basis"], "changes")
        result = resolve_collected_evidence(self.resolver, query, evidence)
        self.assertEqual(result["status"], "derived")
        self.assertEqual(result["value"], 9)
        self.assertEqual(result["method"], "aggregate_changes")

    def test_fixture_query_mismatch_is_rejected(self) -> None:
        collector = FixtureHistoryCollector.from_file(
            "fixture_point", FIXTURES / "point_in_time_complete.json"
        )
        other = HistoryQuery(
            mode="point_in_time",
            target="某账号粉丝数",
            metric="follower_count",
            as_of="2026-12-08",
        )
        with self.assertRaisesRegex(HistoryError, "查询不匹配"):
            collector.collect(other)

    def test_invalid_coverage_is_rejected_at_interface_boundary(self) -> None:
        with self.assertRaisesRegex(HistoryError, "complete=true"):
            HistoryEvidence.from_dict(
                {
                    "readings": [
                        {"date": "2026-12-09", "value": 1, "unit": "个"}
                    ],
                    "changes_coverage": {"complete": True},
                }
            )

    def test_query_requires_cutoff_and_explicit_period_basis(self) -> None:
        with self.assertRaisesRegex(HistoryError, "as_of"):
            HistoryQuery(mode="point_in_time", target="某账号粉丝数")
        with self.assertRaisesRegex(HistoryError, "basis"):
            HistoryQuery(
                mode="period",
                target="某账号粉丝数",
                period_start="2026-12-10",
                period_end="2026-12-20",
                aggregation="max",
            )
        with self.assertRaisesRegex(HistoryError, "basis=changes"):
            HistoryQuery(
                mode="period",
                target="某账号粉丝数",
                period_start="2026-12-10",
                period_end="2026-12-20",
                aggregation="reported",
                basis="changes",
            )

    def test_registry_rejects_duplicates_unknown_and_invalid_evidence(self) -> None:
        collector = FixtureHistoryCollector.from_file(
            "fixture_point", FIXTURES / "point_in_time_complete.json"
        )
        registry = self._registry(collector)
        with self.assertRaisesRegex(HistoryError, "已注册"):
            registry.register(collector)
        with self.assertRaisesRegex(HistoryError, "未知的历史 collector"):
            registry.get("missing")

        class BadCollector(HistoryCollector):
            name = "bad"

            def collect(self, query: HistoryQuery):
                return {"status": "exact", "value": 1}

        bad_registry = self._registry(BadCollector())
        with self.assertRaisesRegex(HistoryError, "无效的历史证据对象"):
            bad_registry.collect("bad", collector.query)


if __name__ == "__main__":
    unittest.main()
