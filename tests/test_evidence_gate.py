from __future__ import annotations

import unittest

from hb_agent.evidence_gate import (
    assess_evidence,
    assess_item,
    build_profile,
    content_checks,
    is_official_host,
)


class EvidenceGateTests(unittest.TestCase):
    def test_numeric_question_requires_number_in_fetched_body(self) -> None:
        profile = build_profile(
            "2024年春节档票房是多少",
            "2024年春节档票房",
            "2024-02-18",
        )
        self.assertTrue(profile["requires_numeric"])
        self.assertFalse(profile["requires_date"])
        item = {
            "id": "E1",
            "title": "2024年春节档总票房",
            "url": "https://news.example.com/a",
            "domain": "news.example.com",
            "trust": "news",
            "platform": "",
            "fetched": True,
            "published_at": "2024-02-18",
            "excerpt": "春节档电影市场观察显示，春节档影片供给丰富，观众口碑良好。",
        }
        verdict = assess_item(profile, item)
        self.assertFalse(verdict["accepted"])
        self.assertIn("正文未包含所求数值", verdict["reasons"])

        item["excerpt"] = "2024年春节档总票房80.16亿元，观影人次1.63亿。"
        verdict = assess_item(profile, item)
        self.assertTrue(verdict["accepted"], verdict)

    def test_authoritative_question_prefers_official_or_requested_platform(self) -> None:
        question = (
            "请根据索引图找到联合国教科文组织世界遗产中心的项目页面。"
            "查出列入世界遗产名录的年份、该项目的名录编号，以及项目说明中"
            "提到的、描述理想都城布局的那部中国古籍。"
        )
        profile = build_profile(
            question,
            "联合国教科文组织世界遗产中心 项目页面 世界遗产名录 年份 名录编号 中国古籍",
            "2026-12-09",
        )
        self.assertTrue(profile["requires_authoritative"])
        self.assertTrue(profile["requires_date"])
        base = {
            "id": "E1",
            "title": "世界遗产中心项目页面",
            "fetched": True,
            "published_at": "2016-07-15",
            "excerpt": (
                "该项目页面介绍，2016年列入世界遗产名录，名录编号1262，"
                "项目说明提到《考工记》描述的理想都城布局。"
            ),
        }
        unofficial = {
            **base,
            "url": "https://news.example.com/unesco",
            "domain": "news.example.com",
            "trust": "news",
            "platform": "",
        }
        verdict = assess_item(profile, unofficial)
        self.assertFalse(verdict["accepted"])
        self.assertIn("来源未达到题目要求的官方/权威口径", verdict["reasons"])

        official = {
            **base,
            "url": "https://whc.unesco.org/en/list/1234/",
            "domain": "whc.unesco.org",
            "trust": "third-party",
            "platform": "",
        }
        verdict = assess_item(profile, official)
        self.assertTrue(verdict["accepted"], verdict)

        platform_profile = build_profile(
            "哔哩哔哩官方账号的粉丝数是多少",
            "哔哩哔哩官方账号 粉丝数",
            platforms=("bilibili",),
        )
        platform_item = {
            "id": "E1",
            "title": "哔哩哔哩官方账号",
            "url": "https://space.bilibili.com/2",
            "domain": "bilibili.com",
            "trust": "primary-api",
            "platform": "bilibili",
            "fetched": True,
            "observed_at": "2026-12-20",
            "excerpt": "粉丝数 4084998 个",
        }
        verdict = assess_item(platform_profile, platform_item)
        self.assertTrue(verdict["accepted"], verdict)

    def test_cutoff_requires_verifiable_date_not_after_as_of(self) -> None:
        profile = build_profile(
            "截至2026年12月9日，A的累计值是多少",
            "截至2026年12月9日 A的累计值",
            "2026-12-09",
        )
        base = {
            "id": "E1",
            "title": "A 累计值",
            "url": "https://example.com/a",
            "domain": "example.com",
            "trust": "third-party",
            "platform": "",
            "fetched": True,
            "content_checks": {
                "subject_match": True,
                "has_number": True,
                "has_date": True,
            },
            "excerpt": "A 的累计值为 100 个。",
        }
        late = {**base, "published_at": "2026-12-15"}
        verdict = assess_item(profile, late)
        self.assertFalse(verdict["accepted"])
        self.assertIn("可核验日期晚于截止日且无合规历史快照", verdict["reasons"])

        snapshot = {**late, "archive_snapshot": "20261205"}
        verdict = assess_item(profile, snapshot)
        self.assertTrue(verdict["accepted"], verdict)

        no_date = {**base}
        verdict = assess_item(profile, no_date)
        self.assertFalse(verdict["accepted"])
        self.assertIn("缺少可核验的发布日期或历史快照", verdict["reasons"])

    def test_explicit_site_and_unfetched_evidence_are_enforced(self) -> None:
        profile = build_profile(
            "site:zhihu.com 的某页面内容",
            "site:zhihu.com 的某页面内容",
        )
        self.assertEqual(profile["explicit_sites"], ["zhihu.com"])
        item = {
            "id": "E1",
            "title": "某页面",
            "url": "https://example.com/a",
            "domain": "example.com",
            "trust": "third-party",
            "platform": "",
            "fetched": True,
            "content_checks": {
                "subject_match": True,
                "has_number": True,
                "has_date": True,
            },
            "excerpt": "内容",
        }
        verdict = assess_item(profile, item)
        self.assertFalse(verdict["accepted"])
        self.assertIn("来源不在题目指定站点", verdict["reasons"])

        unfetched = {
            **item,
            "url": "https://www.zhihu.com/question/1",
            "domain": "zhihu.com",
            "fetched": False,
        }
        verdict = assess_item(profile, unfetched)
        self.assertFalse(verdict["accepted"])
        self.assertIn("未取得原文正文", verdict["reasons"])

    def test_assess_evidence_aggregates_accepted_items(self) -> None:
        profile = build_profile(
            "2024年春节档票房是多少",
            "2024年春节档票房",
        )
        checks = content_checks(
            profile, "2024年春节档总票房80.16亿元，观影人次1.63亿。"
        )
        evidence = [
            {
                "id": "E1",
                "title": "2024年春节档总票房",
                "url": "https://news.example.com/a",
                "domain": "news.example.com",
                "trust": "news",
                "platform": "",
                "fetched": True,
                "observed_at": "2024-02-18",
                "content_checks": checks,
                "excerpt": "2024年春节档总票房80.16亿元，观影人次1.63亿。",
            },
            {
                "id": "E2",
                "title": "2024年春节档票房收官",
                "url": "https://www.163.com/b",
                "domain": "163.com",
                "trust": "news",
                "platform": "",
                "fetched": False,
                "snippet": "2024年春节档票房80.51亿元。",
            },
        ]
        result = assess_evidence(profile, evidence)
        self.assertEqual(result["accepted_ids"], ["E1"])
        self.assertEqual(result["accepted_domains"], ["news.example.com"])
        self.assertTrue(result["items"]["E1"]["accepted"])
        self.assertFalse(result["items"]["E2"]["accepted"])
        self.assertGreaterEqual(result["rejected_reason_counts"].get("未取得原文正文", 0), 1)

    def test_official_hosts_include_international_organizations(self) -> None:
        self.assertTrue(is_official_host("whc.unesco.org"))
        self.assertTrue(is_official_host("www.bipm.org"))
        self.assertTrue(is_official_host("www.rfc-editor.org"))
        self.assertTrue(is_official_host("www.moe.gov.cn"))
        self.assertFalse(is_official_host("news.example.com"))
        self.assertFalse(is_official_host("notgov.example.com"))

    def test_numeric_claim_requires_subject_metric_unit_and_observed_date(self) -> None:
        profile = build_profile(
            "2024年春节档票房是多少",
            "2024年春节档票房",
        )
        base = {
            "id": "E1",
            "title": "2024年春节档总票房",
            "url": "https://news.example.com/a",
            "domain": "news.example.com",
            "trust": "news",
            "platform": "",
            "fetched": True,
            "observed_at": "2024-02-18",
        }
        no_unit = {**base, "excerpt": "2024年春节档票房80.16"}
        verdict = assess_item(profile, no_unit)
        self.assertFalse(verdict["accepted"])
        self.assertEqual(verdict["numeric_claims"], [])
        self.assertIn("正文未包含所求数值", verdict["reasons"])

        unrelated_subject = {
            **base,
            "title": "其他影片产量",
            "excerpt": "其他影片产量80.16亿吨。",
        }
        verdict = assess_item(profile, unrelated_subject)
        self.assertFalse(verdict["accepted"])
        self.assertEqual(verdict["numeric_claims"], [])

        no_date = {
            **base,
            "observed_at": "",
            "published_at": "",
            "excerpt": "2024年春节档总票房80.16亿元。",
        }
        verdict = assess_item(profile, no_date)
        self.assertFalse(verdict["accepted"])
        self.assertIn("缺少可核验的观测日期", verdict["reasons"])

        valid = {**base, "excerpt": "2024年春节档总票房80.16亿元。"}
        verdict = assess_item(profile, valid)
        self.assertTrue(verdict["accepted"], verdict)
        self.assertEqual(verdict["numeric_claims"][0]["value"], 80.16)
        self.assertEqual(verdict["numeric_claims"][0]["unit"], "亿元")
        self.assertEqual(verdict["numeric_claims"][0]["unit_canonical"], "CNY")

    def test_numeric_question_enforces_requested_unit(self) -> None:
        profile = build_profile(
            "某公司2026年中期业绩上市开支是多少美元",
            "某公司2026年中期业绩上市开支",
            "2026-12-20",
        )
        item = {
            "id": "E1",
            "title": "某公司2026年中期业绩",
            "url": "https://www1.hkexnews.hk/example.pdf",
            "domain": "www1.hkexnews.hk",
            "trust": "primary",
            "platform": "",
            "fetched": True,
            "observed_at": "2026-12-20",
            "published_at": "2026-08-31",
            "excerpt": "上市开支为5,733千美元。",
        }
        verdict = assess_item(profile, item)
        self.assertTrue(verdict["accepted"], verdict)
        self.assertEqual(verdict["numeric_claims"][0]["value"], 5733.0)
        self.assertEqual(verdict["numeric_claims"][0]["unit_canonical"], "USD")

        wrong_unit = {
            **item,
            "excerpt": "上市开支为5,733千元。",
        }
        verdict = assess_item(profile, wrong_unit)
        self.assertFalse(verdict["accepted"])
        self.assertIn("正文数字与题目所问单位不一致", verdict["reasons"])

    def test_conflicting_numeric_sources_are_flagged(self) -> None:
        profile = build_profile(
            "2024年春节档票房是多少",
            "2024年春节档票房",
        )
        evidence = [
            {
                "id": "E1",
                "title": "2024年春节档总票房",
                "url": "https://news.example.com/a",
                "domain": "news.example.com",
                "trust": "news",
                "platform": "",
                "fetched": True,
                "observed_at": "2024-02-18",
                "excerpt": "2024年春节档总票房80.16亿元。",
            },
            {
                "id": "E2",
                "title": "2024年春节档票房收官",
                "url": "https://www.163.com/b",
                "domain": "163.com",
                "trust": "news",
                "platform": "",
                "fetched": True,
                "observed_at": "2024-02-18",
                "excerpt": "2024年春节档总票房80.51亿元。",
            },
        ]
        result = assess_evidence(profile, evidence)
        self.assertTrue(result["conflict"])
        self.assertEqual(result["accepted_ids"], [])
        self.assertEqual(len(result["conflicts"]), 1)
        self.assertEqual(result["conflicts"][0]["unit"], "亿元")
        self.assertEqual(
            {item["id"] for item in result["conflicts"][0]["sources"]},
            {"E1", "E2"},
        )
        for item_id in ("E1", "E2"):
            self.assertFalse(result["items"][item_id]["accepted"])
            self.assertIn(
                "不同来源的同一指标数值冲突",
                result["items"][item_id]["reasons"],
            )

        consistent = [
            {**evidence[0], "excerpt": "2024年春节档总票房80.16亿元。"},
            {**evidence[1], "excerpt": "2024年春节档总票房80.16亿元。"},
        ]
        result = assess_evidence(profile, consistent)
        self.assertFalse(result["conflict"])
        self.assertEqual(result["accepted_ids"], ["E1", "E2"])


if __name__ == "__main__":
    unittest.main()
