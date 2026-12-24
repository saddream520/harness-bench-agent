from __future__ import annotations

import unittest
from unittest.mock import patch

from hb_agent.platforms import (
    _fetch_zhihu_member,
    fetch_platform_url,
    find_zhihu_candidates,
    format_bilibili_view,
    format_weibo_status,
    format_zhihu_member,
    parse_zhihu_people_payload,
    parse_zhihu_payload,
)
from hb_agent.webtools import WebClient, WebError


class ZhihuMemberTests(unittest.TestCase):
    def test_people_search_result_uses_public_profile_url(self) -> None:
        payload = {
            "data": [
                {
                    "type": "search_result",
                    "object": {
                        "type": "people",
                        "name": "测试用户",
                        "url_token": "test-user",
                        "url": "https://api.zhihu.com/people/test-user",
                        "description": "知乎用户简介",
                    },
                }
            ]
        }
        rows = parse_zhihu_payload(payload)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://www.zhihu.com/people/test-user")
        self.assertEqual(rows[0]["title"], "测试用户")

    def test_member_formatter_includes_counts(self) -> None:
        page = format_zhihu_member(
            {
                "name": "测试用户",
                "url_token": "test-user",
                "answer_count": 21588,
                "question_count": 93,
                "articles_count": 689,
                "follower_count": 1000,
            },
            "https://www.zhihu.com/people/test-user",
        )
        text = page["content"]
        self.assertIn("21588", text)
        self.assertIn("93", text)
        self.assertIn("689", text)
        self.assertIn("回答数", text)
        self.assertEqual(page["metrics"]["answer_count"], 21588)
        self.assertEqual(page["metric_labels"]["answer_count"], "回答数")
        self.assertEqual(page["metrics"]["follower_count"], 1000)
        self.assertEqual(page["metric_units"]["answer_count"], "个")
        self.assertTrue(page["observed_at"])
        self.assertIn("21588 个", text)

    def test_bilibili_formatter_exposes_metrics(self) -> None:
        page = format_bilibili_view(
            {
                "code": 0,
                "data": {
                    "title": "测试视频",
                    "bvid": "BV1test",
                    "stat": {"view": 5, "like": 2, "reply": 1},
                    "owner": {},
                },
            }
        )
        self.assertEqual(page["metrics"]["view"], 5)
        self.assertEqual(page["metrics"]["like"], 2)
        self.assertEqual(page["metric_labels"]["view"], "播放")
        self.assertTrue(page["observed_at"])

    def test_weibo_formatter_exposes_metrics(self) -> None:
        page = format_weibo_status(
            {
                "ok": 1,
                "data": {
                    "text": "测试微博",
                    "reposts_count": 3,
                    "comments_count": 4,
                    "attitudes_count": 5,
                },
            },
            "https://m.weibo.cn/detail/1",
        )
        self.assertEqual(page["metrics"]["reposts_count"], 3)
        self.assertEqual(page["metrics"]["comments_count"], 4)
        self.assertEqual(page["metrics"]["attitudes_count"], 5)
        self.assertTrue(page["observed_at"])
        self.assertIn("转发: 3 次", page["content"])

    def test_member_fetch_uses_api(self) -> None:
        client = WebClient()
        client.zhihu_api_base = "https://www.zhihu.com/api/v4"
        data = {"name": "测试用户", "answer_count": 12}
        with patch("hb_agent.platforms._request_json", return_value=data) as request:
            page = _fetch_zhihu_member(
                client,
                "test-user",
                "https://www.zhihu.com/people/test-user",
            )
        self.assertIn("12", page["content"])
        url = request.call_args.args[2]
        self.assertEqual(
            url,
            "https://www.zhihu.com/api/v4/members/test-user",
        )
        self.assertIn("answer_count", request.call_args.kwargs["params"]["include"])

    def test_profile_url_routes_to_member_fetch(self) -> None:
        client = WebClient()
        with patch(
            "hb_agent.platforms._fetch_zhihu_member",
            return_value="member page",
        ) as fetch_member:
            page = fetch_platform_url(
                client,
                "https://www.zhihu.com/people/test-user",
            )
        self.assertEqual(page, "member page")
        fetch_member.assert_called_once()

    def test_people_payload_builds_public_candidates(self) -> None:
        rows = parse_zhihu_people_payload(
            {
                "data": [
                    {
                        "type": "search_result",
                        "object": {
                            "type": "people",
                            "name": "赵泠",
                            "url_token": "zhao-ling",
                            "url": "https://api.zhihu.com/people/zhao-ling",
                            "headline": "科普答主",
                            "is_verified": True,
                        },
                    }
                ]
            }
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], "zhao-ling")
        self.assertEqual(rows[0]["name"], "赵泠")
        self.assertEqual(rows[0]["url"], "https://www.zhihu.com/people/zhao-ling")
        self.assertEqual(rows[0]["description"], "科普答主")
        self.assertTrue(rows[0]["verified"])

    def test_zhihu_find_falls_back_to_public_search(self) -> None:
        client = WebClient()
        with (
            patch(
                "hb_agent.platforms._request_json",
                side_effect=WebError("知乎搜索返回 400"),
            ),
            patch.object(
                client,
                "search_detailed",
                return_value={
                    "results": [
                        {
                            "url": "https://www.zhihu.com/people/zhao-ling?from=search",
                            "title": "赵泠 - 知乎",
                            "snippet": "简介",
                        },
                        {
                            "url": "https://www.zhihu.com/question/123",
                            "title": "问答",
                        },
                    ]
                },
            ) as search,
        ):
            rows = find_zhihu_candidates(client, "赵泠")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], "zhao-ling")
        self.assertEqual(rows[0]["name"], "赵泠")
        self.assertEqual(rows[0]["url"], "https://www.zhihu.com/people/zhao-ling")
        search.assert_called_once_with("site:zhihu.com/people 赵泠", max_results=10)

    def test_zhihu_find_prefers_native_people_search(self) -> None:
        client = WebClient()
        payload = {
            "data": [
                {
                    "type": "people",
                    "name": "赵泠",
                    "url_token": "zhao-ling",
                }
            ]
        }
        with (
            patch("hb_agent.platforms._request_json", return_value=payload),
            patch.object(client, "search_detailed") as search,
        ):
            rows = find_zhihu_candidates(client, "赵泠", limit=3)
        self.assertEqual(rows[0]["url"], "https://www.zhihu.com/people/zhao-ling")
        search.assert_not_called()

    def test_zhihu_find_reports_not_found_when_fallback_succeeds_empty(self) -> None:
        client = WebClient()
        with (
            patch(
                "hb_agent.platforms._request_json",
                side_effect=WebError("知乎搜索返回 400"),
            ),
            patch.object(
                client, "search_detailed", return_value={"results": []}
            ),
        ):
            rows = find_zhihu_candidates(client, "不存在的账号")
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
