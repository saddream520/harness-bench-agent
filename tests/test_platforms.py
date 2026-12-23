from __future__ import annotations

import unittest
from unittest.mock import patch

from hb_agent.platforms import (
    _fetch_zhihu_member,
    fetch_platform_url,
    format_bilibili_view,
    format_weibo_status,
    format_zhihu_member,
    parse_zhihu_payload,
)
from hb_agent.webtools import WebClient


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


if __name__ == "__main__":
    unittest.main()
