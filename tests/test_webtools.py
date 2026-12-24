from __future__ import annotations

import base64
import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import quote, urlparse

import requests

from hb_agent.tool_registry import BASE_TOOL_SCHEMAS
from hb_agent.tools import Toolbox
from hb_agent.webtools import (
    WebClient,
    WebError,
    extract_html_text,
    parse_anysearch,
    parse_bing_html,
    parse_jina_markdown,
    parse_tavily,
    parse_toutiao_html,
)


_TOUTIAO_GROUP = "https://toutiao.com/group/7603193291806376467/"
_TOUTIAO_ZLINK = (
    "https://article.zlink.toutiao.com/?h5_url="
    + quote(_TOUTIAO_GROUP, safe="")
)
_TOUTIAO_JUMP = "/search/jump?aid=1455&url=" + quote(_TOUTIAO_ZLINK, safe="")
_TOUTIAO_HTML = f"""
<html><body>
  <div class="result-content">
    <a class="l-card-title" href="{_TOUTIAO_JUMP}">2025年春节档票房创纪录</a>
    <div class="l-paragraph">据国家电影局统计，2025年春节档票房95.10亿元。</div>
    <div class="l-source">央视新闻 2025年2月5日</div>
    <div data-log-extra='{{"time": "2025年2月5日", "result_type": "self_article"}}'></div>
  </div>
  <div class="result-content">
    <a class="l-card-title" href="javascript:alert(1)">Bad card</a>
    <div class="l-paragraph">No usable URL.</div>
  </div>
</body></html>
"""


class _TestClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        return self.value


class _FakeJinaResponse:
    status_code = 200
    headers = {"content-type": "application/json"}

    def __init__(self, content: str, final_url: str = "") -> None:
        self.text = json.dumps(
            {"data": {"content": content, "url": final_url}},
            ensure_ascii=False,
        )

    def json(self) -> Any:
        return json.loads(self.text)

    def close(self) -> None:
        return


class WebParserTests(unittest.TestCase):
    def test_parse_anysearch(self) -> None:
        payload = {
            "code": 0,
            "data": {
                "results": [
                    {
                        "title": "Example <b>result</b>",
                        "url": "https://example.com/a",
                        "snippet": "Useful **summary**",
                        "published_at": "2026-12-20",
                    },
                    {"title": "Bad", "url": "javascript:alert(1)"},
                ]
            },
        }
        rows = parse_anysearch(json.dumps(payload))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "Example result")
        self.assertEqual(rows[0]["snippet"], "Useful summary")
        self.assertEqual(rows[0]["published_at"], "2026-12-20")
        self.assertEqual(rows[0]["source"], "anysearch")

    def test_parse_jina_bing_and_ddg_redirects(self) -> None:
        encoded = base64.urlsafe_b64encode(
            b"https://example.com/story?x=1"
        ).decode("ascii").rstrip("=")
        markdown = (
            "2,400,000 results\n\n"
            "1.   ## [**Example** story](https://www.bing.com/ck/a?!&&p=abc"
            f"&u=a1{encoded}&ntb=1)\n\n"
            "2026-12-20 · A useful story [Read more](https://www.bing.com/ck/a)\n\n"
            "## [Another result](https://duckduckgo.com/l/?uddg="
            "https%3A%2F%2Fexample.org%2Fdoc)\n\n"
            "[A DuckDuckGo description for the page](https://duckduckgo.com/l/)\n"
        )
        rows = parse_jina_markdown(markdown)
        self.assertEqual(rows[0]["url"], "https://example.com/story?x=1")
        self.assertEqual(rows[0]["title"], "Example story")
        self.assertIn("useful story", rows[0]["snippet"])
        self.assertNotIn("Read more", rows[0]["snippet"])
        self.assertEqual(rows[1]["url"], "https://example.org/doc")
        self.assertIn("DuckDuckGo description", rows[1]["snippet"])

    def test_parse_tavily(self) -> None:
        payload = {
            "query": "测试",
            "results": [
                {
                    "title": "<b>Tavily</b> 结果",
                    "url": "https://example.com/a",
                    "content": "Tavily 返回的**摘要**。",
                    "score": 0.91,
                    "published_date": "Tue, 11 Mar 2025 17:00:00 GMT",
                },
                {
                    "title": "仅内容结果",
                    "url": "https://example.com/b",
                    "content": "只有 content",
                },
                {"title": "Bad", "url": "javascript:alert(1)"},
            ],
        }
        rows = parse_tavily(payload)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["title"], "Tavily 结果")
        self.assertEqual(rows[0]["snippet"], "Tavily 返回的摘要。")
        self.assertEqual(rows[0]["published_at"], "2025-03-11")
        self.assertEqual(rows[0]["source"], "tavily")
        self.assertEqual(rows[1]["snippet"], "只有 content")
        self.assertEqual(parse_tavily({"detail": {"error": "bad"}}), [])

    def test_parse_bing_html(self) -> None:
        html = """
        <ol>
          <li class="b_algo">
            <h2><a href="https://example.com/one">Example One</a></h2>
            <div class="b_caption"><p>First snippet.</p></div>
          </li>
          <li class="b_algo">
            <h2><a href="javascript:alert(1)">Bad</a></h2>
          </li>
        </ol>
        """
        rows = parse_bing_html(html)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://example.com/one")
        self.assertEqual(rows[0]["snippet"], "First snippet.")
        self.assertEqual(rows[0]["source"], "bing-direct")

    def test_extract_html_text_removes_noise(self) -> None:
        html = """
        <html><head><title>Page title</title></head><body>
          <nav>Navigation junk</nav>
          <script>var secret = "bad";</script>
          <article><h1>Heading</h1><p>Useful article text.</p></article>
          <footer>Footer junk</footer>
        </body></html>
        """
        title, body = extract_html_text(html)
        self.assertEqual(title, "Page title")
        self.assertIn("Useful article text", body)
        self.assertNotIn("Navigation junk", body)
        self.assertNotIn("Footer junk", body)
        self.assertNotIn("secret", body)

    def test_parse_toutiao_cards_and_jump_links(self) -> None:
        rows = parse_toutiao_html(_TOUTIAO_HTML)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "2025年春节档票房创纪录")
        self.assertEqual(rows[0]["url"], _TOUTIAO_GROUP.replace("://", "://www."))
        self.assertIn("95.10亿元", rows[0]["snippet"])
        self.assertEqual(rows[0]["published_at"], "2025-02-05")
        self.assertEqual(rows[0]["source"], "toutiao")


class LocalWebHandler(BaseHTTPRequestHandler):
    tavily_requests: list[dict[str, Any]] = []

    def do_GET(self) -> None:
        if urlparse(self.path).path == "/toutiao":
            body = _TOUTIAO_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = (
            "<html><head><title>Local Test Page</title></head>"
            "<body><nav>nav noise</nav><article>"
            "<h1>Local heading</h1>"
            + ("<p>This is useful local article content for testing.</p>" * 20)
            + "</article></body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/tavily":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_error(400)
            return
        auth = self.headers.get("Authorization", "")
        keyless = self.headers.get("X-Tavily-Access-Mode", "")
        LocalWebHandler.tavily_requests.append(
            {"auth": auth, "keyless": keyless, "payload": payload}
        )
        if auth != "Bearer test-key" and keyless != "keyless":
            body = json.dumps(
                {
                    "detail": {
                        "error": "Unauthorized: missing or invalid API key."
                    }
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(401)
        else:
            body = json.dumps(
                {
                    "query": payload.get("query", ""),
                    "results": [
                        {
                            "title": "Tavily 测试结果",
                            "url": "https://example.com/tavily",
                            "content": "Tavily 摘要内容。",
                            "score": 0.95,
                            "published_date": "Tue, 11 Mar 2025 17:00:00 GMT",
                        }
                    ],
                    "images": [],
                    "response_time": 0.1,
                    "answer": None,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


class WebToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LocalWebHandler)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True
        )
        cls.thread.start()
        cls.baseurl = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def test_fetch_local_html_bypasses_proxy(self) -> None:
        client = WebClient()
        payload = json.loads(client.fetch(self.baseurl + "/article", 4000))
        self.assertEqual(payload["source"], "direct")
        self.assertEqual(payload["status"], 200)
        self.assertEqual(payload["title"], "Local Test Page")
        self.assertIn("useful local article content", payload["content"])
        self.assertNotIn("nav noise", payload["content"])
        self.assertTrue(payload["url"].startswith(self.baseurl))

    def test_fetch_detail_reports_provider_metadata(self) -> None:
        client = WebClient()
        payload = client.fetch_detail(self.baseurl + "/article", 4000)
        self.assertEqual(payload["provider"], "direct")
        self.assertEqual(payload["content_type"], "html")
        self.assertEqual(payload["source"], "direct")
        self.assertTrue(payload["final_url"].startswith(self.baseurl))
        self.assertGreaterEqual(payload["latency_ms"], 0)
        self.assertTrue(
            any(
                attempt.get("stage") == "direct" and attempt.get("ok")
                for attempt in payload["attempts"]
            )
        )

    def test_toolbox_dispatches_web_tools(self) -> None:
        workdir = Path(tempfile.mkdtemp(prefix="hb_web_tool_")).resolve()
        self.addCleanup(shutil.rmtree, workdir, ignore_errors=True)
        toolbox = Toolbox(workdir)

        class StubWeb:
            def search(self, query: str, max_results: int) -> str:
                return json.dumps(
                    {"query": query, "max_results": max_results},
                    ensure_ascii=False,
                )

            def fetch(self, url: str, max_chars: int) -> str:
                return json.dumps({"url": url, "max_chars": max_chars})

        toolbox.web = StubWeb()  # type: ignore[assignment]
        search = json.loads(
            toolbox.execute(
                "web_search",
                {"query": "test query", "max_results": 4},
            )
        )
        self.assertEqual(search["max_results"], 4)
        fetch = json.loads(
            toolbox.execute(
                "web_fetch",
                {"url": "https://example.com", "max_chars": 2000},
            )
        )
        self.assertEqual(fetch["url"], "https://example.com")
        self.assertEqual(fetch["max_chars"], 2000)

    def test_web_schemas_are_exposed(self) -> None:
        names = {item["function"]["name"] for item in BASE_TOOL_SCHEMAS}
        self.assertIn("web_search", names)
        self.assertIn("web_fetch", names)
        web_fetch = next(
            item
            for item in BASE_TOOL_SCHEMAS
            if item["function"]["name"] == "web_fetch"
        )
        properties = web_fetch["function"]["parameters"]["properties"]
        self.assertIn("as_of", properties)
        self.assertIn("1000-20000", properties["max_chars"]["description"])

    def test_search_toutiao_local_engine(self) -> None:
        client = WebClient()
        client.toutiao_search_url = self.baseurl + "/toutiao"
        rows = client.search_engine("toutiao", "2025年春节档票房", 3)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], _TOUTIAO_GROUP.replace("://", "://www."))
        self.assertEqual(rows[0]["published_at"], "2025-02-05")

    def test_search_tavily_local_engine(self) -> None:
        LocalWebHandler.tavily_requests.clear()
        client = WebClient()
        client.tavily_search_url = self.baseurl + "/tavily"
        client.tavily_api_key = "test-key"
        client.tavily_keyless = False
        rows = client.search_engine("tavily", "Tavily 测试", 3)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "Tavily 测试结果")
        self.assertEqual(rows[0]["url"], "https://example.com/tavily")
        self.assertEqual(rows[0]["snippet"], "Tavily 摘要内容。")
        self.assertEqual(rows[0]["source"], "tavily")
        self.assertEqual(rows[0]["published_at"], "2025-03-11")
        request = LocalWebHandler.tavily_requests[-1]
        self.assertEqual(request["auth"], "Bearer test-key")
        self.assertEqual(request["keyless"], "")
        self.assertEqual(request["payload"]["query"], "Tavily 测试")
        self.assertEqual(request["payload"]["max_results"], 3)
        self.assertEqual(request["payload"]["search_depth"], "basic")
        self.assertTrue(request["payload"]["include_published_date"])
        self.assertFalse(request["payload"]["include_answer"])
        self.assertFalse(request["payload"]["include_raw_content"])

    def test_tavily_environment_enables_default_engine(self) -> None:
        with patch.dict(
            os.environ,
            {
                "HB_TAVILY_API_KEY": "tavily-test-key",
                "TAVILY_API_KEY": "",
                "HB_TAVILY_KEYLESS": "0",
            },
            clear=False,
        ):
            client = WebClient()
        self.assertTrue(client.tavily_available())
        self.assertEqual(client._default_search_engines()[0], "tavily")

    def test_tavily_without_key_is_unavailable(self) -> None:
        with patch.dict(
            os.environ,
            {
                "HB_TAVILY_API_KEY": "",
                "TAVILY_API_KEY": "",
                "HB_TAVILY_KEYLESS": "0",
            },
            clear=False,
        ):
            client = WebClient()
        self.assertFalse(client.tavily_available())
        self.assertNotIn("tavily", client._default_search_engines())
        with self.assertRaises(WebError) as context:
            client.search_engine("tavily", "Tavily 测试", 3)
        self.assertIn("HB_TAVILY_API_KEY", str(context.exception))

    def test_tavily_401_disables_further_calls(self) -> None:
        LocalWebHandler.tavily_requests.clear()
        client = WebClient()
        client.tavily_search_url = self.baseurl + "/tavily"
        client.tavily_api_key = "bad-key"
        client.tavily_keyless = False
        with self.assertRaises(WebError) as first:
            client.search_engine("tavily", "Tavily 测试", 3)
        self.assertIn("HTTP 401", str(first.exception))
        self.assertFalse(client.tavily_available())
        with self.assertRaises(WebError) as second:
            client.search_engine("tavily", "Tavily 测试", 3)
        self.assertIn("已停用", str(second.exception))
        self.assertEqual(len(LocalWebHandler.tavily_requests), 1)

    def test_tavily_keyless_mode_local_engine(self) -> None:
        LocalWebHandler.tavily_requests.clear()
        client = WebClient()
        client.tavily_search_url = self.baseurl + "/tavily"
        client.tavily_api_key = ""
        client.tavily_keyless = True
        rows = client.search_engine("tavily", "Tavily 测试", 3)
        self.assertEqual(len(rows), 1)
        request = LocalWebHandler.tavily_requests[-1]
        self.assertEqual(request["auth"], "")
        self.assertEqual(request["keyless"], "keyless")


class JinaBreakerTests(unittest.TestCase):
    _MARKDOWN = (
        "## [Example result](https://example.com/story)\n\n"
        "This is a useful example story for the breaker test.\n\n"
    )

    def test_search_breaker_is_per_engine_and_keeps_fetch_available(self) -> None:
        client = WebClient(clock=_TestClock(), jina_cooldown=30.0)
        with patch.object(
            client,
            "_request",
            side_effect=[
                requests.ConnectionError("boom"),
                requests.ConnectionError("boom"),
                _FakeJinaResponse(self._MARKDOWN, "https://example.com/story"),
                _FakeJinaResponse(
                    "# Page\n\nFetched page body", "https://other.example/page"
                ),
            ],
        ):
            for _ in range(2):
                with self.assertRaises(WebError):
                    client._search_jina("jina-bing", "example", 3)
            self.assertFalse(client.jina_available("jina-bing"))
            self.assertTrue(client.jina_available("jina-ddg"))
            rows = client._search_jina("jina-ddg", "example", 3)
            page = client._jina_page("https://other.example/page")
        self.assertEqual(rows[0]["url"], "https://example.com/story")
        self.assertEqual(page["source"], "jina-reader")

    def test_fetch_breaker_is_per_target_host(self) -> None:
        client = WebClient(clock=_TestClock(), jina_cooldown=30.0)
        with patch.object(
            client,
            "_request",
            side_effect=[
                requests.ConnectionError("boom"),
                requests.ConnectionError("boom"),
                _FakeJinaResponse("Recovered page body", "https://ok.example/page"),
            ],
        ):
            for _ in range(2):
                with self.assertRaises(WebError):
                    client._jina_page("https://bad.example/page")
            self.assertFalse(client._jina_breaker("fetch:bad.example").available())
            self.assertTrue(client.jina_available("jina-bing"))
            page = client._jina_page("https://ok.example/page")
        self.assertEqual(page["source"], "jina-reader")
        self.assertEqual(client._jina_breaker("fetch:ok.example").failures, 0)

    def test_half_open_allows_one_probe_and_cools_down_again_on_failure(
        self,
    ) -> None:
        clock = _TestClock()
        client = WebClient(clock=clock, jina_cooldown=30.0)
        breaker = client._jina_breaker("search:jina-ddg")
        target = "https://html.duckduckgo.com/html/?q=example"
        with patch.object(
            client,
            "_request",
            side_effect=[
                requests.ConnectionError("boom"),
                requests.ConnectionError("boom"),
            ],
        ):
            for _ in range(2):
                with self.assertRaises(WebError):
                    client._jina_get(target, 5, scope="search:jina-ddg")
        self.assertFalse(breaker.available())
        clock.value = 30.5
        self.assertTrue(breaker.available())
        breaker.enter()
        with self.assertRaises(WebError):
            breaker.enter()
        breaker.release_probe()
        with patch.object(
            client, "_request", side_effect=requests.ConnectionError("boom")
        ):
            with self.assertRaises(WebError):
                client._jina_get(target, 5, scope="search:jina-ddg")
        self.assertFalse(breaker.available())
        clock.value = 61.0
        with patch.object(
            client,
            "_request",
            return_value=_FakeJinaResponse("probe ok", "https://r.jina.ai/query"),
        ):
            content, _final = client._jina_get(target, 5, scope="search:jina-ddg")
        self.assertEqual(content, "probe ok")
        self.assertEqual(breaker.failures, 0)
        self.assertTrue(breaker.available())


if __name__ == "__main__":
    unittest.main()
