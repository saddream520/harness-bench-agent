from __future__ import annotations

import contextlib
import io
import os
import unittest
from unittest import mock

from hb_agent.webtools import WebError
from scripts import check_providers


class _FakeWebClient:
    def __init__(self, rows=None, error=None):
        self.rows = rows or []
        self.error = error

    def search_engine(self, engine, query, max_results):
        self.call = (engine, query, max_results)
        if self.error is not None:
            raise self.error
        return self.rows


class ProviderCheckTests(unittest.TestCase):
    def run_check(self, env, client):
        with mock.patch.dict(os.environ, env, clear=True):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = check_providers.main([], client=client)
        return code, output.getvalue()

    def test_missing_credentials_fails_fast(self):
        client = _FakeWebClient(rows=[{"title": "should not be called"}])
        code, output = self.run_check({}, client)
        self.assertEqual(code, 2)
        self.assertIn("未配置", output)
        self.assertFalse(hasattr(client, "call"))

    def test_successful_probe_does_not_print_key(self):
        secret = "tvly-test-secret"
        client = _FakeWebClient(rows=[{"title": "ok", "url": "https://example.com"}])
        code, output = self.run_check({"TAVILY_API_KEY": secret}, client)
        self.assertEqual(code, 0)
        self.assertIn("OK", output)
        self.assertNotIn(secret, output)
        self.assertEqual(client.call[0], "tavily")
        self.assertEqual(client.call[2], 1)

    def test_invalid_key_is_classified(self):
        secret = "tvly-test-secret"
        client = _FakeWebClient(
            error=WebError("Tavily HTTP 401: Unauthorized: missing or invalid API key.")
        )
        code, output = self.run_check({"TAVILY_API_KEY": secret}, client)
        self.assertEqual(code, 3)
        self.assertIn("鉴权失败", output)
        self.assertNotIn(secret, output)

    def test_quota_or_rate_limit_is_classified(self):
        client = _FakeWebClient(error=WebError("Tavily HTTP 429: rate limit exceeded"))
        code, output = self.run_check({"TAVILY_API_KEY": "tvly-test-secret"}, client)
        self.assertEqual(code, 4)
        self.assertIn("额度", output)


if __name__ == "__main__":
    unittest.main()
