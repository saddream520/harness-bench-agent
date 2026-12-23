from __future__ import annotations

import unittest

from hb_agent.redact import Redactor, secrets_from_proxy_env, secrets_from_url


class RedactTests(unittest.TestCase):
    def test_text_and_nested_objects(self) -> None:
        key = "sk-test-secret-123456"
        redactor = Redactor([key])
        self.assertEqual(redactor.text(f"Authorization: Bearer {key}"), "Authorization: Bearer ***")
        obj = redactor.obj({"a": [key, {"b": f"x{key}y"}], "n": 1})
        self.assertEqual(obj["a"][0], "***")
        self.assertEqual(obj["a"][1]["b"], "x***y")
        self.assertEqual(obj["n"], 1)

    def test_url_credentials(self) -> None:
        self.assertEqual(
            set(secrets_from_url("http://user:pass@example.com/v1")),
            {"user", "pass"},
        )
        self.assertEqual(secrets_from_url("http://example.com/v1"), [])

    def test_proxy_environment_credentials(self) -> None:
        secrets = secrets_from_proxy_env(
            {
                "HTTPS_PROXY": "http://proxy-user:proxy-pass@proxy.local:8080",
                "no_proxy": "localhost",
            }
        )
        self.assertEqual(
            set(secrets),
            {"proxy-user", "proxy-pass"},
        )


if __name__ == "__main__":
    unittest.main()
