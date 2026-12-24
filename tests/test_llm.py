from __future__ import annotations

import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from hb_agent.llm import ContextOverflowError, LLMClient, ModelError
from hb_agent.redact import Redactor


class _Handler(BaseHTTPRequestHandler):
    calls = 0
    mode = "quota"
    payloads: list[dict[str, object]] = []

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802 - standard library hook
        length = int(self.headers.get("Content-Length", "0"))
        raw_request = self.rfile.read(length)
        try:
            type(self).payloads.append(json.loads(raw_request))
        except ValueError:
            type(self).payloads.append({})
        type(self).calls += 1
        if type(self).mode == "quota":
            status = 429
            body = {
                "code": "model_limit",
                "message": "当前题目达到模型调用上限",
            }
        elif type(self).mode == "retry" and type(self).calls == 1:
            status = 429
            body = {"error": "rate_limit", "message": "too many requests"}
        elif type(self).mode == "field":
            if type(self).calls == 1:
                status = 400
                body = {"error": "unknown field `model`; extra_forbidden"}
            else:
                status = 200
                body = {
                    "choices": [
                        {"message": {"role": "assistant", "content": "ok"}}
                    ]
                }
        elif type(self).mode == "invalid_model":
            status = 400
            body = {
                "error": {
                    "message": "Model Not Exist",
                    "type": "invalid_request_error",
                }
            }
        elif type(self).mode == "context_overflow":
            status = 400
            body = {
                "error": {
                    "message": (
                        "This model's maximum context length is 8192 tokens. "
                        "Please reduce the length of the messages."
                    ),
                    "type": "invalid_request_error",
                }
            }
        else:
            status = 200
            body = {
                "choices": [
                    {"message": {"role": "assistant", "content": "ok"}}
                ]
            }
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class LLMClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True,
        )
        cls.thread.start()
        cls.baseurl = f"http://127.0.0.1:{cls.server.server_address[1]}/v1"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self) -> None:
        _Handler.calls = 0
        _Handler.mode = "quota"
        _Handler.payloads = []

    def test_question_quota_is_not_retried(self) -> None:
        client = LLMClient(self.baseurl, "secret-key", Redactor(["secret-key"]))
        with self.assertRaises(ModelError):
            client.chat([], [])
        self.assertEqual(_Handler.calls, 1)

    def test_transient_429_is_retried(self) -> None:
        _Handler.mode = "retry"
        client = LLMClient(self.baseurl, "secret-key", Redactor(["secret-key"]))
        result = client.chat([], [])
        self.assertEqual(result["content"], "ok")
        self.assertEqual(_Handler.calls, 2)

    def test_model_field_rejected_is_omitted_and_retried(self) -> None:
        _Handler.mode = "field"
        client = LLMClient(self.baseurl, "secret-key", Redactor(["secret-key"]))
        result = client.chat([], [])
        self.assertEqual(result["content"], "ok")
        self.assertEqual(_Handler.calls, 2)
        self.assertIn("model", _Handler.payloads[0])
        self.assertNotIn("model", _Handler.payloads[1])

    def test_rejected_model_name_is_not_removed(self) -> None:
        _Handler.mode = "invalid_model"
        client = LLMClient(self.baseurl, "secret-key", Redactor(["secret-key"]))
        with self.assertRaises(ModelError):
            client.chat([], [])
        self.assertEqual(_Handler.calls, 1)
        self.assertEqual(_Handler.payloads[0].get("model"), "default")

    def test_deepseek_default_model(self) -> None:
        client = LLMClient(
            "https://api.deepseek.com/v1",
            "secret-key",
            Redactor(["secret-key"]),
        )
        self.assertEqual(client.model, "deepseek-chat")

    def test_expired_deadline_does_not_call_model(self) -> None:
        client = LLMClient(self.baseurl, "secret-key", Redactor(["secret-key"]))
        with self.assertRaises(ModelError):
            client.chat([], [], deadline=time.monotonic() - 1.0)
        self.assertEqual(_Handler.calls, 0)

    def test_context_overflow_raises_specific_error_without_retry(self) -> None:
        _Handler.mode = "context_overflow"
        client = LLMClient(self.baseurl, "secret-key", Redactor(["secret-key"]))
        with self.assertRaises(ContextOverflowError):
            client.chat([], [])
        self.assertEqual(_Handler.calls, 1)

    def test_empty_tools_are_omitted_from_payload(self) -> None:
        _Handler.mode = "normal"
        client = LLMClient(self.baseurl, "secret-key", Redactor(["secret-key"]))
        result = client.chat([], [])
        self.assertEqual(result["content"], "ok")
        self.assertNotIn("tools", _Handler.payloads[0])
        self.assertNotIn("tool_choice", _Handler.payloads[0])


if __name__ == "__main__":
    unittest.main()
