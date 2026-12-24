from __future__ import annotations

import argparse
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


_REVIEW_USER_MARKER = "【程序：最终答案证据仲裁与结论承诺审查】"


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
            elif isinstance(part, str):
                parts.append(part)
        return "\n".join(parts)
    return ""


def _image_parts(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    parts: list[dict[str, Any]] = []
    for message in messages:
        if message.get("role") != "user":
            continue
        content = message.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if (
                isinstance(part, dict)
                and part.get("type") == "image_url"
                and isinstance(part.get("image_url"), dict)
            ):
                parts.append(part)
    return parts


def _is_review_request(messages: list[dict[str, Any]]) -> bool:
    for message in messages:
        if message.get("role") != "user":
            continue
        if _REVIEW_USER_MARKER in _content_text(message.get("content")):
            return True
    return False


def _tool_call(name: str, arguments: dict[str, Any], call_id: str) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {
            "name": name,
            "arguments": json.dumps(arguments, ensure_ascii=False),
        },
    }


def _finish_call(
    answer: str,
    outputs: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    return _tool_call(
        "finish",
        {"answer": answer, "outputs": outputs or []},
        "call_finish",
    )


def _scenario(messages: list[dict[str, Any]]) -> str:
    user_text = "\n".join(
        _content_text(message.get("content"))
        for message in messages
        if message.get("role") == "user"
    ).lower()
    if "结论承诺" in user_text or "commitment" in user_text:
        return "commitment"
    if "图片测试" in user_text or "image test" in user_text:
        return "image"
    if "历史统计" in user_text or "history test" in user_text:
        return "history"
    if "平台测试" in user_text or "platform test" in user_text:
        return "platform"
    if "xlsx" in user_text or "excel" in user_text or "电子表格" in user_text:
        return "excel"
    if "hello.txt" in user_text and ("创建" in user_text or "生成" in user_text):
        return "hello"
    if "结构化" in user_text and "json" in user_text:
        return "structured"
    if "纯文本回答" in user_text or "plain_text" in user_text:
        return "plain_text"
    if "联网搜索" in user_text or "web_search" in user_text:
        return "web"
    if "工具错误" in user_text or "不存在的文件" in user_text:
        return "tool_error"
    return "plain"


class MockHandler(BaseHTTPRequestHandler):
    server_version = "HB-Mock/0.1"
    expected_key = ""

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802 - standard library hook
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if self.path == "/article":
            raw = (
                "<html><head><title>Mock Article</title></head>"
                "<body><article><h1>Mock Article</h1>"
                "<p>The answer is 42.</p></article></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path.split("?", 1)[0] == "/attachment.png":
            import io

            from PIL import Image

            buffer = io.BytesIO()
            Image.new("RGB", (32, 24), (220, 80, 90)).save(buffer, format="PNG")
            raw = buffer.getvalue()
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path.startswith("/reader/"):
            target = self.path[len("/reader/") :]
            content = (
                "# Mock Page\n\n"
                "This mock page confirms that the answer is 42.\n\n"
                f"Source URL: {target}\n"
            )
            self._send_json(200, {"code": 200, "data": {"content": content}})
            return
        self._send_json(404, {"error": {"message": "not found"}})

    def do_POST(self) -> None:  # noqa: N802 - standard library hook
        if self.path == "/anysearch":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
            except (ValueError, OSError):
                pass
            host = self.headers.get("Host", "127.0.0.1")
            article_url = f"http://{host}/article"
            self._send_json(
                200,
                {
                    "code": 0,
                    "data": {
                        "results": [
                            {
                                "title": "Mock Example Article",
                                "url": article_url,
                                "snippet": "The mock article says the answer is 42.",
                                "published_at": "2026-12-20",
                            },
                            {
                                "title": "Mock Second Source",
                                "url": article_url + "?source=2",
                                "snippet": "The second mock source agrees.",
                            },
                        ]
                    },
                },
            )
            return
        if not self.path.endswith("/chat/completions"):
            self._send_json(404, {"error": {"message": "not found"}})
            return
        auth = self.headers.get("Authorization", "")
        if auth != f"Bearer {self.expected_key}":
            print("[mock] rejected request with wrong Authorization", file=sys.stderr)
            self._send_json(401, {"error": {"message": "invalid api key"}})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"error": {"message": "invalid JSON body"}})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": {"message": "body must be an object"}})
            return
        if payload.get("stream"):
            self._send_json(400, {"error": {"message": "streaming is not supported"}})
            return

        messages = payload.get("messages")
        tools = payload.get("tools")
        if not isinstance(messages, list) or not messages:
            self._send_json(400, {"error": {"message": "messages is required"}})
            return
        print(
            f"[mock] chat request messages={len(messages)} "
            f"tools={len(tools) if isinstance(tools, list) else 0}",
            file=sys.stderr,
            flush=True,
        )

        if _is_review_request(messages):
            print("[mock] commitment review request", file=sys.stderr, flush=True)
            self._send_json(
                200,
                self._completion(
                    {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "decision": "commit",
                                "answer": (
                                    "本科（学士阶段）。依据：当前对话中的"
                                    "搜索摘要已给出可归属的直接线索。"
                                ),
                                "reason": "已有最佳候选，应直接提交结论。",
                            },
                            ensure_ascii=False,
                        ),
                    },
                    finish_reason="stop",
                ),
            )
            return

        if not isinstance(tools, list) or not tools:
            self._send_json(
                200,
                self._completion(
                    {"role": "assistant", "content": "OK"},
                    finish_reason="stop",
                ),
            )
            return

        scenario = _scenario(messages)
        tool_result_count = sum(
            1 for message in messages if message.get("role") == "tool"
        )

        if scenario == "image":
            parts = _image_parts(messages)
            has_data_image = any(
                isinstance(part.get("image_url"), dict)
                and str(part["image_url"].get("url", "")).startswith(
                    "data:image/"
                )
                for part in parts
            )
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    _finish_call(
                        "image-ok" if has_data_image else "image-missing",
                        [],
                    )
                ],
            }
            finish_reason = "tool_calls"
        elif scenario == "excel":
            if tool_result_count == 0:
                code = (
                    "from openpyxl import Workbook\n"
                    "wb = Workbook()\n"
                    "ws = wb.active\n"
                    "ws.title = 'Sales'\n"
                    "ws.append(['商品', '金额'])\n"
                    "ws.append(['A', 100])\n"
                    "ws.append(['B', 200])\n"
                    "wb.save('sales.xlsx')\n"
                    "print('created sales.xlsx')\n"
                )
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _tool_call("run_python", {"code": code}, "call_python")
                    ],
                }
                finish_reason = "tool_calls"
            else:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _finish_call(
                            "已生成销售表格 sales.xlsx。",
                            [
                                {
                                    "path": "sales.xlsx",
                                    "content": "包含商品和金额两列的销售表格",
                                }
                            ],
                        )
                    ],
                }
                finish_reason = "tool_calls"
        elif scenario == "hello":
            if tool_result_count == 0:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _tool_call(
                            "write_file",
                            {"path": "hello.txt", "content": "hello world\n"},
                            "call_write",
                        )
                    ],
                }
            else:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _finish_call(
                            "已创建 hello.txt。",
                            [
                                {
                                    "path": "hello.txt",
                                    "content": "包含 hello world 的测试文本文件",
                                }
                            ],
                        )
                    ],
                }
            finish_reason = "tool_calls"
        elif scenario == "structured":
            message = {
                "role": "assistant",
                "content": json.dumps(
                    {
                        "answer": "结构化最终回答完成。",
                        "outputs": [],
                    },
                    ensure_ascii=False,
                ),
            }
            finish_reason = "stop"
        elif scenario == "plain_text":
            message = {
                "role": "assistant",
                "content": "这是纯文本最终回答。",
            }
            finish_reason = "stop"
        elif scenario == "tool_error":
            if tool_result_count == 0:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _tool_call(
                            "read_file",
                            {"path": "missing.txt"},
                            "call_read",
                        )
                    ],
                }
            else:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _finish_call(
                            "missing.txt 不存在，未找到需要的内容。",
                            [],
                        )
                    ],
                }
            finish_reason = "tool_calls"
        elif scenario == "web":
            host = self.headers.get("Host", "127.0.0.1")
            article_url = f"http://{host}/article"
            if tool_result_count == 0:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _tool_call(
                            "web_search",
                            {"query": "example answer 42", "max_results": 3},
                            "call_web_search",
                        )
                    ],
                }
            elif tool_result_count == 1:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _tool_call(
                            "web_fetch",
                            {"url": article_url, "max_chars": 3000},
                            "call_web_fetch",
                        )
                    ],
                }
            else:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _finish_call(
                            f"联网核实结果：答案是 42。来源：{article_url}",
                            [],
                        )
                    ],
                }
            finish_reason = "tool_calls"
        elif scenario == "history":
            if tool_result_count == 0:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _tool_call(
                            "history",
                            {
                                "mode": "point_in_time",
                                "target": "测试累计值",
                                "as_of": "2026-12-09",
                                "readings": [
                                    {
                                        "date": "2026-12-22",
                                        "value": 110,
                                        "source": "mock-profile",
                                    }
                                ],
                                "changes": [
                                    {
                                        "date": "2026-12-10",
                                        "delta": 6,
                                        "source": "mock-event",
                                    },
                                    {
                                        "date": "2026-12-22",
                                        "delta": 4,
                                        "source": "mock-event",
                                    },
                                ],
                                "changes_coverage": {
                                    "start": "2026-12-10",
                                    "end": "2026-12-22",
                                    "complete": True,
                                },
                            },
                            "call_history",
                        )
                    ],
                }
            else:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _finish_call("历史统计推导结果：100。", [])
                    ],
                }
            finish_reason = "tool_calls"
        elif scenario == "commitment":
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    _finish_call(
                        "未能确证。现有资料只提到一名大一在校生，无法确认其学历。",
                        [],
                    )
                ],
            }
            finish_reason = "tool_calls"
        elif scenario == "platform":
            if tool_result_count == 0:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _tool_call(
                            "platform",
                            {"action": "capabilities", "platform": "zhihu"},
                            "call_platform",
                        )
                    ],
                }
            else:
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        _finish_call(
                            "平台能力测试通过：知乎已注册 find 与 observe。",
                            [],
                        )
                    ],
                }
            finish_reason = "tool_calls"
        else:
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [_finish_call("Mock 响应完成。", [])],
            }
            finish_reason = "tool_calls"

        self._send_json(
            200,
            self._completion(message, finish_reason=finish_reason),
        )

    def _completion(
        self,
        message: dict[str, Any],
        *,
        finish_reason: str,
    ) -> dict[str, Any]:
        return {
            "id": f"chatcmpl-mock-{int(time.time() * 1000)}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "mock-model",
            "choices": [
                {
                    "index": 0,
                    "message": message,
                    "finish_reason": finish_reason,
                }
            ],
            "usage": {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
            },
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Harness Bench mock model endpoint")
    parser.add_argument("--port", type=int, default=18090)
    parser.add_argument("--key", default="hb-test-key-123")
    args = parser.parse_args()
    MockHandler.expected_key = args.key
    server = ThreadingHTTPServer(("127.0.0.1", args.port), MockHandler)
    server.daemon_threads = True
    print(
        f"[mock] listening on http://127.0.0.1:{args.port} "
        "(POST /chat/completions)",
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
