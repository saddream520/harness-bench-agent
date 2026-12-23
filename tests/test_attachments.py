from __future__ import annotations

import base64
import io
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from PIL import Image

from hb_agent.attachments import (
    build_initial_content,
    find_image_urls,
)


def _png_bytes(size: tuple[int, int] = (24, 16)) -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", size, (30, 120, 210)).save(buffer, format="PNG")
    return buffer.getvalue()


_PNG = _png_bytes()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802 - standard library hook
        if self.path == "/image.png":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(_PNG)))
            self.end_headers()
            self.wfile.write(_PNG)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


class AttachmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True,
        )
        cls.thread.start()
        cls.baseurl = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def test_find_image_urls(self) -> None:
        text = (
            "看 ![附件 1](/assets/a.png) "
            f"和 ![附件 2]({self.baseurl}/image.png) "
            f"和 <img src=\"{self.baseurl}/b.jpg\"> "
            f"以及 [普通链接]({self.baseurl}/image.png) "
            f"[网页]({self.baseurl}/page) "
            "https://example.com/c.webp?size=large "
            f"![重复]({self.baseurl}/image.png)"
        )
        urls = find_image_urls(text)
        self.assertEqual(
            urls,
            [
                f"{self.baseurl}/image.png",
                f"{self.baseurl}/b.jpg",
                "https://example.com/c.webp?size=large",
            ],
        )

    def test_build_initial_content_keeps_text_only_prompt(self) -> None:
        text = "只包含文字，没有图片。"
        self.assertEqual(build_initial_content(text), text)

    def test_downloads_image_as_data_url(self) -> None:
        text = (
            "请查看图片："
            f"![附件]({self.baseurl}/image.png) 然后回答。"
        )
        content = build_initial_content(text)
        self.assertIsInstance(content, list)
        assert isinstance(content, list)
        self.assertEqual(content[0], {"type": "text", "text": text})
        self.assertEqual(content[1]["type"], "image_url")
        url = content[1]["image_url"]["url"]
        self.assertTrue(url.startswith("data:image/png;base64,"))
        raw = base64.b64decode(url.split(",", 1)[1])
        with Image.open(io.BytesIO(raw)) as image:
            self.assertEqual(image.size, (24, 16))

    def test_missing_image_is_logged_and_text_is_preserved(self) -> None:
        logs: list[str] = []
        text = f"![坏图]({self.baseurl}/missing.png) 请继续。"
        content = build_initial_content(text, logs.append)
        self.assertEqual(content, text)
        self.assertTrue(any("预处理失败" in line for line in logs))

    def test_data_url_and_unsupported_format_are_normalized(self) -> None:
        buffer = io.BytesIO()
        Image.new("RGBA", (16, 16), (255, 0, 0, 128)).save(
            buffer,
            format="BMP",
        )
        encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
        data_url = f"data:image/bmp;base64,{encoded}"
        content = build_initial_content(f"![图]({data_url})")
        self.assertIsInstance(content, list)
        assert isinstance(content, list)
        url = content[1]["image_url"]["url"]
        self.assertTrue(url.startswith("data:image/jpeg;base64,"))


if __name__ == "__main__":
    unittest.main()
