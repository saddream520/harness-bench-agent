from __future__ import annotations

import base64
import io
import os
import re
import urllib.request
from typing import Any, Callable
from urllib.parse import unquote_to_bytes, urlsplit

import requests
from PIL import Image, ImageOps


USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
IMAGE_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".bmp",
    ".tif",
    ".tiff",
)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
KEEP_RAW_BYTES = 4 * 1024 * 1024

_MD_IMAGE_RE = re.compile(
    r"!\[[^\]]*\]\(\s*(?:<([^>]+)>|([^)\s]+))"
    r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(
    r"(?<!!)\[[^\]]*\]\(\s*(?:<([^>]+)>|([^)\s]+))"
    r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)",
    re.IGNORECASE,
)
_HTML_IMAGE_RE = re.compile(
    r"<img\b[^>]*?\bsrc\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s>]+))",
    re.IGNORECASE,
)
_BARE_IMAGE_RE = re.compile(
    r"https?://[^\s<>()\"']+?\.(?:png|jpe?g|webp|gif|bmp|tiff?)"
    r"(?:\?[^\s<>()\"']*)?",
    re.IGNORECASE,
)


class AttachmentError(Exception):
    pass


def _env_int(name: str, default: int, lower: int, upper: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(lower, min(value, upper))


def _looks_like_image_url(url: str) -> bool:
    if url.lower().startswith("data:image/"):
        return True
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"}:
        return False
    return parsed.path.lower().endswith(IMAGE_EXTENSIONS)


def find_image_urls(text: str) -> list[str]:
    """Find Markdown/HTML image references in a prompt."""
    urls: list[str] = []

    def add(raw: str, *, force: bool = False) -> None:
        value = raw.strip()
        if not value:
            return
        if value.startswith("//"):
            value = "https:" + value
        if value.lower().startswith("data:image/"):
            if value not in urls:
                urls.append(value)
            return
        if not force and not _looks_like_image_url(value):
            return
        if value.startswith(("http://", "https://")) and value not in urls:
            urls.append(value)

    for pattern in (_MD_IMAGE_RE, _HTML_IMAGE_RE):
        for match in pattern.finditer(text):
            candidate = next(
                (group for group in match.groups() if group is not None),
                "",
            )
            add(candidate, force=True)
    for match in _MD_LINK_RE.finditer(text):
        candidate = next(
            (group for group in match.groups() if group is not None),
            "",
        )
        add(candidate)
    for match in _BARE_IMAGE_RE.finditer(text):
        value = match.group(0).rstrip(".,;:!?）】]")
        add(value)
    return urls


class ImagePreparer:
    """Download prompt images and turn them into OpenAI-compatible data URLs."""

    def __init__(self, log: Callable[[str], None] | None = None) -> None:
        self.log = log or (lambda _message: None)
        self.timeout = _env_int("HB_IMAGE_TIMEOUT", 20, 5, 120)
        self.max_bytes = _env_int(
            "HB_IMAGE_MAX_BYTES",
            12 * 1024 * 1024,
            256 * 1024,
            32 * 1024 * 1024,
        )
        self.max_images = _env_int("HB_IMAGE_MAX_COUNT", 6, 1, 16)
        self.max_side = _env_int("HB_IMAGE_MAX_SIDE", 1600, 512, 4096)
        self.session = requests.Session()
        self.session.trust_env = True
        ca_bundle = (
            os.environ.get("REQUESTS_CA_BUNDLE")
            or os.environ.get("CURL_CA_BUNDLE")
            or os.environ.get("SSL_CERT_FILE")
        )
        if ca_bundle:
            self.session.verify = ca_bundle
        self.session.headers.update(
            {
                "User-Agent": USER_AGENT,
                "Accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
            }
        )
        try:
            raw_proxies = urllib.request.getproxies()
        except Exception:
            raw_proxies = {}
        http_proxy = raw_proxies.get("http") or raw_proxies.get("all")
        https_proxy = (
            raw_proxies.get("https")
            or raw_proxies.get("all")
            or http_proxy
        )
        self.proxies: dict[str, str] = {}
        if isinstance(http_proxy, str) and http_proxy:
            self.proxies["http"] = http_proxy
        if isinstance(https_proxy, str) and https_proxy:
            self.proxies["https"] = https_proxy

    def _proxies_for(self, url: str) -> dict[str, str | None] | None:
        host = (urlsplit(url).hostname or "").lower()
        if host in LOCAL_HOSTS or host.endswith(".localhost"):
            return {"http": None, "https": None}
        return self.proxies or None

    def _read_data_url(self, url: str) -> bytes:
        header, separator, payload = url.partition(",")
        if not separator:
            raise AttachmentError("data URL 缺少数据部分")
        try:
            raw = (
                base64.b64decode(payload)
                if ";base64" in header.lower()
                else unquote_to_bytes(payload)
            )
        except Exception as exc:
            raise AttachmentError(f"data URL 解码失败: {exc}") from exc
        if len(raw) > self.max_bytes:
            raise AttachmentError("图片超过大小上限")
        return raw

    def _download(self, url: str) -> bytes:
        proxies = self._proxies_for(url)
        kwargs: dict[str, Any] = {
            "timeout": self.timeout,
            "stream": True,
            "allow_redirects": True,
        }
        if proxies is not None:
            kwargs["proxies"] = proxies
        try:
            response = self.session.get(url, **kwargs)
        except requests.RequestException as exc:
            raise AttachmentError(
                f"图片下载失败: {type(exc).__name__}"
            ) from exc
        with response:
            if response.status_code >= 400:
                raise AttachmentError(f"图片下载返回 HTTP {response.status_code}")
            content_type = (
                response.headers.get("Content-Type", "")
                .split(";", 1)[0]
                .strip()
                .lower()
            )
            if content_type.startswith(("text/", "application/json", "application/xml")):
                raise AttachmentError(f"图片地址返回的不是图片 ({content_type})")
            try:
                declared = int(response.headers.get("Content-Length", "0"))
            except ValueError:
                declared = 0
            if declared > self.max_bytes:
                raise AttachmentError("图片超过大小上限")
            chunks: list[bytes] = []
            total = 0
            try:
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise AttachmentError("图片超过大小上限")
                    chunks.append(chunk)
            except requests.RequestException as exc:
                raise AttachmentError(
                    f"图片读取失败: {type(exc).__name__}"
                ) from exc
        data = b"".join(chunks)
        if not data:
            raise AttachmentError("图片内容为空")
        return data

    def _to_data_url(self, raw: bytes) -> str:
        try:
            with Image.open(io.BytesIO(raw)) as image:
                image.load()
                fmt = (image.format or "").upper()
                width, height = image.size
                orientation = image.getexif().get(0x0112, 1)
                keep = (
                    fmt in {"PNG", "JPEG"}
                    and len(raw) <= KEEP_RAW_BYTES
                    and max(width, height) <= self.max_side
                    and orientation in {1, None}
                    and image.mode in {"RGB", "RGBA", "L", "LA", "P"}
                )
                if keep:
                    mime = "image/png" if fmt == "PNG" else "image/jpeg"
                    encoded = base64.b64encode(raw).decode("ascii")
                    return f"data:{mime};base64,{encoded}"

                if getattr(image, "n_frames", 1) > 1:
                    image.seek(0)
                image = ImageOps.exif_transpose(image)
                if max(image.size) > self.max_side:
                    image.thumbnail(
                        (self.max_side, self.max_side),
                        Image.Resampling.LANCZOS,
                    )
                if image.mode in {"RGBA", "LA"} or (
                    image.mode == "P" and "transparency" in image.info
                ):
                    rgba = image.convert("RGBA")
                    background = Image.new("RGB", rgba.size, (255, 255, 255))
                    background.paste(rgba, mask=rgba.split()[-1])
                    output = background
                else:
                    output = image.convert("RGB")
                buffer = io.BytesIO()
                output.save(buffer, format="JPEG", quality=90, optimize=True)
                encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
                return f"data:image/jpeg;base64,{encoded}"
        except Exception as exc:
            raise AttachmentError(
                f"无法识别图片: {type(exc).__name__}: {exc}"
            ) from exc

    def fetch(self, url: str) -> str:
        raw = (
            self._read_data_url(url)
            if url.lower().startswith("data:image/")
            else self._download(url)
        )
        return self._to_data_url(raw)


def build_initial_content(
    text: str,
    log: Callable[[str], None] | None = None,
) -> str | list[dict[str, Any]]:
    """Keep text-only prompts unchanged; attach images as multimodal parts."""
    urls = find_image_urls(text)
    if not urls:
        return text
    preparer = ImagePreparer(log)
    parts: list[dict[str, Any]] = []
    for index, url in enumerate(urls[: preparer.max_images], start=1):
        try:
            data_url = preparer.fetch(url)
        except AttachmentError as exc:
            if log is not None:
                log(f"[附件] 第 {index} 张图片预处理失败: {exc}")
            continue
        parts.append(
            {
                "type": "image_url",
                "image_url": {"url": data_url},
            }
        )
    if len(urls) > preparer.max_images and log is not None:
        log(
            f"[附件] 图片较多，只发送前 {preparer.max_images} 张 "
            f"(共 {len(urls)} 张)"
        )
    if not parts:
        return text
    return [{"type": "text", "text": text}, *parts]
