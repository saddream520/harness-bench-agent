from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit


USAGE = (
    '用法: <程序名> --baseurl <模型地址> --key <临时凭据> '
    'prompt "<完整提示词>"'
)


class CliError(ValueError):
    pass


@dataclass(frozen=True)
class CliArgs:
    baseurl: str
    key: str
    prompt: str


def parse_cli(argv: list[str]) -> CliArgs:
    if len(argv) != 6:
        raise CliError(
            f"需要正好 6 个参数，实际 {len(argv)} 个。{USAGE}"
        )
    if argv[0] != "--baseurl":
        raise CliError(f"第 1 个参数必须是 --baseurl。{USAGE}")
    if argv[2] != "--key":
        raise CliError(f"第 3 个参数必须是 --key。{USAGE}")
    if argv[4] != "prompt":
        raise CliError(f"第 5 个参数必须是 prompt。{USAGE}")

    baseurl = argv[1].strip()
    key = argv[3]
    prompt = argv[5]
    if not baseurl:
        raise CliError("--baseurl 不能为空")
    try:
        parts = urlsplit(baseurl)
    except ValueError as exc:
        raise CliError(f"--baseurl 不是合法 URL: {exc}") from exc
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise CliError("--baseurl 必须是 http:// 或 https:// 开头的完整地址")
    if parts.query or parts.fragment:
        raise CliError("--baseurl 不能包含查询参数或片段")
    if not key.strip():
        raise CliError("--key 不能为空")
    if not prompt.strip():
        raise CliError("prompt 不能为空")
    return CliArgs(baseurl=baseurl.rstrip("/"), key=key, prompt=prompt)
