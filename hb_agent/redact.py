from __future__ import annotations

from typing import Any
from urllib.parse import quote, urlsplit


class Redactor:
    """Remove credentials from anything that may be logged or written."""

    def __init__(self, secrets: list[str] | tuple[str, ...] = ()) -> None:
        values: list[str] = []
        for secret in secrets:
            if not secret:
                continue
            text = str(secret)
            values.append(text)
            encoded = quote(text, safe="")
            if encoded != text:
                values.append(encoded)
        # Longest first so a short secret does not split a longer one.
        self._secrets = sorted(set(values), key=len, reverse=True)

    def text(self, value: str) -> str:
        if not isinstance(value, str):
            return value
        result = value
        for secret in self._secrets:
            if secret in result:
                result = result.replace(secret, "***")
        return result

    def obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {
                self.text(str(key)): self.obj(item)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self.obj(item) for item in value]
        return value


def secrets_from_url(url: str) -> list[str]:
    """Return URL credential parts that should be hidden in logs."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    return [part for part in (parts.username, parts.password) if part]


def secrets_from_proxy_env(environ: dict[str, str] | None = None) -> list[str]:
    """Return credentials embedded in the proxy environment variables."""
    if environ is None:
        import os

        environ = os.environ
    secrets: list[str] = []
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        value = environ.get(name)
        if value:
            secrets.extend(secrets_from_url(value))
    return secrets
