"""HTTP client abstraction for collector plugins."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional


@dataclass(frozen=True)
class HttpResponse:
    url: str
    status_code: int
    headers: Dict[str, str]
    text: str
    content: bytes = b""


class HttpClient:
    """Small wrapper around requests so tests can inject fixture clients."""

    def __init__(
        self,
        timeout: float = 30.0,
        user_agent: str = "FIRMTRACE/0.1 (+https://example.invalid/firmtrace)",
    ) -> None:
        self.timeout = timeout
        self.session = _requests().Session()
        self.session.headers.update({"User-Agent": user_agent})

    def get(self, url: str) -> HttpResponse:
        response = self.session.get(url, timeout=self.timeout)
        content_type = response.headers.get("content-type", "")
        text = response.text if _looks_textual(content_type) else ""
        return HttpResponse(
            url=response.url,
            status_code=response.status_code,
            headers=dict(response.headers),
            text=text,
            content=response.content,
        )

    def post_json(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Optional[Dict[str, str]] = None,
    ) -> HttpResponse:
        response = self.session.post(url, json=payload, headers=headers or {}, timeout=self.timeout)
        content_type = response.headers.get("content-type", "")
        text = response.text if _looks_textual(content_type) else ""
        return HttpResponse(
            url=response.url,
            status_code=response.status_code,
            headers=dict(response.headers),
            text=text,
            content=response.content,
        )

    def head(self, url: str) -> HttpResponse:
        response = self.session.head(url, timeout=self.timeout, allow_redirects=True)
        return HttpResponse(
            url=response.url,
            status_code=response.status_code,
            headers=dict(response.headers),
            text="",
            content=b"",
        )

    def stream(self, url: str, chunk_size: int = 1024 * 1024) -> Iterable[bytes]:
        with self.session.get(url, stream=True, timeout=self.timeout) as response:
            response.raise_for_status()
            for chunk in response.iter_content(chunk_size=chunk_size):
                if chunk:
                    yield chunk


def content_length(headers: Dict[str, str]) -> Optional[int]:
    value = headers.get("content-length") or headers.get("Content-Length")
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _looks_textual(content_type: str) -> bool:
    lowered = content_type.casefold()
    return (
        "text/" in lowered
        or "html" in lowered
        or "json" in lowered
        or "xml" in lowered
        or lowered == ""
    )


def _requests():
    import requests

    return requests
