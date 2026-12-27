"""JSON over HTTP with retries, shared by the OSV and package-registry clients."""

import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable

from .cache import JsonCache

Transport = Callable[[str, str, dict | None], dict]


class FetchError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def http_transport(method: str, url: str, body: dict | None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json", "User-Agent": "supply-chain-guard"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        if "json" in resp.headers.get("Content-Type", "json"):
            return json.load(resp)
        return {"text": resp.read(1_000_000).decode("utf-8", errors="replace")}  # e.g. wheel METADATA


class JsonClient:
    def __init__(self, cache: JsonCache, transport: Transport | None = None, retries=3, backoff=1.0):
        self.cache = cache
        self.transport = transport or http_transport
        self.retries = retries
        self.backoff = backoff

    def _call(self, method: str, url: str, body: dict | None = None) -> dict:
        last: Exception | None = None
        for attempt in range(self.retries):
            try:
                return self.transport(method, url, body)
            except urllib.error.HTTPError as e:  # subclass of URLError, so it must come first
                if e.code < 500 and e.code != 429:
                    raise FetchError(f"HTTP {e.code} from {url}", e.code) from e
                last = e
            except (OSError, ValueError) as e:  # URLError, timeouts, bad JSON
                last = e
            if attempt < self.retries - 1:
                time.sleep(self.backoff * 2**attempt)
        raise FetchError(f"{url}: {last}")
