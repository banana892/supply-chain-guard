"""Look up known vulnerabilities on OSV.dev (https://google.github.io/osv.dev/api/).

A failed lookup is never treated as "no vulnerabilities": the package is reported as not checked
and the scan as incomplete.
"""

import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from .cache import JsonCache
from .models import Dependency, Finding

API = "https://api.osv.dev/v1"
BATCH_SIZE = 1000  # OSV's limit per querybatch call
QUERY_TTL = 3600  # new advisories appear daily; one batch call is cheap, so keep this short
MAX_PAGES = 50

Transport = Callable[[str, str, dict | None], dict]


class OSVError(Exception):
    pass


def http_transport(method: str, url: str, body: dict | None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json", "User-Agent": "supply-chain-guard"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


class OSVClient:
    def __init__(self, cache: JsonCache, transport: Transport = http_transport, retries=3, backoff=1.0):
        self.cache = cache
        self.transport = transport
        self.retries = retries
        self.backoff = backoff

    def _call(self, method: str, url: str, body: dict | None = None) -> dict:
        last: Exception | None = None
        for attempt in range(self.retries):
            try:
                return self.transport(method, url, body)
            except urllib.error.HTTPError as e:  # subclass of URLError, so it must come first
                if e.code < 500 and e.code != 429:
                    raise OSVError(f"HTTP {e.code} from {url}") from e
                last = e
            except (OSError, ValueError) as e:  # URLError, timeouts, bad JSON
                last = e
            if attempt < self.retries - 1:
                time.sleep(self.backoff * 2**attempt)
        raise OSVError(f"{url}: {last}")

    def _batch(self, deps: list[Dependency]) -> list[list[dict]]:
        """Vulnerability refs ({id, modified}) for each dep, following OSV's per-query pagination."""
        queries = [
            {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version} for d in deps
        ]
        out: list[list[dict]] = [[] for _ in deps]
        pending, tokens = list(range(len(deps))), {}
        for _ in range(MAX_PAGES):
            if not pending:
                return out
            body = {
                "queries": [
                    {**queries[i], **({"page_token": tokens[i]} if i in tokens else {})} for i in pending
                ]
            }
            results = self._call("POST", f"{API}/querybatch", body).get("results")
            if not isinstance(results, list) or len(results) != len(pending):
                raise OSVError("unexpected querybatch response")
            nxt = []
            for i, r in zip(pending, results, strict=True):
                out[i] += [{"id": v["id"], "modified": v.get("modified")} for v in r.get("vulns", [])]
                if r.get("next_page_token"):
                    tokens[i] = r["next_page_token"]
                    nxt.append(i)
            pending = nxt
        raise OSVError("too many result pages")

    def _details(self, ref: dict) -> dict:
        key = "vuln:" + ref["id"]
        cached = self.cache.get(key)
        # Compare with the batch's own timestamp: querybatch rounds to microseconds, /vulns has nanoseconds.
        if cached is not None and cached.get("seen_modified") == ref["modified"]:
            return cached["vuln"]
        vuln = self._call("GET", f"{API}/vulns/{quote(ref['id'], safe='')}")
        self.cache.set(key, {"seen_modified": ref["modified"], "vuln": vuln})
        return vuln

    def check(self, deps: list[Dependency]):
        """Return (findings, unchecked[(dep, reason)], errors)."""
        unchecked = [(d, "version not pinned") for d in deps if not d.version]
        refs: dict[Dependency, list[dict]] = {}
        todo = []
        for d in deps:
            if d.version:
                cached = self.cache.get(_query_key(d), QUERY_TTL)
                if cached is None:
                    todo.append(d)
                else:
                    refs[d] = cached

        errors = []
        for start in range(0, len(todo), BATCH_SIZE):
            chunk = todo[start : start + BATCH_SIZE]
            try:
                results = self._batch(chunk)
            except (OSVError, KeyError, TypeError, AttributeError) as e:
                errors.append(f"OSV query failed for {len(chunk)} packages: {e}")
                unchecked += [(d, "OSV query failed") for d in chunk]
                continue
            for d, r in zip(chunk, results, strict=True):
                refs[d] = r
                self.cache.set(_query_key(d), r)

        unique = {r["id"]: r for rs in refs.values() for r in rs}
        with ThreadPoolExecutor(max_workers=8) as pool:
            fetched = dict(zip(unique, pool.map(self._safe_details, unique.values()), strict=True))
        for vid, v in fetched.items():
            if v is None:
                errors.append(f"could not fetch details for {vid}")

        findings = []
        for d, rs in refs.items():
            seen: set[str] = set()  # the same issue often has a GHSA and a PYSEC id: report it once
            for r in rs:
                vuln = fetched[r["id"]] or {"id": r["id"], "summary": "(details unavailable: OSV error)"}
                ids = {r["id"], *vuln.get("aliases", [])}
                if vuln.get("withdrawn") or ids & seen:
                    continue
                seen |= ids
                findings.append(Finding(d, vuln))
        return findings, unchecked, errors

    def _safe_details(self, ref: dict) -> dict | None:
        try:
            return self._details(ref)
        except OSVError:
            return None


def _query_key(d: Dependency) -> str:
    return f"query:{d.ecosystem}:{d.name}:{d.version}"
