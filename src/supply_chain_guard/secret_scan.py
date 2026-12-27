"""Find leaked secrets in project files. The secret value never leaves this module unmasked:
findings carry only a masked preview and a fingerprint that is not derived from the secret.
"""

import hashlib
import math
import os
import re
from collections import Counter
from pathlib import Path

from .discover import walk
from .models import SecretFinding

RULES = [
    ("aws-access-key-id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("github-token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b")),
    ("github-fine-grained-token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{82})\b")),
    ("slack-token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("stripe-live-key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{24,})\b")),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("npm-token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("private-key", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)")),
]
_KEYWORDS = r"secret|token|passw(?:or)?d|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential"
_NAME = rf"[\w.-]*(?:{_KEYWORDS})[\w.-]*"
_VALUE = r"[A-Za-z0-9+/=_\-.!@#$%^&*~]{12,}"
GENERIC_QUOTED = re.compile(rf"(?i)\b{_NAME}\s*[:=]\s*([\"'])({_VALUE})\1")
GENERIC_BARE = re.compile(rf"(?i)^\s*(?:export\s+)?{_NAME}\s*[:=]\s*({_VALUE})\s*$")  # .env / yaml / ini
BARE_OK = (".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml")
PLACEHOLDERS = ("example", "sample", "dummy", "changeme", "placeholder", "your", "xxxx", "****", "redacted")
MIN_ENTROPY = 3.2  # bits per character; random keys sit around 4-6, words and identifiers lower
SKIP_FILES = {"package-lock.json", "poetry.lock", "uv.lock", "yarn.lock", "pnpm-lock.yaml", "Pipfile.lock"}
MAX_BYTES = 1_000_000


def entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def mask(secret: str) -> str:
    """Show at most 4 leading characters (usually just the key type, e.g. AKIA) and never the length."""
    return secret[: min(4, len(secret) // 4)] + "********"


ENV_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")  # GITHUB_TOKEN_VALUE: a variable name, not a value


def _plausible(value: str) -> bool:
    low = value.lower()
    return (
        entropy(value) >= MIN_ENTROPY
        and not any(p in low for p in PLACEHOLDERS)
        and len(set(value)) > 4
        and not ENV_NAME.fullmatch(value)
    )


def _bare_allowed(path: Path) -> bool:
    return path.name.startswith(".env") or path.suffix in BARE_OK


def scan_text(text: str, rel: str, bare_ok: bool) -> list[SecretFinding]:
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        hits = [(rule, m.group(1)) for rule, rx in RULES for m in rx.finditer(line)]
        if not hits:
            generic = [m.group(2) for m in GENERIC_QUOTED.finditer(line)]
            if bare_ok and (m := GENERIC_BARE.match(line)):
                generic.append(m.group(1))
            hits = [("generic-secret", v) for v in generic if _plausible(v)]
        for rule, value in hits:
            shown = "<private key block>" if rule == "private-key" else mask(value)
            # Fingerprint from location and rule, not the value: a hash of a weak password could be cracked.
            fp = hashlib.sha256(f"{rel}|{rule}|{shown}".encode()).hexdigest()[:16]
            out.append(SecretFinding(rule, rel, lineno, shown, fp))
    return out


def scan_secrets(root: Path, exclude=()) -> list[SecretFinding]:
    root = root.resolve()
    out: list[SecretFinding] = []
    for here, _, filenames in walk(root, exclude):
        for fn in filenames:
            path = here / fn
            if fn in SKIP_FILES or fn.endswith((".min.js", ".map")):
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\0" in data[:8192]:  # binary
                continue
            rel = os.path.relpath(path, root)
            out += scan_text(data.decode("utf-8", errors="replace"), rel, _bare_allowed(path))
    return out
