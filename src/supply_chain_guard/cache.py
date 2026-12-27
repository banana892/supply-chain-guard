"""Tiny JSON file cache: one file per key, written atomically so parallel writers never leave half a file."""

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path


def default_cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "supply-chain-guard"


class JsonCache:
    def __init__(self, directory: Path | None, enabled: bool = True):
        self.dir = directory or default_cache_dir()
        self.enabled = enabled

    def _path(self, key: str) -> Path:
        return self.dir / (hashlib.sha256(key.encode()).hexdigest() + ".json")

    def get(self, key: str, max_age: float | None = None):
        """Return the stored value, or None if missing, expired or unreadable."""
        if not self.enabled:
            return None
        try:
            entry = json.loads(self._path(key).read_text())
        except (OSError, ValueError):
            return None
        if max_age is not None and time.time() - entry["time"] > max_age:
            return None
        return entry["data"]

    def set(self, key: str, data) -> None:
        if not self.enabled:
            return
        self.dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, suffix=".tmp")
        with os.fdopen(fd, "w") as f:
            json.dump({"time": time.time(), "data": data}, f)
        os.replace(tmp, self._path(key))
