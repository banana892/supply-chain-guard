"""PR mode: scan the base branch too, and keep only what the pull request adds."""

import io
import subprocess
import tarfile
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from .models import ScanResult
from .policy import Policy, evaluate, finding_key, secret_key, suspicion_key, unchecked_key


class BaseRefError(Exception):
    pass


def _git(root: Path, *args: str) -> bytes:
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=True).stdout
    except FileNotFoundError as e:
        raise BaseRefError("git is not installed") from e
    except subprocess.CalledProcessError as e:
        raise BaseRefError(e.stderr.decode(errors="replace").strip() or str(e)) from e


@contextmanager
def base_tree(root: Path, ref: str) -> Iterator[Path]:
    """The scanned folder as it is at `ref`, extracted with `git archive` (no checkout, no hooks run)."""
    # Run from inside the scanned folder, git archive returns only that folder, with paths relative to it.
    data = _git(root, "archive", "--format=tar", ref, "--", ".")
    with tempfile.TemporaryDirectory(prefix="scg-base-") as tmp:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            tar.extractall(tmp, filter="data")  # refuses absolute paths, .. and device files
        yield Path(tmp)


def only_new(head: ScanResult, base: ScanResult, policy: Policy) -> ScanResult:
    """Head result filtered to what the PR adds: items missing on the base branch, plus items
    that only break the policy now (e.g. the PR starts calling a vulnerable function)."""
    if not base.complete:
        note = "base branch scan was incomplete, so every issue is treated as new"
        return replace(head, notes=[*head.notes, note])

    head_v, base_v = evaluate(head, policy), evaluate(base, policy)
    base_keys = {finding_key(f) for f in base.findings}
    base_keys |= {suspicion_key(s) for s in base.suspicious}
    base_keys |= {secret_key(s) for s in base.secrets}
    base_keys |= {unchecked_key(d, why) for d, why in base.unchecked}

    def new(key: str) -> bool:
        return key not in base_keys or (key in head_v.failing and key not in base_v.failing)

    filtered = replace(
        head,
        findings=[f for f in head.findings if new(finding_key(f))],
        suspicious=[s for s in head.suspicious if new(suspicion_key(s))],
        secrets=[s for s in head.secrets if new(secret_key(s))],
        unchecked=[(d, why) for d, why in head.unchecked if new(unchecked_key(d, why))],
    )
    dropped = (
        len(head.findings)
        - len(filtered.findings)
        + len(head.suspicious)
        - len(filtered.suspicious)
        + len(head.secrets)
        - len(filtered.secrets)
    )
    note = f"PR mode: {dropped} issue(s) already present on the base branch are not shown"
    return replace(filtered, notes=[*filtered.notes, note])
