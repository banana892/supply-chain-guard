import json
import os
import subprocess

from supply_chain_guard.cli import main
from supply_chain_guard.secret_scan import scan_history

# Built at runtime so no token-shaped string is ever stored in this repository.
TOKEN = "gh" + "p_" + "Zq8rT2vLm4Xw9Kc1Bn7Yh3Ds6Fg0Pj5Ua2Ee"
OTHER = "gh" + "p_" + "Mn4Vb8Xc2Zl6Kj0Hg5Fd9Sa3Qw7Er1Ty2Uio"
ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], env=ENV, check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(repo, files: dict, message: str) -> str:
    for rel, text in files.items():
        path = repo / rel
        if text is None:
            path.unlink()
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD")


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    return repo


def test_secret_removed_later_is_found_at_the_commit_that_added_it(tmp_path):
    repo = make_repo(tmp_path)
    commit(repo, {"README.md": "demo\n"}, "start")
    added = commit(repo, {"app/config.py": f'# settings\nDEBUG = True\nTOKEN = "{TOKEN}"\n'}, "add config")
    commit(repo, {"app/config.py": "# settings\nDEBUG = True\n"}, "remove token")
    commit(
        repo, {"package-lock.json": f'{{"x": "{OTHER}"}}\n', "vendor/ignored.py": f'k = "{OTHER}"\n'}, "skip"
    )
    found, errors = scan_history(repo, exclude=("vendor",))
    assert errors == []
    assert len(found) == 1
    f = found[0]
    assert (f.rule, f.file, f.line, f.commit) == ("github-token", "app/config.py", 3, added[:8])
    assert (
        TOKEN not in json.dumps(f.__dict__)
        and f.where == f"app/config.py:3 (commit {added[:8]}, since removed)"
    )


def test_cli_history_reports_once_and_pr_mode_shows_only_what_the_pr_added(tmp_path, capsys):
    repo = make_repo(tmp_path)
    commit(repo, {"old.py": f'TOKEN = "{OTHER}"\n'}, "old leak")
    base = commit(repo, {"old.py": "x = 1\n"}, "removed old leak")
    commit(repo, {"new.py": f'TOKEN = "{TOKEN}"\n', "still.py": f'K = "{OTHER}"\n'}, "pr leak")
    commit(repo, {"new.py": None}, "pr removes its leak")

    def run(*extra):
        main(["scan", str(repo), "--no-registry", "--no-cache", "--json", "-", *extra])
        return json.loads(capsys.readouterr().out)["secrets"]

    assert [s["file"] for s in run()] == ["still.py"]  # files only
    full = run("--history")
    assert sorted((s["file"], bool(s["commit"])) for s in full) == [
        ("new.py", True),
        ("old.py", True),
        ("still.py", False),  # old.py's value is OTHER too, but
    ]  # its fingerprint is tied to the file, so it is a separate finding
    assert sorted(s["file"] for s in run("--history", "--base-ref", base)) == ["new.py", "still.py"]


def test_shallow_clone_and_non_repo_are_reported_as_incomplete(tmp_path):
    repo = make_repo(tmp_path)
    commit(repo, {"a.txt": "1\n"}, "one")
    commit(repo, {"a.txt": "2\n"}, "two")
    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(shallow)], env=ENV, check=True
    )
    _, errors = scan_history(shallow)
    assert errors and "shallow clone" in errors[0]
    plain = tmp_path / "plain"
    plain.mkdir()
    found, errors = scan_history(plain)
    assert found == [] and "not a git repository" in errors[0]
