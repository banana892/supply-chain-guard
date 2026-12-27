"""All secrets here are fake and assembled at runtime, so this file never contains a token-shaped string."""

import json

import pytest

from supply_chain_guard.cli import main
from supply_chain_guard.secret_scan import entropy, mask, scan_secrets, scan_text

FAKE = {
    "aws-access-key-id": "AKIA" + "FAKEKEY0TEST0001",
    "github-token": "ghp" + "_" + "Fake0Token0For0Tests0Only0aaaaaaaaaa",
    "slack-token": "xoxb" + "-" + "000000000-fake-test-token",
    "stripe-live-key": "sk" + "_live_" + "FakeStripeKeyForTests000",
    "google-api-key": "AIza" + "Fake_Google_Api_Key_For_Tests_00000",
    "npm-token": "npm" + "_" + "FakeNpmTokenForTestsOnly000000000000",
}


@pytest.mark.parametrize(("rule", "secret"), FAKE.items(), ids=list(FAKE))  # keep values out of test ids
def test_known_token_formats(rule, secret):
    found = scan_text(f'config = "{secret}"\n', "app.py", False)
    assert [(f.rule, f.line) for f in found] == [(rule, 1)]


def test_private_key_header():
    text = "x = 1\n-----BEGIN RSA " + "PRIVATE KEY-----\nMIIfake\n"
    found = scan_text(text, "key.pem", False)
    assert [(f.rule, f.line, f.masked) for f in found] == [("private-key", 2, "<private key block>")]


def test_generic_assignment_needs_entropy_and_no_placeholder():
    real_looking = "q8" + "Zr4Lm2Vx9Tb7Kc"
    assert scan_text(f'API_KEY = "{real_looking}"', "a.py", False)[0].rule == "generic-secret"
    assert scan_text('password = "your-password-here"', "a.py", False) == []  # placeholder
    assert scan_text('token = "aaaaaaaaaaaaaaaa"', "a.py", False) == []  # no entropy
    assert scan_text("secret_key = settings.SECRET_KEY_VALUE", "a.py", False) == []  # code, not a literal
    assert scan_text('author = "q8Zr4Lm2Vx9Tb7Kc"', "a.py", False) == []  # name is not secret-like


def test_bare_values_only_in_config_files():
    line = "DB_PASSWORD=" + "q8Zr4Lm2Vx9Tb7Kc"
    assert len(scan_text(line, ".env", True)) == 1
    assert scan_text(line, "notes.md", False) == []


def test_mask_never_reveals_more_than_four_chars_or_the_length():
    assert mask(FAKE["aws-access-key-id"]) == "AKIA********"
    assert mask("abcdefghijkl") == "abc********"
    assert len(mask("x" * 12)) == len(mask("x" * 64)) - 1  # 3 vs 4 leading chars, same stars


def test_entropy():
    assert entropy("aaaa") == 0
    assert entropy("abcd") == 2


def test_walk_skips_lockfiles_binaries_and_vendor_dirs(tmp_path):
    s = FAKE["aws-access-key-id"]
    (tmp_path / "app.py").write_text(f'KEY = "{s}"\n')
    (tmp_path / "package-lock.json").write_text(f'"{s}"')
    (tmp_path / "blob.bin").write_bytes(b"\0" + s.encode())
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(s)
    assert [(f.file, f.line) for f in scan_secrets(tmp_path)] == [("app.py", 1)]


def test_fingerprint_is_stable_and_not_the_secret(tmp_path):
    s = FAKE["github-token"]
    a = scan_text(f'"{s}"', "a.py", False)[0]
    b = scan_text(f'\n\n"{s}"', "a.py", False)[0]
    assert a.fingerprint == b.fingerprint  # same file, rule, masked: moving lines keeps the id
    assert s not in a.fingerprint and s[4:] not in repr(a)


def test_raw_secret_never_appears_in_cli_output(tmp_path, capsys, monkeypatch):
    for i, s in enumerate(FAKE.values()):
        (tmp_path / f"f{i}.py").write_text(f'token = "{s}"\n')
    monkeypatch.setattr("supply_chain_guard.net.http_transport", lambda *a: {"results": []})
    for fmt in ([], ["--json"]):
        main(["scan", str(tmp_path), "--no-cache", "--no-registry", *fmt])
        out = capsys.readouterr()
        text = out.out + out.err
        for s in FAKE.values():
            assert s not in text and s[4:] not in text
    assert len(json.loads(text)["secrets"]) == len(FAKE)


def test_generic_rule_skips_values_that_are_variable_names():
    assert scan_text('GITHUB_TOKEN_ENV = "GITHUB_TOKEN_VALUE"', "a.py", False) == []
    assert scan_text('api_key = "PROD_STRIPE_KEY2"', "a.py", False) == []
    # mixed case or no underscore still counts
    mixed = "Xq7_" + "Lm9Pz2_Kd8Rt"
    assert scan_text(f'api_key = "{mixed}"', "a.py", False)[0].rule == "generic-secret"
