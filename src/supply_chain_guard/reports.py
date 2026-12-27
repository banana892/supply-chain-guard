"""Report formats: JSON (our own), CycloneDX 1.6 SBOM, SARIF 2.1.0 (GitHub code scanning) and HTML.

Every format is built from the same ScanResult. Secrets only ever appear masked, because the
ScanResult never holds the raw value. Advisory text is untrusted input and is escaped in HTML.
"""

import hashlib
import html
import uuid
from dataclasses import asdict
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from urllib.parse import quote

from .models import Dependency, Finding, ScanResult
from .policy import Verdict, finding_key, secret_key, suspicion_key

TOOL = "supply-chain-guard"
TOOL_URL = "https://github.com/banana892/supply-chain-guard"
try:
    TOOL_VERSION = version(TOOL)
except PackageNotFoundError:
    TOOL_VERSION = "0.0.0"


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def purl(d: Dependency) -> str:
    """Package URL (https://github.com/package-url/purl-spec)."""
    if d.ecosystem == "PyPI":
        base = f"pkg:pypi/{d.name.lower().replace('_', '-')}"
    else:
        base = f"pkg:npm/{quote(d.name, safe='/')}"  # @scope/name -> %40scope/name
    return f"{base}@{quote(d.version, safe='')}" if d.version else base


def advisory_url(vuln_id: str) -> str:
    return f"https://osv.dev/vulnerability/{vuln_id}"


def status(r: ScanResult) -> str:
    return "complete" if r.complete else "incomplete"


# ---------- JSON ----------


def to_json(r: ScanResult, verdict: Verdict | None = None) -> dict:
    def finding(f: Finding) -> dict:
        return {
            **asdict(f.dependency),
            "id": f.vuln["id"],
            "aliases": f.vuln.get("aliases", []),
            "summary": f.vuln.get("summary", ""),
            "url": advisory_url(f.vuln["id"]),
            "reachability": asdict(f.reachability) if f.reachability else None,
            "score": asdict(f.score) if f.score else None,
        }

    return {
        "schema": "scg-report/1",
        "tool": {"name": TOOL, "version": TOOL_VERSION},
        "generated_at": _now(),
        "status": status(r),
        "summary": {
            "dependencies": len(r.dependencies),
            "not_checked": len(r.unchecked),
            "vulnerabilities": len(r.findings),
            "suspicious": len(r.suspicious),
            "secrets": len(r.secrets),
        },
        "findings": [finding(f) for f in r.findings],
        "unchecked": [{**asdict(d), "reason": why} for d, why in r.unchecked],
        "suspicious": [
            {**asdict(x.dependency), "kind": x.kind, "severity": x.severity, "reason": x.reason}
            for x in r.suspicious
        ],
        "secrets": [asdict(x) for x in r.secrets],
        "warnings": r.warnings,
        "errors": r.errors,
        "notes": r.notes,
        "policy": _verdict_json(verdict),
    }


def _verdict_json(v: Verdict | None) -> dict | None:
    if v is None:
        return None
    return {
        "passed": v.passed,
        "violations": v.violations,
        "incomplete_fails": v.incomplete,
        "ignored": [
            {"key": k, "reason": i.reason, "expires": i.expires.isoformat()} for k, i in v.ignored.items()
        ],
        "unused_ignores": [i.describe() for i in v.unused],
    }


# ---------- CycloneDX 1.6 ----------


def to_cyclonedx(r: ScanResult, root: Path) -> dict:
    project = root.resolve().name or "project"
    components = []
    for d in r.dependencies:
        c = {
            "type": "library",
            "bom-ref": purl(d),
            "name": d.name,
            "purl": purl(d),
            "properties": [
                {"name": "scg:direct", "value": str(d.direct).lower()},
                {"name": "scg:source", "value": d.source},
            ],
        }
        if d.version:
            c["version"] = d.version
        components.append(c)

    vulns = []
    for f in r.findings:
        rating = {"source": {"name": "OSV"}}
        if f.score and f.score.severity:
            rating["severity"] = f.score.severity.lower()
        if f.score and f.score.cvss is not None:
            rating |= {"score": f.score.cvss, "method": "CVSSv31"}
        v = {
            "bom-ref": f"{f.vuln['id']}:{purl(f.dependency)}",
            "id": f.vuln["id"],
            "source": {"name": "OSV", "url": advisory_url(f.vuln["id"])},
            "ratings": [rating],
            "description": f.vuln.get("summary") or f.vuln.get("details", "")[:500],
            "affects": [{"ref": purl(f.dependency)}],
            # Never "not_affected": static reachability cannot prove that. Everything stays in triage.
            "analysis": {"state": "in_triage", "detail": _reach_text(f)},
        }
        if f.score and f.score.fixed_version:
            v["recommendation"] = f"Upgrade to {f.score.fixed_version}"
        vulns.append(v)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _now(),
            "tools": {"components": [{"type": "application", "name": TOOL, "version": TOOL_VERSION}]},
            "component": {"type": "application", "bom-ref": "root", "name": project},
        },
        "components": components,
        # Only root -> direct is known. CycloneDX reads a missing entry as "unknown", not "no dependencies".
        "dependencies": [{"ref": "root", "dependsOn": sorted({purl(d) for d in r.dependencies if d.direct})}],
        "vulnerabilities": vulns,
    }


def _reach_text(f: Finding) -> str:
    if not f.reachability:
        return "reachability not analyzed"
    rc = f.reachability
    where = f" ({', '.join(rc.evidence[:5])})" if rc.evidence else ""
    return f"reachability: {rc.status} - {rc.reason}{where}"


# ---------- SARIF 2.1.0 ----------

_SEC_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "2.0"}  # GitHub's bands
_LEVEL_BY_PRIORITY = {"P1": "error", "P2": "error", "P3": "warning", "P4": "note"}
_LEVEL_BY_SEVERITY = {"high": "error", "medium": "warning", "low": "note"}


def _line_of(root: Path, rel: str, needle: str, cache: dict) -> int:
    """First line of a manifest that mentions the package, so the alert lands on it in the PR."""
    if rel not in cache:
        try:
            cache[rel] = (root / rel).read_text(encoding="utf-8", errors="replace").lower().splitlines()
        except OSError:
            cache[rel] = []
    n = needle.lower()
    return next((i for i, line in enumerate(cache[rel], 1) if n in line), 1)


def _location(uri: str, line: int) -> dict:
    return {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]


def to_sarif(r: ScanResult, root: Path, verdict: Verdict | None = None) -> dict:
    rules: dict[str, dict] = {}
    results = []
    keys: list[str] = []
    lines: dict = {}

    def rule(rule_id: str, short: str, help_text: str, sec: str | None = None, url: str | None = None) -> int:
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": short[:1000] or rule_id},
                "help": {"text": help_text},
                "properties": {"tags": ["security", "supply-chain"]}
                | ({"security-severity": sec} if sec else {}),
            }
            if url:
                rules[rule_id]["helpUri"] = url
        return list(rules).index(rule_id)

    for f in r.findings:
        d, sc = f.dependency, f.score
        vid = f.vuln["id"]
        sec = (
            str(sc.cvss)
            if sc and sc.cvss is not None
            else _SEC_SEVERITY.get(sc.severity if sc else "", "5.5")
        )
        fix = f" Fixed in {sc.fixed_version}." if sc and sc.fixed_version else " No fixed version published."
        idx = rule(
            vid, f.vuln.get("summary") or vid, f"See {advisory_url(vid)}.{fix}", sec, advisory_url(vid)
        )
        why = f" Score {sc.total} ({sc.priority}): {'; '.join(sc.reasons)}." if sc else ""
        res = {
            "ruleId": vid,
            "ruleIndex": idx,
            "level": _LEVEL_BY_PRIORITY.get(sc.priority, "warning") if sc else "warning",
            "message": {
                "text": f"{d.name} {d.version} has known vulnerability {vid}. {_reach_text(f)}.{why}"
            },
            "locations": [_location(d.source, _line_of(root, d.source, d.name, lines))],
            "partialFingerprints": {"scg/v1": _fingerprint(vid, d.ecosystem, d.name, d.version or "")},
        }
        keys.append(finding_key(f))
        if f.reachability and f.reachability.evidence:
            related = []
            for i, ev in enumerate(f.reachability.evidence[:10]):
                path, _, line = ev.rpartition(":")
                related.append({"id": i, **_location(path, int(line))})
            res["relatedLocations"] = related
        results.append(res)

    for x in r.suspicious:
        d = x.dependency
        rid = f"scg/suspicious/{x.kind}"
        idx = rule(
            rid, f"Suspicious package: {x.kind.replace('_', ' ')}", "Review this package before trusting it."
        )
        results.append(
            {
                "ruleId": rid,
                "ruleIndex": idx,
                "level": _LEVEL_BY_SEVERITY[x.severity],
                "message": {"text": f"{d.name} {d.version or ''}: {x.reason}"},
                "locations": [_location(d.source, _line_of(root, d.source, d.name, lines))],
                "partialFingerprints": {"scg/v1": _fingerprint(rid, d.ecosystem, d.name, d.version or "")},
            }
        )
        keys.append(suspicion_key(x))

    for s in r.secrets:
        rid = f"scg/secret/{s.rule}"
        idx = rule(
            rid,
            f"Possible leaked secret: {s.rule}",
            "Revoke the secret, then remove it from the code.",
            "9.0",
        )
        results.append(
            {
                "ruleId": rid,
                "ruleIndex": idx,
                "level": "error",
                "message": {
                    "text": f"Possible {s.rule} ({s.masked}) added in commit {s.commit} and since removed. "
                    "It is still in git history: revoke it."
                    if s.commit
                    else f"Possible {s.rule} ({s.masked}). Revoke it and remove it from the code."
                },
                "locations": [_location(s.file, s.line)],
                "partialFingerprints": {"scg/v1": s.fingerprint},
            }
        )
        keys.append(secret_key(s))

    # Policy ignores become SARIF suppressions: still visible, but marked as accepted with the reason.
    for res, key in zip(results, keys, strict=True):
        if verdict and key in verdict.ignored:
            ig = verdict.ignored[key]
            res["suppressions"] = [{"kind": "external", "justification": f"{ig.reason} (until {ig.expires})"}]

    notifications = [{"level": "error", "message": {"text": m}} for m in r.warnings + r.errors]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_URL,
                        "rules": list(rules.values()),
                    }
                },
                # An incomplete scan is reported as a failed execution, so it can't pass for a clean one.
                "invocations": [
                    {"executionSuccessful": r.complete, "toolExecutionNotifications": notifications}
                ],
                "results": results,
            }
        ],
    }


# ---------- HTML ----------

_CSS = """
:root{--bg:#f7f7f5;--fg:#1d1d1b;--muted:#6b6b66;--line:#e2e2dc;--card:#fff;
--p1:#b42318;--p2:#c4320a;--p3:#b54708;--p4:#475467;--ok:#067647}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
background:var(--bg);color:var(--fg)}main{max-width:1100px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 10px}.muted{color:var(--muted)}
.banner{padding:14px 18px;border-radius:8px;margin:18px 0;font-weight:600}
.banner.bad{background:#fef3f2;color:var(--p1);border:1px solid #fecdca}
.banner.warn{background:#fffaeb;color:var(--p3);border:1px solid #fedf89}
.banner.ok{background:#ecfdf3;color:var(--ok);border:1px solid #abefc6}
.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{background:var(--card);border:1px solid var(--line);
border-radius:8px;padding:12px 16px;min-width:140px}.stat b{display:block;font-size:22px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
tr:last-child td{border-bottom:0}code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace}
.badge{display:inline-block;padding:2px 8px;border-radius:99px;color:#fff;font-size:12px;font-weight:700}
.P1{background:var(--p1)}.P2{background:var(--p2)}.P3{background:var(--p3)}.P4{background:var(--p4)}
.high{background:var(--p1)}.medium{background:var(--p3)}.low{background:var(--p4)}
details summary{cursor:pointer;color:var(--muted);font-size:13px}ul.why{margin:6px 0 0;padding-left:18px}
td code{white-space:nowrap}.scroll{overflow-x:auto}tr.ignored td{opacity:.6}.ign{background:var(--p4)}
"""


def _e(x) -> str:
    return html.escape(str(x), quote=True)


def to_html(r: ScanResult, root: Path, verdict: Verdict | None = None) -> str:
    vulnerable = len({f.dependency for f in r.findings})
    if not r.complete:
        banner = ("bad", "Scan INCOMPLETE: some packages could not be checked. This is not a clean result.")
    elif r.findings or r.secrets or r.suspicious:
        banner = ("warn", "Scan complete: issues found.")
    elif r.unchecked:
        banner = ("warn", "Scan complete, but unpinned packages were not checked.")
    else:
        banner = ("ok", "Scan complete: no known vulnerabilities, suspicious packages or secrets found.")

    ignored = verdict.ignored if verdict else {}

    def ign(key: str) -> tuple[str, str]:
        """(row class, note) for an item a policy ignore accepts."""
        if key not in ignored:
            return "", ""
        i = ignored[key]
        return (
            " class='ignored'",
            f"<br><span class='badge ign'>ignored</span> <span class='muted'>until {_e(i.expires)}: {_e(i.reason)}</span>",
        )

    rows = []
    for f in r.findings:
        d, sc, rc = f.dependency, f.score, f.reachability
        cls, note = ign(finding_key(f))
        why = "".join(f"<li>{_e(x)}</li>" for x in (sc.reasons if sc else []))
        ev = f"<br><code>{_e(', '.join(rc.evidence[:5]))}</code>" if rc and rc.evidence else ""
        rows.append(
            f"<tr{cls}><td><span class='badge {_e(sc.priority)}'>{_e(sc.priority)}</span> {sc.total}</td>"
            f"<td><code>{_e(d.name)} {_e(d.version)}</code><br><span class='muted'>{_e(d.ecosystem)}, "
            f"{'direct' if d.direct else 'indirect'}</span></td>"
            f"<td><a href='{_e(advisory_url(f.vuln['id']))}'>{_e(f.vuln['id'])}</a><br>{_e(f.vuln.get('summary', ''))}"
            f"{note}<details><summary>why this score</summary><ul class='why'>{why}</ul></details></td>"
            f"<td><b>{_e(rc.status if rc else 'unknown')}</b><br><span class='muted'>{_e(rc.reason if rc else '')}"
            f"</span>{ev}</td><td>{_e(sc.fixed_version or '-')}</td></tr>"
        )
    sus = []
    for x in r.suspicious:
        cls, note = ign(suspicion_key(x))
        sus.append(
            f"<tr{cls}><td><span class='badge {_e(x.severity)}'>{_e(x.severity)}</span></td><td><code>{_e(x.dependency.name)}"
            f" {_e(x.dependency.version or '')}</code></td><td>{_e(x.kind)}</td><td>{_e(x.reason)}{note}</td></tr>"
        )
    sec = []
    for x in r.secrets:
        cls, note = ign(secret_key(x))
        sec.append(
            f"<tr{cls}><td><code>{_e(x.where)}</code></td><td>{_e(x.rule)}</td>"
            f"<td><code>{_e(x.masked)}</code>{note}</td></tr>"
        )
    unchecked = [f"<li><code>{_e(d.name)}</code>: {_e(why)}</li>" for d, why in r.unchecked]
    problems = [f"<li>{_e(m)}</li>" for m in r.warnings + r.errors + r.notes]
    policy = ""
    if verdict:
        state = "ok" if verdict.passed else "bad"
        label = "Policy: PASS" if verdict.passed else f"Policy: FAIL ({len(verdict.violations)} violation(s))"
        items = "".join(f"<li>{_e(m)}</li>" for m in verdict.violations)
        items += "".join(
            f"<li class='muted'>Ignored {_e(k)} until {_e(i.expires)}: {_e(i.reason)}</li>"
            for k, i in verdict.ignored.items()
        )
        policy = f"<div class='banner {state}'>{_e(label)}</div>" + (f"<ul>{items}</ul>" if items else "")

    def table(head: list[str], body: list[str], empty: str) -> str:
        if not body:
            return f"<p class='muted'>{_e(empty)}</p>"
        return f"<div class='scroll'><table><tr>{''.join(f'<th>{h}</th>' for h in head)}</tr>{''.join(body)}</table></div>"

    stats = [
        ("Dependencies", len(r.dependencies)),
        ("Vulnerabilities", f"{len(r.findings)} in {vulnerable} pkgs"),
        ("Suspicious", len(r.suspicious)),
        ("Secrets", len(r.secrets)),
        ("Not checked", len(r.unchecked)),
    ]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Supply Chain Guard report: {_e(root.resolve().name)}</title><style>{_CSS}</style></head>
<body><main>
<h1>Supply Chain Guard report</h1>
<div class="muted">{_e(root.resolve().name)} &middot; {_e(_now())} &middot; {TOOL} {_e(TOOL_VERSION)}</div>
<div class="banner {banner[0]}" role="status">{_e(banner[1])}</div>
{policy}
<div class="stats">{"".join(f"<div class='stat'><b>{_e(v)}</b>{_e(k)}</div>" for k, v in stats)}</div>
<h2>Vulnerabilities, highest risk first</h2>
{table(["Score", "Package", "Advisory", "Reachability", "Fix"], rows, "No known vulnerabilities in the checked packages.")}
<p class="muted">"not_found" means no use was found in your code. It is not proof that the issue is unreachable.</p>
<h2>Suspicious packages</h2>
{table(["Severity", "Package", "Signal", "Why"], sus, "No suspicious package signals.")}
<h2>Possible secrets (masked)</h2>
{table(["Location", "Type", "Value"], sec, "No secrets found.")}
{"<h2>Not checked</h2><ul>" + "".join(unchecked) + "</ul>" if unchecked else ""}
{"<h2>Warnings and notes</h2><ul>" + "".join(problems) + "</ul>" if problems else ""}
</main></body></html>
"""


# ---------- Markdown (GitHub job summary) ----------

_MD_SPECIAL = str.maketrans({c: f"\\{c}" for c in "\\`*_[]<>|!#"})


def _md(x) -> str:
    """Escape untrusted text so advisory content cannot add links, images or table cells."""
    return str(x).replace("\n", " ").translate(_MD_SPECIAL)


def to_markdown(r: ScanResult, verdict: Verdict | None = None, limit: int = 20) -> str:
    out = ["## Supply Chain Guard", ""]
    if not r.complete:
        out.append("**Scan INCOMPLETE**: some packages could not be checked. This is not a clean result.")
    if verdict:
        out.append(
            f"**Policy: {'PASS' if verdict.passed else 'FAIL'}**"
            + (f" ({len(verdict.violations)} violation(s))" if verdict.violations else "")
        )
    out += [
        "",
        f"{len(r.dependencies)} dependencies · {len(r.findings)} vulnerabilities · "
        f"{len(r.suspicious)} suspicious · {len(r.secrets)} possible secrets · {len(r.unchecked)} not checked",
        "",
    ]
    ignored = verdict.ignored if verdict else {}
    if r.findings:
        out += ["| Priority | Package | Advisory | Reachability | Fix |", "|---|---|---|---|---|"]
        for f in r.findings[:limit]:
            d, sc, rc = f.dependency, f.score, f.reachability
            tag = " (ignored)" if finding_key(f) in ignored else ""
            out.append(
                f"| {sc.priority} {sc.total}{tag} | {_md(d.name)} {_md(d.version)} | {_md(f.vuln['id'])} "
                f"| {_md(rc.status if rc else 'unknown')} | {_md(sc.fixed_version or '-')} |"
            )
        if len(r.findings) > limit:
            out.append(f"\n…and {len(r.findings) - limit} more in the full report.")
    for x in r.suspicious:
        out.append(f"- Suspicious ({_md(x.severity)}): {_md(x.dependency.name)}: {_md(x.reason)}")
    for s in r.secrets:
        out.append(f"- Possible secret: {_md(s.rule)} at {_md(s.where)} ({_md(s.masked)})")
    if verdict and verdict.violations:
        out += ["", "<details><summary>Policy violations</summary>", ""]
        out += [f"- {_md(v)}" for v in verdict.violations]
        out += ["", "</details>"]
    for n in r.notes + r.warnings + r.errors:
        out.append(f"\n> {_md(n)}")
    return "\n".join(out) + "\n"
