"""Zero-day reports: every finding worth telling someone about, queued here and filed on GitHub.

Each finding (``kos/vulnscan.py``) carries a severity from 1 to 10 and a fingerprint. It is queued
the moment it is found (``queue``), including by a runtime breach (``kos/breach.py``), and sent with
``kos prove report --send``:

* **Severity 7 to 10** (high, critical): the details go to a **private security advisory** (a
  draft only the repository's owners can read), and a public issue says only that a finding of
  that severity in that app was reported privately. A public issue with the details of an
  unfixed hole in a public repository would tell everyone how to use it before it is fixed.
* **Severity 1 to 6**: a normal issue with the details.
* The same hole is never filed twice: the fingerprint is written into the issue and looked up
  first.

The rules every connection follows hold here too (KOS rules 3 and 4): blocked until the owner
names the repository with the password (``kos prove report --repo OWNER/NAME``); one host only
(``api.github.com``, port 443), certificate and host name checked with no way to turn that off, no
redirects; every send asks for the password in the OS's own prompt (sending something off this
computer cannot be undone, so it is never automatic); every attempt goes in the audit log as
``net.github``. The token comes from ``KOS_GITHUB_TOKEN`` or a file that only its owner can read
(``--token-file``); it is never written anywhere by KOS.

Whole numbers only.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path

API = "https://api.github.com"
HOST = "api.github.com"
PRIVATE_FROM = 7
TIMEOUT = 20
MAX_REPLY = 1 << 20
REPO_RE = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
MARK = "kos-finding:"


class ReportError(Exception):
    pass


def _dir(paths) -> Path:
    d = paths.state.joinpath("proof", "reports")
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def _write(path: Path, value) -> None:
    from .paths import atomic_write
    atomic_write(path, json.dumps(value, sort_keys=True, indent=1).encode(), 0o600)


def queue(paths, finding, source: str = "scan") -> Path:
    """Keep a finding until it is sent. The same fingerprint is kept once (the newest wins)."""
    if paths is None:
        from .paths import Paths
        paths = Paths.from_env()
    p = _dir(paths).joinpath(f"{finding.fingerprint}.json")
    _write(p, {"finding": finding.to_dict(), "source": source, "time_ns": time.time_ns(), "sent": ""})
    return p


def pending(paths, include_sent: bool = False) -> list:
    out = []
    for p in sorted(_dir(paths).glob("*.json")):
        if p.stat().st_mode & 0o077:
            raise ReportError(f"{p} is readable by others; refusing to trust it")
        try:
            d = json.loads(p.read_bytes())
        except ValueError:
            continue
        if include_sent or not d.get("sent"):
            out.append(d)
    out.sort(key=lambda d: -d["finding"].get("severity", 0))
    return out


def mark_sent(paths, fingerprint: str, url: str) -> None:
    p = _dir(paths).joinpath(f"{fingerprint}.json")
    d = json.loads(p.read_bytes())
    d["sent"] = url
    _write(p, d)


def set_repo(paths, repo: str) -> None:
    if not REPO_RE.match(repo or ""):
        raise ReportError("the repository is OWNER/NAME")
    d = paths.state.joinpath("proof")
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    _write(d.joinpath("report.json"), {"repo": repo})


def repo(paths) -> str:
    p = paths.state.joinpath("proof", "report.json")
    try:
        if p.stat().st_mode & 0o077:
            raise ReportError(f"{p} is readable by others; refusing to trust it")
        r = json.loads(p.read_bytes()).get("repo", "")
    except FileNotFoundError:
        return ""
    except ValueError:
        return ""
    return r if REPO_RE.match(r or "") else ""


def token(token_file: str = "") -> str:
    if token_file:
        st = os.stat(token_file)
        if st.st_mode & 0o077:
            raise ReportError(f"{token_file} is readable by others: chmod 600 it first")
        t = Path(token_file).read_text().strip()
    else:
        t = os.environ.get("KOS_GITHUB_TOKEN", "").strip()
    if not t:
        raise ReportError("no GitHub token: set KOS_GITHUB_TOKEN or pass --token-file")
    if not re.match(r"^[A-Za-z0-9_]{20,255}$", t):
        raise ReportError("that does not look like a GitHub token")
    return t


# ---------- what is written ----------

def _clean(text: str, n: int) -> str:
    text = "".join(ch for ch in str(text) if ch.isprintable() or ch == "\n")
    return text.replace("@", "@​")[:n]       # never notify anyone by accident


def title(f: dict) -> str:
    return _clean(f"[KOS zero-day] {f['severity']}/10 {f['label']}: {f['title']} in {f['app']}", 250)


def body(f: dict, source: str, public_summary: bool = False) -> str:
    head = [f"**Severity: {f['severity']}/10 ({f['label']})**", "",
            f"* App: `{_clean(f['app'], 80)}`",
            f"* Found by: {_clean(source, 60)}",
            f"* Score: {_clean(f.get('why_score', ''), 200)}"]
    if public_summary:
        lines = head + ["", "The details were reported privately in a security advisory, because the "
                            "hole is not fixed yet. This issue tracks it in public without saying how "
                            "to use it.", ""]
    else:
        where = f"{f['file']}:{f['line']}" if f.get("file") and f.get("line") else (f.get("file") or "-")
        lines = head + [f"* Where: `{_clean(where, 200)}`", "", "### What", _clean(f.get("detail", ""), 2000),
                        "", "### Evidence", "```", _clean(f.get("evidence", ""), 2000), "```",
                        "", "### Fix", _clean(f.get("fix", ""), 3000), ""]
    lines += ["How the score is made: impact (what an attacker would get, 1-6) + reach (seen running 3, "
              "triggered by a real input 2, only in the code 1), +1 if a defence the OS relies on was "
              "beaten, -1 if a later layer still stopped it; kept between 1 and 10 (kos/vulnscan.py).",
              "", f"<!-- {MARK} {f['fingerprint']} -->"]
    return "\n".join(lines)


# ---------- GitHub ----------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _opener():
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = True, ssl.CERT_REQUIRED
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())


def _call(tok: str, method: str, path: str, data=None, opener=None):
    url = API + path
    if not url.startswith(API + "/"):
        raise ReportError("refused: only api.github.com")
    req = urllib.request.Request(url, method=method, data=None if data is None else json.dumps(data).encode(),
                                 headers={"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "kos-prove",
                                          "Content-Type": "application/json"})
    try:
        with (opener or _opener()).open(req, timeout=TIMEOUT) as r:
            return json.loads(r.read(MAX_REPLY) or b"null")
    except urllib.error.HTTPError as e:
        raise ReportError(f"GitHub answered HTTP {e.code} for {method} {path.split('?')[0]}") from None
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLError):
            raise ReportError("refused: could not verify GitHub's certificate") from None
        raise ReportError("could not reach GitHub") from None
    except (OSError, TimeoutError, ValueError):
        raise ReportError("could not reach GitHub") from None


def already_filed(tok: str, repo_: str, fp: str, opener=None) -> str:
    q = urllib.request.quote(f'repo:{repo_} "{MARK} {fp}" in:body')
    res = _call(tok, "GET", f"/search/issues?q={q}&per_page=5", opener=opener)
    items = (res or {}).get("items") or []
    return items[0].get("html_url", "") if items else ""


def file_one(tok: str, repo_: str, entry: dict, opener=None) -> str:
    """File one queued finding. Returns the public URL (the issue)."""
    f = entry["finding"]
    found = already_filed(tok, repo_, f["fingerprint"], opener)
    if found:
        return found
    private = f["severity"] >= PRIVATE_FROM
    if private:
        sev = "critical" if f["severity"] >= 9 else "high"
        _call(tok, "POST", f"/repos/{repo_}/security-advisories", {
            "summary": title(f)[:1024], "description": body(f, entry.get("source", "")),
            "severity": sev, "cwe_ids": [],
            "vulnerabilities": [{"package": {"ecosystem": "other", "name": f"kernal-os/{f['app']}"},
                                 "vulnerable_version_range": None, "patched_versions": None,
                                 "vulnerable_functions": []}]}, opener=opener)
    issue = _call(tok, "POST", f"/repos/{repo_}/issues", {
        "title": title(f) if not private else _clean(
            f"[KOS zero-day] {f['severity']}/10 {f['label']} finding in {f['app']} (details private)", 250),
        "body": body(f, entry.get("source", ""), public_summary=private),
        "labels": ["security", "zero-day", f"severity-{f['severity']}"]}, opener=opener)
    return (issue or {}).get("html_url", "")


def send_all(paths, authority, tok: str, opener=None, out=print) -> int:
    """Send every queued finding, after the password. Returns how many were filed."""
    from .auth import AuditLog
    r = repo(paths)
    if not r:
        raise ReportError("no repository set: kos prove report --repo OWNER/NAME (needs the password)")
    rows = pending(paths)
    if not rows:
        out("nothing to report")
        return 0
    with authority.authorize("proof.report", f"{len(rows)} finding(s) to {HOST} ({r})"):
        sent = 0
        for entry in rows:
            f = entry["finding"]
            try:
                url = file_one(tok, r, entry, opener)
            except ReportError as e:
                AuditLog(paths).record("net.github", f"{r} {f['fingerprint']}", "failed")
                out(f"not sent: {f['fingerprint']} {e}")
                continue
            AuditLog(paths).record("net.github", f"{r} {f['fingerprint']}", "allowed")
            mark_sent(paths, f["fingerprint"], url or "sent")
            out(f"filed {f['severity']}/10 {f['title']} -> {url or '(no URL)'}")
            sent += 1
    return sent
