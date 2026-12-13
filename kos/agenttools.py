"""The assistant's tools: what the local agent (kos/agentrun.py) can do, beyond reading one folder.

The big assistants work because they have a harness: read, search and edit files, run code, look things up on
the web, keep a plan, remember things between sessions, and see the system they run on. This module gives the
local agent the same kinds of tools, each one shaped by the KOS rules instead of bolted on around them:

=================  ======================================================  =====================================
tool               what it does                                            the password
=================  ======================================================  =====================================
list_files         list a folder in the workspace                          once per run (agentrun)
read_file          read the start of a text file in the workspace          once per run
find_files         every file whose path matches a pattern (``**/*.py``)    once per run
search             lines matching a regular expression, with file:line      once per run
write_file         create a NEW file (never overwrites)                    every call, naming the file and size
edit_file          replace one exact, unique piece of text in a file       every call, naming the file and change
run_code           run code as a sandboxed one-shot app (kos/coderun.py)   every call, the OS's own ``code.run``
web_fetch          read one https page as text                             every call, naming the address
web_search         search the web (DuckDuckGo), titles + links + snippets  every call, naming the words
plan               the agent's own checklist for this run                  none: it touches nothing
remember           keep a note for later runs (sealed, kos/crypto.py)      every call
recall             read those notes back                                   once per run
system_info        memory, load, battery, network, settings                the OS's own ``system.read``
list_apps          the installed apps                                      the OS's own ``app.list``
security_check     everything KOS can verify about itself                  the OS's own ``security.check``
audit_log          the newest lines of the authorization log               the OS's own ``audit.read``
search_computer    the owner's chosen folders, notes, past actions (local)  the OS's own ``search.read``
clock              the time                                                the OS's own ``clock.read``
=================  ======================================================  =====================================

What it deliberately does not have, and why
-------------------------------------------
* **No shell.** A shell command runs with *your* rights over the whole computer, which no prompt can describe
  honestly. ``run_code`` is the stand-in: one program in the sandbox, no network, no files of yours, and the
  security scan first. It cannot see the workspace; the agent passes data in the code it writes.
* **No opening or driving other apps.** Rule 6: there is no API between apps, and an agent is not an exception.
* **Edits are checked writes.** ``edit_file`` goes through the same applier sync uses (kos/syncer.py): the file
  must still have the hash it had when it was read, no symlink is followed, and the new bytes are hash-checked
  before they replace the old ones.
* **The web is read-only and verified** (rule 4): ``https`` with the certificate checked, no plain ``http``, a
  redirect to another host is not followed (the agent is told where it leads and must ask again, so the next
  prompt names that host). *Gap, said plainly:* this is the OS's own connection, which the kernel firewall does
  not cover (kos/firewall.py); the per-call password and the ``net.agent`` audit line are the guard.
* **Memory is sealed at rest** (rule 8) under the purpose ``agent-memory``; a wrong key or a flipped byte gives
  the one error ``cannot decrypt`` and nothing else. Without the encryption library there is no memory tool.

Everything a tool returns is untrusted text (a file, a web page) and goes back to the model inside agentrun's
random fence. Whole numbers only. Standard library only.
"""

from __future__ import annotations

import fnmatch
import html
import html.parser
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

from . import portable
from .agentrun import AgentError, Tool, workspace_tools
from .auth import AuditLog, Authority
from .paths import Paths, atomic_write
from .servicespec import Arg
from .syncer import Applier

MAX_WALK = 5000                  # files looked at by find_files / search
MAX_MATCHES = 200
MAX_GREP_FILE = 1 << 20          # files bigger than this are skipped by search
MAX_PATTERN = 200
MAX_EDIT = 262_144
MAX_PAGE = 2 << 20               # bytes read from one web page
MAX_PAGE_TEXT = 12_000
MAX_NOTES = 200
MAX_NOTE = 2000
MAX_PLAN = 30
MEMORY_PURPOSE = "agent-memory"
WEB_TIMEOUT = 20
SEARCH_URL = "https://html.duckduckgo.com/html/?q="


class Harness(dict):
    """The tools for one run, by name, plus ``close()`` to wipe what the run held (the memory key)."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._closers: list = []

    def close(self) -> None:
        for fn in self._closers:
            try:
                fn()
            except Exception:
                pass
        self._closers.clear()


# ---- the workspace --------------------------------------------------------------------------------

def _walk(root: Path, limit: int = MAX_WALK):
    """Relative paths of the regular files under ``root``: no symlinks followed, KOS's own ``.kos-`` files left out."""
    n, stack = 0, [("", root)]
    while stack:
        rel_dir, cur = stack.pop()
        try:
            entries = sorted(os.scandir(cur), key=lambda e: e.name, reverse=True)
        except OSError:
            continue
        for e in entries:
            if e.name.startswith(portable.RESERVED_PREFIX) or e.is_symlink():
                continue
            rel = f"{rel_dir}/{e.name}" if rel_dir else e.name
            if e.is_dir(follow_symlinks=False):
                if e.name not in (".git", "__pycache__", "node_modules"):
                    stack.append((rel, Path(e.path)))
            elif e.is_file(follow_symlinks=False):
                yield rel
                n += 1
                if n >= limit:
                    return


def _matches(rel: str, pattern: str) -> bool:
    if fnmatch.fnmatchcase(rel, pattern):
        return True
    if pattern.startswith("**/"):                     # "**/*.py" also matches "a.py" at the top
        return fnmatch.fnmatchcase(rel, pattern[3:]) or fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], pattern[3:])
    return "/" not in pattern and fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], pattern)


def file_tools(root: Path) -> dict[str, Tool]:
    root = Path(root)
    ap = Applier(root)

    def find_files(a: dict) -> str:
        pat = a["pattern"]
        if len(pat) > MAX_PATTERN:
            raise AgentError("the pattern is too long")
        hits = [r for r in _walk(root) if _matches(r, pat)]
        out = hits[:MAX_MATCHES]
        if len(hits) > MAX_MATCHES:
            out.append(f"... and {len(hits) - MAX_MATCHES} more")
        return "\n".join(out) or "no files match"

    def search(a: dict) -> str:
        pat, glob = a["pattern"], a["glob"]
        if len(pat) > MAX_PATTERN:
            raise AgentError("the pattern is too long")
        try:
            rx = re.compile(pat, 0 if a["case"] else re.IGNORECASE)
        except re.error as e:
            raise AgentError(f"not a regular expression: {e}") from None
        out, files = [], 0
        for rel in _walk(root):
            if glob and not _matches(rel, glob):
                continue
            p = root.joinpath(*rel.split("/"))
            try:
                if os.lstat(p).st_size > MAX_GREP_FILE:
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            if b"\0" in data[:4096]:
                continue                                   # binary
            files += 1
            for i, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
                if rx.search(line):
                    out.append(f"{rel}:{i}: {line.strip()[:240]}")
                    if len(out) >= MAX_MATCHES:
                        return "\n".join(out + [f"... stopped at {MAX_MATCHES} matches"])
        return "\n".join(out) or f"no matches in {files} files"

    def _target(rel: str) -> Path:
        portable.safe_relative(rel)
        return ap._target(rel)

    def edit_file(a: dict) -> str:
        rel, old, new = a["path"], a["old"], a["new"]
        if not old:
            raise AgentError("old must not be empty (to make a new file use write_file)")
        portable.safe_relative(rel)
        have = ap.current_hash(rel)
        if have is None:
            raise AgentError(f"{rel} does not exist (to make a new file use write_file)")
        path = ap._target(rel)
        data = path.read_bytes()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise AgentError(f"{rel} is not UTF-8 text; not edited") from None
        n = text.count(old)
        if n == 0:
            raise AgentError(f"old text not found in {rel}; read the file again and copy it exactly")
        if n > 1 and not a["all"]:
            raise AgentError(f"old text appears {n} times in {rel}; include more around it, or set all to true")
        out = text.replace(old, new) if a["all"] else text.replace(old, new, 1)
        blob = out.encode("utf-8")
        if len(blob) > MAX_EDIT:
            raise AgentError(f"the result would be too large (the limit is {MAX_EDIT} bytes)")
        Applier(root).write_whole(rel, blob, replaces=have)      # refused if the file changed since it was read
        return f"edited {rel}: {n if a['all'] else 1} change(s), {len(data)} -> {len(blob)} bytes"

    return {
        "find_files": Tool("find_files", 'Files whose path matches a pattern. args: pattern (like "**/*.py" or "notes/*.md").',
                           {"pattern": Arg("text", None, True, maxlen=MAX_PATTERN)}, find_files, False,
                           lambda a: f"find {a.get('pattern')}"),
        "search": Tool("search", "Lines that match a regular expression, as file:line: text. "
                       "args: pattern, glob (optional file pattern), case (true for case-sensitive).",
                       {"pattern": Arg("text", None, True, maxlen=MAX_PATTERN), "glob": Arg("text", "", False, maxlen=MAX_PATTERN),
                        "case": Arg("bool", False, False)}, search, False, lambda a: f"search for {a.get('pattern')!r}"),
        "edit_file": Tool("edit_file", "Change an existing file: replace the exact text old with new. old must appear once "
                          "(or set all to true). Read the file first. args: path, old, new, all.",
                          {"path": Arg("path", None, True), "old": Arg("text", None, True, maxlen=MAX_EDIT),
                           "new": Arg("text", None, True, maxlen=MAX_EDIT), "all": Arg("bool", False, False)},
                          edit_file, True,
                          lambda a: (f"EDIT {a.get('path')}: replace {len(str(a.get('old', '')))} characters with "
                                     f"{len(str(a.get('new', '')))}" + (" everywhere" if a.get("all") else "")),
                          touches=lambda a: [_target(a["path"])]),
    }


# ---- code -----------------------------------------------------------------------------------------

def code_tools(paths: Paths, authority: Authority) -> dict[str, Tool]:
    def run_code(a: dict) -> str:
        from .coderun import run_code as run
        lines: list[str] = []
        status = run(paths, lambda: authority, a["code"], a["lang"], out=lambda s: lines.append(str(s)[:2000]))
        return "\n".join(lines[:200] + [f"[exit status {status}]"])

    return {"run_code": Tool("run_code", "Run a program in the sandbox (no network, none of the user's files) and get "
                             "its output. Use print(). args: code, lang (default python).",
                             {"code": Arg("text", None, True, maxlen=20_000), "lang": Arg("name", "python", False)},
                             run_code, False, lambda a: f"run {len(str(a.get('code', '')))} characters of {a.get('lang')}",
                             asks_itself=True)}


# ---- the web --------------------------------------------------------------------------------------

class _Text(html.parser.HTMLParser):
    """A page's readable text: no scripts, styles or tags; links kept as [text](url)."""
    SKIP = {"script", "style", "noscript", "svg", "head", "template"}
    BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "pre", "table"}

    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base, self.out, self.skip, self.href = base, [], 0, None

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif tag in self.BLOCK:
            self.out.append("\n")
        if tag == "a":
            h = dict(attrs).get("href") or ""
            self.href = urllib.parse.urljoin(self.base, h) if h.startswith(("http", "/")) else None

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1
        if tag == "a" and self.href:
            self.out.append(f" ({self.href})")
            self.href = None

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)

    def text(self) -> str:
        t = re.sub(r"[ \t\r\f\v]+", " ", "".join(self.out))
        return re.sub(r"\n\s*\n+", "\n\n", t).strip()


class _SameHost(urllib.request.HTTPRedirectHandler):
    def __init__(self, host: str):
        super().__init__()
        self.host, self.moved_to = host, ""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        p = urllib.parse.urlsplit(newurl)
        if p.scheme != "https" or (p.hostname or "").lower() != self.host:
            self.moved_to = newurl
            return None                                 # not followed: the agent must ask again, naming that host
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def check_url(url: str) -> urllib.parse.SplitResult:
    if not isinstance(url, str) or len(url) > 2000 or any(c in url for c in " \t\r\n\x00"):
        raise AgentError("one address with no spaces")
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https":
        raise AgentError("refused: only https:// addresses (plain http is not encrypted)")
    if not p.hostname or p.username or p.password:
        raise AgentError("the address needs a host and no user name or password")
    return p


def fetch_text(url: str, paths: Optional[Paths] = None, opener=None) -> str:
    """One https page as readable text (``opener`` is for tests: ``(request, timeout) -> response``)."""
    p = check_url(url)
    host = p.hostname.lower()
    redirects = _SameHost(host)
    ctx = ssl.create_default_context()                 # certificate + host name verified; no way to relax it
    ctx.check_hostname, ctx.verify_mode = True, ssl.CERT_REQUIRED
    req = urllib.request.Request(url, headers={"User-Agent": "kos-agent/1", "Accept": "text/html,text/plain,application/json"})
    log = AuditLog(paths) if paths else None
    try:
        if opener is not None:
            resp = opener(req, WEB_TIMEOUT)
        else:
            resp = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), redirects).open(req, timeout=WEB_TIMEOUT)
        with resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            raw = resp.read(MAX_PAGE + 1)
    except urllib.error.HTTPError as e:
        if redirects.moved_to:
            if log:
                log.record("net.agent", host, "redirect")
            return f"[{url} redirects to {redirects.moved_to}: not followed. Call web_fetch with that address if you need it.]"
        if log:
            log.record("net.agent", host, "failed")
        raise AgentError(f"{host} answered HTTP {e.code}") from None
    except urllib.error.URLError as e:
        if log:
            log.record("net.agent", host, "failed")
        if isinstance(e.reason, ssl.SSLError):
            raise AgentError(f"refused: could not verify {host}'s certificate") from None
        raise AgentError(f"could not reach {host}") from None
    except (OSError, TimeoutError):
        if log:
            log.record("net.agent", host, "failed")
        raise AgentError(f"could not reach {host}") from None
    if log:
        log.record("net.agent", host, "allowed")
    cut = len(raw) > MAX_PAGE
    raw = raw[:MAX_PAGE]
    if ctype and not any(t in ctype for t in ("text/", "json", "xml", "javascript")):
        return f"[{url}: {ctype or 'unknown type'}, {len(raw)} bytes: not text, not shown]"
    m = re.search(r"charset=([\w-]+)", ctype)
    try:
        body = raw.decode(m.group(1) if m else "utf-8", "replace")
    except LookupError:
        body = raw.decode("utf-8", "replace")
    if "html" in ctype or body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        tp = _Text(url)
        tp.feed(body)
        body = tp.text()
    body = body[:MAX_PAGE_TEXT]
    return body + ("\n[cut: the page is longer]" if cut or len(body) >= MAX_PAGE_TEXT else "")


def parse_search(page: str, limit: int = 8) -> list[tuple[str, str, str]]:
    """DuckDuckGo's HTML results -> [(title, url, snippet)]."""
    out = []
    for m in re.finditer(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>(.*?)(?=<a[^>]+class="result__a"|$)',
                         page, re.S):
        href, title, rest = m.group(1), m.group(2), m.group(3)
        q = urllib.parse.urlsplit(html.unescape(href))
        target = urllib.parse.parse_qs(q.query).get("uddg", [""])[0] or html.unescape(href)
        if target.startswith("//"):
            target = "https:" + target
        sm = re.search(r'class="result__snippet"[^>]*>(.*?)</a>', rest, re.S)
        clean = lambda s: html.unescape(re.sub(r"<[^>]+>", "", s)).strip()
        if target.startswith("https://") and "duckduckgo.com/y.js" not in target:
            out.append((clean(title), target, clean(sm.group(1)) if sm else ""))
        if len(out) >= limit:
            break
    return out


def web_tools(paths: Paths, opener=None) -> dict[str, Tool]:
    def web_fetch(a: dict) -> str:
        return fetch_text(a["url"], paths, opener)

    def web_search(a: dict) -> str:
        q = a["query"].strip()
        if not q:
            raise AgentError("search for something")
        url = SEARCH_URL + urllib.parse.quote_plus(q)
        p = check_url(url)
        req = urllib.request.Request(url, headers={"User-Agent": "kos-agent/1"})
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = True, ssl.CERT_REQUIRED
        try:
            resp = opener(req, WEB_TIMEOUT) if opener else urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=ctx), _SameHost(p.hostname)).open(req, timeout=WEB_TIMEOUT)
            with resp:
                page = resp.read(MAX_PAGE).decode("utf-8", "replace")
        except (urllib.error.URLError, OSError, TimeoutError):
            AuditLog(paths).record("net.agent", p.hostname, "failed")
            raise AgentError("could not reach the search engine") from None
        AuditLog(paths).record("net.agent", p.hostname, "allowed")
        hits = parse_search(page)
        return "\n\n".join(f"{i}. {t}\n   {u}\n   {s}" for i, (t, u, s) in enumerate(hits, 1)) or "no results"

    return {
        "web_fetch": Tool("web_fetch", "Read one https web page as text. args: url.",
                          {"url": Arg("text", None, True, maxlen=2000)}, web_fetch, False,
                          lambda a: f"FETCH {urllib.parse.urlsplit(str(a.get('url', ''))).hostname or '?'} "
                                    f"({str(a.get('url', ''))[:120]})", every=True),
        "web_search": Tool("web_search", "Search the web; returns titles, links and snippets. args: query.",
                           {"query": Arg("text", None, True, maxlen=300)}, web_search, False,
                           lambda a: f"SEARCH the web (duckduckgo.com) for {str(a.get('query', ''))[:120]!r}", every=True),
    }


# ---- plan and memory ------------------------------------------------------------------------------

def plan_tools() -> dict[str, Tool]:
    state: list[str] = []

    def plan(a: dict) -> str:
        items = [l.strip() for l in a["items"].split("\n") if l.strip()][:MAX_PLAN]
        state[:] = items
        done = sum(1 for i in items if i.startswith("[x]"))
        return f"plan saved ({done} of {len(items)} done):\n" + "\n".join(items)

    return {"plan": Tool("plan", "Write or update your checklist for this task: one step per line, start finished steps "
                         "with [x] and open ones with [ ]. Use it for anything with more than two steps. args: items.",
                         {"items": Arg("text", None, True, maxlen=4000)}, plan, False,
                         lambda a: "update the plan", free=True)}


class Memory:
    """Notes the agent keeps between runs, sealed in ``<state>/agent/memory.bin``. The key is the run's DEK, opened
    once when the run starts and wiped when it ends."""

    def __init__(self, paths: Paths, dek: bytearray):
        self.paths, self.dek = paths, dek

    @property
    def file(self) -> Path:
        return self.paths.state.joinpath("agent", "memory.bin")

    def load(self) -> list[str]:
        from . import crypto
        try:
            blob = self.file.read_bytes()
        except FileNotFoundError:
            return []
        try:
            notes = json.loads(crypto.open_(self.dek, MEMORY_PURPOSE, blob))
            if not isinstance(notes, list) or not all(isinstance(n, str) for n in notes):
                raise ValueError
        except (crypto.CryptoError, ValueError, UnicodeDecodeError):
            raise AgentError("the agent's memory cannot be opened: cannot decrypt") from None
        return notes

    def save(self, notes: list[str]) -> None:
        from . import crypto
        self.file.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(self.file, crypto.seal(self.dek, MEMORY_PURPOSE, json.dumps(notes[-MAX_NOTES:]).encode()), 0o600)

    def wipe(self) -> None:
        from . import crypto
        crypto.wipe(self.dek)


def memory_tools(mem: Memory) -> dict[str, Tool]:
    def remember(a: dict) -> str:
        note = a["note"].strip()
        if not note:
            raise AgentError("nothing to remember")
        notes = mem.load()
        notes.append(note)
        mem.save(notes)
        return f"remembered ({len(notes[-MAX_NOTES:])} notes kept)"

    def recall(a: dict) -> str:
        notes = mem.load()
        words = [w for w in re.findall(r"\w+", a["query"].lower()) if len(w) > 2]
        hits = [n for n in notes if not words or any(w in n.lower() for w in words)]
        return "\n".join(f"- {n}" for n in hits[-30:]) or "no notes match"

    return {
        "remember": Tool("remember", "Keep a short note for future runs (a preference, a fact about this computer). "
                         "args: note.", {"note": Arg("text", None, True, maxlen=MAX_NOTE)}, remember, True,
                         lambda a: f"SAVE a {len(str(a.get('note', '')))}-character note to the agent's memory",
                         touches=lambda a: [mem.file]),
        "recall": Tool("recall", 'Read notes kept by earlier runs. args: query (words to look for; "" for all).',
                       {"query": Arg("text", "", False, maxlen=200)}, recall, False, lambda a: "read the agent's memory"),
    }


# ---- the system -----------------------------------------------------------------------------------

def system_tools(paths: Paths, authority: Authority) -> dict[str, Tool]:
    """A few of the OS's own read-only services. Each handler asks its own password (services.py), so the agent
    adds no prompt of its own."""
    from .services import HANDLERS, Ctx, ServiceError

    def call(name: str, shape=None):
        def run(a: dict) -> str:
            try:
                data = HANDLERS[name](Ctx(paths, authority, "agent"), **a)
            except ServiceError as e:
                raise AgentError(str(e)) from None
            if shape:
                data = shape(data)
            return json.dumps(data, indent=1, default=str)[:8000]
        return run

    def apps(d):
        return [{k: r.get(k) for k in ("name", "version", "description") if k in r} for r in d.get("apps", d.get("rows", []))] \
            if isinstance(d, dict) else d

    return {
        "system_info": Tool("system_info", "Facts about this computer. args: topic (memory, load, battery, network or settings).",
                            {"topic": Arg("choice", None, True, choices=("memory", "load", "battery", "network", "settings"))},
                            call("system.facts"), False, lambda a: f"read {a.get('topic')}", asks_itself=True),
        "list_apps": Tool("list_apps", "The apps installed on this computer. args: none.", {}, call("packages.list", apps),
                          False, lambda a: "list the apps", asks_itself=True),
        "security_check": Tool("security_check", "Run KOS's read-only security self-check. args: none.", {},
                               call("security.check"), False, lambda a: "security check", asks_itself=True),
        "audit_log": Tool("audit_log", "The newest lines of the authorization log. args: n (1 to 500, default 50).",
                          {"n": Arg("int", 50, False, lo=1, hi=500)}, call("audit.tail"), False,
                          lambda a: f"read {a.get('n')} log lines", asks_itself=True),
        "search_computer": Tool("search_computer", "Search the user's chosen folders, your notes and what you did before "
                                "(on this computer only). args: query (words), n (1 to 50, default 10).",
                                {"query": Arg("text", None, True, maxlen=200), "n": Arg("int", 10, False, lo=1, hi=50)},
                                lambda a: call("search.query")({"text": a["query"], "n": a["n"]}), False,
                                lambda a: f"search for {str(a.get('query', ''))[:60]!r}", asks_itself=True),
        "clock": Tool("clock", "The current time in seconds since 1970 (UTC). args: none.", {}, call("clock.now"), False,
                      lambda a: "read the clock", asks_itself=True),
    }


# ---- all of it ------------------------------------------------------------------------------------

def harness(paths: Paths, authority: Authority, workspace: Path, grant=None, *, web: bool = True,
            opener=None) -> Harness:
    """Every tool above for one run in ``workspace``. ``grant`` is the run's own ``agent.run`` grant: it opens the
    memory key once; without it (or without the encryption library) there is no memory tool."""
    h = Harness()
    h.update(workspace_tools(Path(workspace)))
    h.update(file_tools(Path(workspace)))
    h.update(plan_tools())
    h.update(code_tools(paths, authority))
    if web:
        h.update(web_tools(paths, opener))
    if grant is not None:
        from . import crypto
        try:
            dek = crypto.dek_for(paths, grant, create=True)
        except crypto.CryptoError:
            dek = None
        if dek is not None:
            mem = Memory(paths, dek)
            h.update(memory_tools(mem))
            h._closers.append(mem.wipe)
    h.update(system_tools(paths, authority))
    return h
