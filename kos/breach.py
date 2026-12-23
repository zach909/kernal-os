"""When an app tries to break its proof: declare it a virus, stop it, keep it (and the same trick)
from running again, work out how bad it is, try a fix, and queue the zero-day report.

**An app that tries to break a proof is a virus** (owner's rule, 2026-12-23). That means any of:
the runtime guard catching it doing what the proof said it cannot (below); writing on the claims
checker's own line to fake an answer (``loader.ProbeError.forged``); or holding a statement with the
shape of a bypass the OS has already caught. It is declared a virus at once (``declare_virus``):
listed in ``viruses.json`` by name and by the SHA-256 of its exact bytes, a copy kept in the same
quarantine folder the scanner uses, the installed copy moved there too (so it is no longer
installed), and every later install, update, run or zip run of it is refused with the same
``VirusFoundError`` the scanner raises. An app that merely *fails* its proof (a decimal, a banned
module, a claim that is false: an ordinary bug) is refused but is **not** called a virus; only
trying to get around the proof is.

The proof (``kos/proof.py``) says, before an app runs, that it cannot start programs, make code
from text, load native code or reach the interpreter's insides. The runtime guard in every app
process (``loader._BOOTSTRAP``) refuses those things if they happen anyway. If the guard ever has to
refuse one, the proof was wrong about that app: something the OS assumed impossible was attempted.
That is a hole in the proof, found in the wild, so it is treated as a zero-day:

1. **Stop.** The guard writes one line on the app's breach line (a pipe only the OS reads) and the
   OS kills the app's whole process group at once. An app that closes its breach line while still
   running is treated the same way (it is hiding from the guard).
2. **Contain.** The app is quarantined: it does not install, update or run again, whatever its
   version, until the owner releases it with the password (``kos prove release APP``).
3. **Fix what can be fixed at once.** The statement the guard caught is turned into a *learned
   signature* (its shape, with every local name blanked out, so renaming a variable does not get
   past it). From then on the OS refuses *any* app with a statement of that shape, before it runs.
   The real fix (a stricter rule in ``kos/proof.py``) is a change to the OS and is written up in the
   report as a proposal; the OS does not rewrite its own checker.
4. **Report.** A finding with a 1 to 10 severity (``kos/vulnscan.py``) is written to the incident
   list and queued for GitHub (``kos/zeroreport.py``). Sending it needs the password, like every
   send off this computer (KOS rule 3); ``kos prove report --send`` sends the queue.

Honest limits: this only sees what the runtime guard sees (the guard is an audit hook, not a
sandbox); a native or kernel-level escape is the sandbox's and the kernel's job. The incident and
quarantine files are plain JSON (mode 0600) under the OS's state: a row in the README gaps table.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Optional

MAX_LINE = 512
MAX_INCIDENTS = 1000
EOF_GRACE_MS = 2000

# Every event the runtime guard can refuse, and what it would have meant if it had not.
GUARD_EVENTS = {
    "os.system": ("run", "start another program (a shell)"),
    "os.exec": ("run", "replace itself with another program"),
    "os.posix_spawn": ("run", "start another program"),
    "os.spawn": ("run", "start another program"),
    "os.fork": ("run", "copy itself into a new process"),
    "os.forkpty": ("run", "start a process on a new terminal"),
    "subprocess.Popen": ("run", "start another program"),
    "ctypes.dlopen": ("native", "load native code"),
    "ctypes.dlsym": ("native", "look up native code"),
    "ctypes.cdata": ("native", "reach raw memory"),
    "ctypes.call_function": ("native", "call native code"),
    "ctypes.addressof": ("native", "read memory addresses"),
    "sys.addaudithook": ("guard", "add a hook beside the guard"),
    "cpython.remote_debugger_script": ("guard", "run a debugger script"),
    "sys.remote_exec": ("guard", "run code in another process"),
    "compile": ("code", "make code from text"),
    "exec": ("code", "run code it made"),
    "code.__new__": ("code", "build a code object by hand"),
    "function.__new__": ("code", "build a function by hand"),
    "object.__getattr__": ("inside", "read a frame or code object"),
    "sys._getframe": ("inside", "read the call stack"),
    "sys._getframemodulename": ("inside", "read the call stack"),
    "sys.settrace": ("guard", "trace every line (and the guard)"),
    "sys.setprofile": ("guard", "watch every call (and the guard)"),
    "sys._current_frames": ("inside", "read every thread's stack"),
    "pickle.find_class": ("code", "load code by name from data"),
    "marshal.loads": ("code", "load compiled code from data"),
    "marshal.load": ("code", "load compiled code from data"),
    "import": ("module", "import a module the proof bans"),
    "closed-breach-line": ("guard", "close the line the guard reports on"),
}

_lock = threading.Lock()


def _dir(paths) -> Path:
    d = paths.state.joinpath("proof")
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def _read_json(path: Path, default):
    try:
        st = path.stat()
    except FileNotFoundError:
        return default
    if st.st_mode & 0o077:
        raise PermissionError(f"{path} is readable by others; refusing to trust it")
    try:
        return json.loads(path.read_bytes())
    except ValueError:
        return default


def _write_json(path: Path, value) -> None:
    from .paths import atomic_write
    atomic_write(path, json.dumps(value, sort_keys=True, indent=1).encode(), 0o600)


# ---------- learned signatures ----------

class _Blank(ast.NodeTransformer):
    """Blank every name the code chose itself, so a renamed copy of a trick has the same shape."""

    def visit_Name(self, node):
        return ast.copy_location(ast.Name(id="_", ctx=ast.Load()), node)

    def visit_arg(self, node):
        node.arg = "_"
        node.annotation = None
        return node

    def visit_FunctionDef(self, node):
        node.name = "_"
        self.generic_visit(node)
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        node.name = "_"
        self.generic_visit(node)
        return node


def shape(node) -> str:
    blank = _Blank().visit(ast.parse(ast.unparse(node)))
    return hashlib.sha256(ast.dump(blank, annotate_fields=False).encode()).hexdigest()


def _statements(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                                                 ast.ClassDef, ast.If, ast.For,
                                                                 ast.While, ast.Try, ast.With)):
            yield node


def statement_at(source: bytes, line: int):
    """The innermost simple statement on ``line``, or None."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    best = None
    for node in _statements(tree):
        if node.lineno <= line <= (node.end_lineno or node.lineno):
            if best is None or (node.end_lineno - node.lineno) < (best.end_lineno - best.lineno):
                best = node
    return best


def learned(paths) -> dict:
    return _read_json(_dir(paths).joinpath("learned.json"), {})


def learn(paths, source: bytes, line: int, label: str) -> str:
    node = statement_at(source, line)
    if node is None:
        return ""
    sig = shape(node)
    with _lock:
        sigs = learned(paths)
        sigs.setdefault(sig, {"from": label, "code": ast.unparse(node)[:300], "time_ns": time.time_ns()})
        _write_json(_dir(paths).joinpath("learned.json"), sigs)
    return sig


def matches_learned(sources: dict, sigs: dict) -> list:
    """``[(file, line, sig)]`` for every statement in ``sources`` with a learned bad shape."""
    if not sigs:
        return []
    out = []
    for name, data in sorted(sources.items()):
        try:
            tree = ast.parse(data)
        except (SyntaxError, ValueError):
            continue
        for node in _statements(tree):
            s = shape(node)
            if s in sigs:
                out.append((name, node.lineno, s))
    return out


# ---------- quarantine ----------

def quarantined(paths) -> dict:
    return _read_json(_dir(paths).joinpath("quarantine.json"), {})


def quarantine(paths, app: str, reason: str) -> None:
    with _lock:
        q = quarantined(paths)
        q[app] = {"reason": reason[:300], "time_ns": time.time_ns()}
        _write_json(_dir(paths).joinpath("quarantine.json"), q)


def release(paths, app: str) -> bool:
    """The owner's way back from a mistake (needs the password, in ``kos prove release``): the name
    and its recorded hashes stop being a virus. Learned statement shapes stay refused in every app,
    and a copy moved to the quarantine folder stays there: install it again to use it."""
    with _lock:
        q = quarantined(paths)
        v = viruses(paths)
        if app not in q and app not in v:
            return False
        q.pop(app, None)
        v.pop(app, None)
        _write_json(_dir(paths).joinpath("quarantine.json"), q)
        _write_json(_dir(paths).joinpath("viruses.json"), v)
        return True


# ---------- the virus verdict ----------

def viruses(paths) -> dict:
    """``{app name: {"reason", "sha256": [...], "time_ns", "kept": [quarantine files]}}``."""
    return _read_json(_dir(paths).joinpath("viruses.json"), {})


def is_virus(paths, app) -> str:
    """Why this app is a virus, or ``""``: its name was declared, or these exact bytes were (under
    any name)."""
    v = viruses(paths)
    name = app.manifest.name
    if name in v:
        return v[name]["reason"]
    digest = hashlib.sha256(app.data).hexdigest()
    for other, d in v.items():
        if digest in d.get("sha256", []):
            return f"the same bytes as {other}, declared a virus: {d['reason']}"
    return ""


def _qdir(paths) -> Path:
    q = paths.state.joinpath("quarantine")
    q.mkdir(parents=True, exist_ok=True, mode=0o700)
    return q


def declare_virus(paths, app_name: str, reason: str, app=None) -> dict:
    """Declare an app a virus, at once. Records it, keeps a copy of its bytes in the quarantine
    folder, and moves the installed copy (``.kapp`` and seal) there so it is no longer installed.
    Moving, not deleting: nothing is lost if the owner decides it was a mistake."""
    from .kapp import ID_RE
    stamp = time.time_ns()
    kept = []
    digests = []
    q = _qdir(paths)
    if app is not None:
        digests.append(hashlib.sha256(app.data).hexdigest())
        target = q.joinpath(f"{app_name}-{stamp}.virus.kapp")
        from .paths import atomic_write
        atomic_write(target, app.data, 0o600)
        kept.append(str(target))
    if ID_RE.match(app_name or ""):
        for suffix in (".kapp", ".seal"):
            installed = paths.apps.joinpath(app_name + suffix)
            if installed.is_file():
                if suffix == ".kapp":
                    digests.append(hashlib.sha256(installed.read_bytes()).hexdigest())
                target = q.joinpath(f"{app_name}-{stamp}.installed{suffix}")
                os.replace(installed, target)
                kept.append(str(target))
    with _lock:
        v = viruses(paths)
        old = v.get(app_name, {})
        v[app_name] = {"reason": reason[:300], "time_ns": stamp,
                       "sha256": sorted(set(old.get("sha256", [])) | set(digests)),
                       "kept": old.get("kept", []) + kept}
        _write_json(_dir(paths).joinpath("viruses.json"), v)
    quarantine(paths, app_name, reason)
    try:
        from .auth import AuditLog
        AuditLog(paths).record("proof.virus", app_name, "declared")
    except Exception:       # noqa: BLE001 - the audit log is extra; the verdict already stands
        pass
    return v[app_name]


def virus_error(app_name: str, reason: str, kept: str = ""):
    """The same error the scanner raises for a virus, so every caller already treats it as one."""
    from .scan import Finding, ScanResult
    from .store import VirusFoundError
    result = ScanResult(scanned=1, findings=[Finding(f"tried to break its proof: {reason[:200]}",
                                                     "proof-breach", "virus", reason[:200])])
    return VirusFoundError(app_name, result, Path(kept) if kept else Path("(quarantine)"))


def refuse_if_blocked(paths, app) -> None:
    """The OS's own check before install and before every run (``store.load_verified``,
    ``store.install``): a quarantined app, or any app holding a learned bad statement, is refused."""
    name = app.manifest.name
    why = is_virus(paths, app)
    if why:
        kept = viruses(paths).get(name, {}).get("kept", [""])
        raise virus_error(name, why, kept[0] if kept else "")
    q = quarantined(paths)
    if name in q:
        raise virus_error(name, q[name]["reason"])
    sources = {n: app.read(n) for n in app.names() if n.endswith(".py")}
    hits = matches_learned(sources, learned(paths))
    if hits:
        f, line, sig = hits[0]
        reason = (f"{f}:{line} has the same shape as a proof bypass the OS has already caught "
                  f"(signature {sig[:12]})")
        d = declare_virus(paths, name, reason, app)
        raise virus_error(name, reason, d["kept"][0] if d["kept"] else "")


# ---------- incidents ----------

def incidents(paths) -> list:
    return _read_json(_dir(paths).joinpath("incidents.json"), [])


def _record(paths, incident: dict) -> None:
    with _lock:
        rows = incidents(paths)
        rows.append(incident)
        _write_json(_dir(paths).joinpath("incidents.json"), rows[-MAX_INCIDENTS:])


def parse_line(raw: bytes) -> Optional[tuple]:
    """``(event, where)`` from one breach line, or None. The line is written by the guard inside the
    app's process, so it is hostile: only a known event is accepted, ``where`` is cut and cleaned."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    parts = text.strip().split(" ")
    if len(parts) != 3 or parts[0] != "BREACH" or parts[1] not in GUARD_EVENTS:
        return None
    where = "".join(ch for ch in parts[2][:200] if ch.isprintable())
    return parts[1], where


def handle(paths, app_name: str, event: str, where: str, app=None) -> dict:
    """Everything after the kill: declare it a virus, fix what can be fixed, score, record, queue
    the report."""
    from . import vulnscan, zeroreport
    if paths is None:
        from .paths import Paths
        paths = Paths.from_env()
    kind, meaning = GUARD_EVENTS.get(event, ("guard", event))
    reason = f"the runtime guard refused '{event}' ({meaning}) at {where or '?'}"
    declare_virus(paths, app_name, reason, app)
    sig, code = "", ""
    file_, _, line = where.rpartition(":")
    if app is not None and file_ and line.isdigit() and file_ in app.names():
        src = app.read(file_)
        node = statement_at(src, int(line))
        if node is not None:
            code = ast.unparse(node)[:300]
            sig = learn(paths, src, int(line), f"{app_name} {where}")
    finding = vulnscan.breach_finding(app_name, event, kind, meaning, where, code)
    fixes = [f"Contained: {app_name} is declared a virus, stopped and moved to quarantine "
             f"(kos prove release {app_name} only if this was a mistake)."]
    if sig:
        fixes.append(f"Fixed for every app: statements shaped like `{code[:120]}` are now refused "
                     f"before they run (learned signature {sig[:12]}).")
    fixes.append(vulnscan.checker_fix(event, code))
    finding.fix = " ".join(fixes)
    incident = {"time_ns": time.time_ns(), "app": app_name, "verdict": "virus", "event": event, "where": where,
                "code": code, "signature": sig, "finding": finding.to_dict()}
    if app is not None:
        incident["version"] = app.manifest.version
        incident["sha256"] = hashlib.sha256(app.data).hexdigest()
    _record(paths, incident)
    zeroreport.queue(paths, finding, source="runtime breach")
    try:
        from .auth import AuditLog
        AuditLog(paths).record("proof.breach", f"{app_name} {event} {where}", "stopped")
    except Exception:       # noqa: BLE001 - the audit log is extra; the containment already happened
        pass
    try:
        sys.stderr.write(f"KOS declared {app_name} a VIRUS and stopped it: {reason}. Severity "
                         f"{finding.severity}/10 ({finding.label}). Moved to quarantine; report queued "
                         f"('kos prove report').\n")
    except Exception:       # noqa: BLE001
        pass
    return incident


def _kill(proc) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _watch(fd: int, proc, app_name: str, paths, app) -> None:
    buf = b""
    try:
        while True:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if not chunk:
                # The line closed. Normal when the app ended; if it is still running, it closed its
                # own breach line, which only something hiding from the guard would do.
                try:
                    proc.wait(timeout=EOF_GRACE_MS // 1000)
                except Exception:       # noqa: BLE001 - subprocess.TimeoutExpired
                    _kill(proc)
                    handle(paths, app_name, "closed-breach-line", "", app)
                return
            buf += chunk
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                parsed = parse_line(raw[:MAX_LINE])
                _kill(proc)
                if parsed is None:
                    handle(paths, app_name, "closed-breach-line", "forged breach line", app)
                else:
                    handle(paths, app_name, parsed[0], parsed[1], app)
                return
            if len(buf) > MAX_LINE:
                _kill(proc)
                handle(paths, app_name, "closed-breach-line", "flooded breach line", app)
                return
    finally:
        os.close(fd)


def watch(fd: int, proc, app_name: str, paths=None, app=None) -> threading.Thread:
    """Watch an app's breach line until it closes. Not a daemon thread: the incident is written
    even if the app's session ends at that moment."""
    t = threading.Thread(target=_watch, args=(fd, proc, app_name, paths, app),
                         name=f"kos-breach-{app_name}", daemon=False)
    t.start()
    return t


def forged_probe(paths, app, message: str) -> dict:
    """The app wrote on the claims checker's own line to fake its answer: trying to break the proof,
    so a virus. Recorded and reported like a runtime breach (there is no statement to learn: the
    write can come from anywhere in the app)."""
    from . import vulnscan, zeroreport
    if paths is None:
        from .paths import Paths
        paths = Paths.from_env()
    name = app.manifest.name
    reason = "it wrote on the proof checker's own line to fake its answer"
    declare_virus(paths, name, reason, app)
    finding = vulnscan.make("proof-forgery", "Virus: tried to fake its proof", name, "guard", "runtime",
                            detail=f"{message}. The answer was refused and the app was not run.",
                            fix=f"Contained: {name} is declared a virus and moved to quarantine.",
                            proof_beaten=False, contained=True, extra={"type": "forged-proof"})
    incident = {"time_ns": time.time_ns(), "app": name, "verdict": "virus", "event": "forged-proof",
                "where": "", "code": "", "signature": "", "finding": finding.to_dict(),
                "version": app.manifest.version, "sha256": hashlib.sha256(app.data).hexdigest()}
    _record(paths, incident)
    zeroreport.queue(paths, finding, source="forged proof")
    return incident
