"""When the proof is beaten while an app runs: stop it, keep it (and the same trick) from running
again, work out how bad it is, try a fix, and queue the zero-day report.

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
    with _lock:
        q = quarantined(paths)
        if app not in q:
            return False
        del q[app]
        _write_json(_dir(paths).joinpath("quarantine.json"), q)
        return True


def refuse_if_blocked(paths, app) -> None:
    """The OS's own check before install and before every run (``store.load_verified``,
    ``store.install``): a quarantined app, or any app holding a learned bad statement, is refused."""
    from .proof import ProofError
    name = app.manifest.name
    q = quarantined(paths)
    if name in q:
        raise ProofError(f"{name}: quarantined after a proof breach ({q[name]['reason']}). It does not "
                         f"run until the owner checks it and runs 'kos prove release {name}'")
    sources = {n: app.read(n) for n in app.names() if n.endswith(".py")}
    hits = matches_learned(sources, learned(paths))
    if hits:
        f, line, sig = hits[0]
        raise ProofError(f"{name}: {f}:{line} has the same shape as a proof bypass the OS has already "
                         f"caught (signature {sig[:12]}). It does not run")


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
    """Everything after the kill: contain, fix what can be fixed, score, record, queue the report."""
    from . import vulnscan, zeroreport
    if paths is None:
        from .paths import Paths
        paths = Paths.from_env()
    kind, meaning = GUARD_EVENTS.get(event, ("guard", event))
    reason = f"the runtime guard refused '{event}' ({meaning}) at {where or '?'}"
    quarantine(paths, app_name, reason)
    sig, code = "", ""
    file_, _, line = where.rpartition(":")
    if app is not None and file_ and line.isdigit() and file_ in app.names():
        src = app.read(file_)
        node = statement_at(src, int(line))
        if node is not None:
            code = ast.unparse(node)[:300]
            sig = learn(paths, src, int(line), f"{app_name} {where}")
    finding = vulnscan.breach_finding(app_name, event, kind, meaning, where, code)
    fixes = [f"Contained: {app_name} is quarantined (kos prove release {app_name} after review)."]
    if sig:
        fixes.append(f"Fixed for every app: statements shaped like `{code[:120]}` are now refused "
                     f"before they run (learned signature {sig[:12]}).")
    fixes.append(vulnscan.checker_fix(event, code))
    finding.fix = " ".join(fixes)
    incident = {"time_ns": time.time_ns(), "app": app_name, "event": event, "where": where,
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
        sys.stderr.write(f"KOS stopped {app_name}: {reason}. Severity {finding.severity}/10 "
                         f"({finding.label}). Quarantined; report queued ('kos prove report').\n")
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
