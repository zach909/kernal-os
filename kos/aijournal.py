"""The AI journal: everything the assistant did, why, which permission let it, and how to take it back.

``kos/agentrun.py`` writes one entry here for every run and every tool call the local assistant makes - the ones
that worked, failed, were refused or that you said no to. The AI Audit app (``apps/ai-audit``) reads it through
the ``aiaudit.*`` services and can undo an action, or a whole run, in one step.

What an entry holds
-------------------
* **what** the OS saw the assistant do, in its own words (``Tool.describe``): never the model's words;
* **why** the model said it did it (the optional ``"why"`` in its reply). That is the model's claim, untrusted
  text, shown as such and never used to decide anything;
* **permission**: the OS action that allowed it (``agent.tool``, or the service's own like ``code.run``) and the
  rule that was applied (every call, once per run, the OS function's own prompt, or nothing to allow);
* **changes**: for a tool that changes files, each file's state before (a sealed copy of its bytes, or "did not
  exist") and the hash of what the tool left there.

Undo
----
``undo(entry)`` puts every file the entry changed back the way it was, but only if the file is still exactly what
the assistant left (same SHA-256, or still absent). If you or a later action changed it since, the undo is refused
with that reason: an undo never throws away work that came after it. Undo the later entry first. ``undo_run`` does
every reversible entry of one run, newest first, with one password. Each undo asks the password in the OS's own
prompt (rule 1): "one tap" is one key plus that prompt. An undo is itself journalled. Not reversible, and marked
so: reads (nothing to undo), the web (a page was already fetched), ``run_code`` (a sandboxed program already ran).

At rest (rule 8)
----------------
``<state>/ai/journal.bin`` (the entries) and ``<state>/ai/before/<id>.bin`` (the before-copies) are sealed with
``kos/crypto.py`` under the purposes ``ai-journal`` / ``ai-before``; the key is the owner's DEK, opened from the
password of the run (or of the undo) and wiped when it ends. A wrong key, a flipped byte, a broken hash chain or a
journal swapped for an older copy (its head is written into the hash-chained authorization log on every save and
compared on open) gives the one error ``the AI journal cannot be opened``. Nothing falls back to plain.

Whole numbers only. Standard library plus the vetted ``cryptography`` library the rest of KOS already seals with.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from . import cellfile
from .auth import AuditLog, Authority
from .paths import Paths, atomic_write

JOURNAL_PURPOSE = "ai-journal"
BEFORE_PURPOSE = "ai-before"
MAX_ENTRIES = 2000
MAX_SNAPSHOT = 1 << 20           # a file bigger than this is changed without a before-copy: marked not reversible
MAX_WHY = 300
MAX_TEXT = 300
ERROR = "the AI journal cannot be opened"

# the rule agentrun applied before a tool ran, in the owner's words
RULES = {
    "every": "you typed your password for this one call",
    "once": "you typed your password for this tool once in this run",
    "own": "the OS asked your password for it in its own prompt",
    "none": "it touches nothing outside the run, so nothing had to be allowed",
    "start": "you typed your password to start the run",
}


class JournalError(Exception):
    """A refusal with a reason fit to show the owner (and, for any broken store, only ``ERROR``)."""


def _now() -> int:
    return time.time_ns() // 1_000_000_000


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _clip(text, n: int = MAX_TEXT) -> str:
    s = " ".join(str(text or "").replace("\x00", "").split())
    return s[:n]


def _link(prev: str, entry: dict) -> str:
    body = json.dumps({k: v for k, v in entry.items() if k != "h"}, sort_keys=True, separators=(",", ":"))
    return _sha((prev + body).encode())


@dataclass
class Change:
    """One file a tool may change, captured before it runs."""
    path: str
    before: Optional[bytes]          # None: it did not exist
    reversible: bool = True


class Journal:
    """The journal for one holder of the DEK (a run, or the audit app's service call). ``close()`` wipes the key."""

    def __init__(self, paths: Paths, dek: bytearray):
        self.paths, self.dek = paths, dek

    # ---- opening -------------------------------------------------------------------------------

    @classmethod
    def open(cls, paths: Paths, grant) -> "Journal":
        """Open with the key behind a password grant (``authority.authorize(...)`` as ``grant``)."""
        from . import crypto
        try:
            dek = crypto.dek_for(paths, grant, create=True)
        except crypto.CryptoError as e:
            raise JournalError(str(e) if crypto._NO_LIB in str(e) else ERROR) from None
        return cls(paths, dek)

    def close(self) -> None:
        from . import crypto
        crypto.wipe(self.dek)

    @property
    def folder(self) -> Path:
        return self.paths.state.joinpath("ai")

    @property
    def file(self) -> Path:
        return self.folder.joinpath("journal.bin")

    def _before_file(self, ident: str) -> Path:
        return self.folder.joinpath("before", ident + ".bin")

    # ---- the store -----------------------------------------------------------------------------

    def entries(self) -> list[dict]:
        from . import crypto
        try:
            blob = self.file.read_bytes()
        except FileNotFoundError:
            if self._anchor():
                raise JournalError(ERROR) from None       # the log says a journal existed: it was deleted
            return []
        try:
            rows = json.loads(crypto.open_(self.dek, JOURNAL_PURPOSE, blob))
            if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
                raise ValueError
        except (crypto.CryptoError, ValueError, UnicodeDecodeError):
            raise JournalError(ERROR) from None
        prev = rows[0].get("p", "") if rows else ""
        for r in rows:
            if r.get("p") != prev or r.get("h") != _link(prev, r):
                raise JournalError(ERROR)
            prev = r["h"]
        anchor = self._anchor()
        if anchor and anchor != (prev or "empty"):
            raise JournalError(ERROR)                   # an older copy put back
        return rows

    def _anchor(self) -> str:
        for e in reversed(AuditLog(self.paths).tail(400)):
            if e.get("action") == "ai.journal":
                return str(e.get("target", "")).rpartition(" ")[2]
        return ""

    def _save(self, rows: list[dict]) -> None:
        from . import crypto
        if len(rows) > MAX_ENTRIES:
            for r in rows[:-MAX_ENTRIES]:
                for c in r.get("changes", []):
                    if c.get("before"):
                        self._before_file(c["before"]).unlink(missing_ok=True)
            rows = rows[-MAX_ENTRIES:]
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write(self.file, crypto.seal(self.dek, JOURNAL_PURPOSE, json.dumps(rows).encode()), 0o600)
        AuditLog(self.paths).record("ai.journal", f"{len(rows)} entries, head {rows[-1]['h'] if rows else 'empty'}",
                                    "saved")

    def append(self, entry: dict) -> dict:
        rows = self.entries()
        entry = dict(entry, id=(rows[-1]["id"] + 1) if rows else 1, t=entry.get("t") or _now())
        prev = rows[-1]["h"] if rows else ""
        entry["p"] = prev
        entry["h"] = _link(prev, entry)
        rows.append(entry)
        self._save(rows)
        return entry

    def _rewrite(self, rows: list[dict]) -> None:
        prev = rows[0].get("p", "") if rows else ""
        for r in rows:
            r["p"] = prev
            r["h"] = _link(prev, r)
            prev = r["h"]
        self._save(rows)

    # ---- before-copies -------------------------------------------------------------------------

    def capture(self, paths: list[Path]) -> list[Change]:
        """Each file's state before a tool runs. A symlink or something that is not a file is not captured (the
        tools refuse those anyway); a file too large for a copy is captured as not reversible."""
        out = []
        for p in paths:
            p = Path(p)
            if not os.path.lexists(p):
                out.append(Change(str(p), None))
                continue
            try:
                if p.stat(follow_symlinks=False).st_size > MAX_SNAPSHOT:
                    out.append(Change(str(p), b"", reversible=False))
                    continue
                out.append(Change(str(p), cellfile.read_bytes(p)))
            except (cellfile.NotAFile, OSError):
                out.append(Change(str(p), b"", reversible=False))
        return out

    def _store_before(self, data: bytes) -> str:
        from . import crypto
        ident = secrets.token_hex(12)
        f = self._before_file(ident)
        f.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write(f, crypto.seal(self.dek, BEFORE_PURPOSE, data), 0o600)
        return ident

    def _load_before(self, ident: str) -> bytes:
        from . import crypto
        try:
            return crypto.open_(self.dek, BEFORE_PURPOSE, self._before_file(ident).read_bytes())
        except (OSError, crypto.CryptoError):
            raise JournalError(ERROR) from None

    @staticmethod
    def _state(path: str) -> Optional[str]:
        """The SHA-256 of what is at ``path`` now, or None when nothing is there."""
        p = Path(path)
        if not os.path.lexists(p):
            return None
        try:
            return _sha(cellfile.read_bytes(p))
        except (cellfile.NotAFile, OSError):
            return "not-a-file"

    # ---- writing entries -----------------------------------------------------------------------

    def run_started(self, run: str, task: str, workspace: str) -> dict:
        return self.append({"kind": "run", "run": run, "task": _clip(task), "workspace": _clip(workspace, 1024),
                            "permission": {"action": "agent.run", "rule": "start"}, "outcome": "started"})

    def run_ended(self, run: str, stopped: str, final: str) -> dict:
        return self.append({"kind": "end", "run": run, "outcome": _clip(stopped, 40), "final": _clip(final)})

    def tool_used(self, run: str, tool: str, what: str, why: str, action: str, rule: str, outcome: str,
                  changes: list[Change], detail: str = "") -> dict:
        """One tool call. ``changes`` came from ``capture`` before the tool ran; only files that really changed are
        kept, each with a sealed before-copy and the hash of what is there now."""
        kept, reversible = [], True
        for c in changes:
            after = self._state(c.path)
            was = None if c.before is None else _sha(c.before)
            if after == was and c.reversible:
                continue                                 # nothing changed in this file
            if not c.reversible or after == "not-a-file":
                reversible = False
                kept.append({"path": c.path, "before": "", "existed": True, "after": after, "lost": True})
                continue
            ident = self._store_before(c.before) if c.before is not None else ""
            kept.append({"path": c.path, "before": ident, "existed": c.before is not None, "after": after})
        if not kept:
            reversible = False                           # nothing on disk to put back
        return self.append({"kind": "tool", "run": run, "tool": _clip(tool, 40), "what": _clip(what),
                            "why": _clip(why, MAX_WHY), "permission": {"action": action, "rule": rule},
                            "outcome": outcome, "detail": _clip(detail), "changes": kept,
                            "reversible": reversible and outcome == "done", "undone": 0})

    # ---- undo ----------------------------------------------------------------------------------

    def _check_undo(self, e: dict) -> None:
        if e.get("kind") != "tool":
            raise JournalError(f"#{e.get('id')} is not an action")
        if e.get("undone"):
            raise JournalError(f"#{e['id']} was already undone (by #{e['undone']})")
        if not e.get("reversible"):
            raise JournalError(f"#{e['id']} cannot be undone: {why_not(e)}")
        for c in e["changes"]:
            if self._state(c["path"]) != c["after"]:
                raise JournalError(f"#{e['id']}: {c['path']} has changed since the assistant touched it; "
                                   "undo the later change first (an undo never throws away later work)")

    def _restore(self, e: dict) -> None:
        for c in reversed(e["changes"]):
            p = Path(c["path"])
            if not c["existed"]:
                p.unlink(missing_ok=True)
            else:
                p.parent.mkdir(parents=True, exist_ok=True)
                atomic_write(p, self._load_before(c["before"]), 0o644)

    def undo(self, ident: int) -> dict:
        return self._undo([ident], f"undo #{ident}")

    def undo_run(self, run: str) -> dict:
        rows = self.entries()
        ids = [r["id"] for r in rows if r.get("run") == run and r.get("kind") == "tool"
               and r.get("reversible") and not r.get("undone")]
        if not ids:
            raise JournalError("nothing in that run can be undone")
        return self._undo(sorted(ids, reverse=True), f"undo run {run}")

    def _undo(self, ids: list[int], label: str) -> dict:
        rows = self.entries()
        by_id = {r["id"]: r for r in rows}
        missing = [i for i in ids if i not in by_id]
        if missing:
            raise JournalError(f"there is no entry #{missing[0]}")
        done = []
        for i in ids:                                    # newest first: a later edit is undone before an earlier one
            e = by_id[i]
            self._check_undo(e)
            self._restore(e)
            done.append(i)
        note = self.append({"kind": "undo", "run": by_id[ids[0]].get("run", ""), "what": _clip(label),
                            "undid": done, "permission": {"action": "ai.undo", "rule": "every"}, "outcome": "done"})
        rows = self.entries()
        for r in rows:
            if r["id"] in done:
                r["undone"] = note["id"]
        self._rewrite(rows)
        return {"undone": done, "entry": note["id"]}


# ---- plain words -------------------------------------------------------------------------------------

def why_not(e: dict) -> str:
    if e.get("outcome") != "done":
        return "it did not happen (" + str(e.get("outcome")) + ")"
    if any(c.get("lost") for c in e.get("changes", [])):
        return "a file it changed was too large to keep a copy of, or was not a plain file"
    if not e.get("changes"):
        return "it changed no file (" + {"web_fetch": "a web page was read", "web_search": "the web was searched",
                                         "run_code": "a sandboxed program ran"}.get(e.get("tool", ""), "a read") + ")"
    return "it is not an undoable kind of action"


def explain(e: dict) -> list[str]:
    """The 'why' panel: what happened and what allowed it, in plain words. Built by the OS from what it recorded,
    with the model's own reason shown separately and labelled as the model's."""
    kind, perm = e.get("kind"), e.get("permission") or {}
    rule = RULES.get(perm.get("rule", ""), "")
    out = []
    if kind == "run":
        out.append(f"The assistant started a task in {e.get('workspace')}.")
        out.append(f"Task: {e.get('task')}")
    elif kind == "end":
        out.append(f"The run ended: {e.get('outcome')}.")
        if e.get("final"):
            out.append(f"Its answer: {e.get('final')}")
    elif kind == "undo":
        out.append(f"You undid {', '.join('#' + str(i) for i in e.get('undid', []))}.")
    else:
        verb = {"done": "did", "failed": "tried and failed to", "refused": "was refused when it tried to",
                "denied": "asked, and you said no, to"}.get(e.get("outcome"), "tried to")
        out.append(f"The assistant {verb}: {e.get('what') or e.get('tool')}.")
        for c in e.get("changes", []):
            if not c.get("existed"):
                out.append(f"  created {c['path']}")
            elif c.get("after") is None:
                out.append(f"  deleted {c['path']}")
            else:
                out.append(f"  changed {c['path']}")
        if e.get("detail"):
            out.append(f"The OS said: {e['detail']}")
    if perm:
        out.append(f"Allowed by: {perm.get('action')} - {rule}." if e.get("outcome") in ("done", "started", None)
                   else f"Permission asked: {perm.get('action')}.")
    if e.get("why"):
        out.append(f"The assistant's own reason (its words, not checked): {e['why']}")
    if kind == "tool":
        if e.get("undone"):
            out.append(f"Undone by #{e['undone']}.")
        elif e.get("reversible"):
            out.append("Can be undone.")
        else:
            out.append(f"Cannot be undone: {why_not(e)}.")
    return out


def summary(e: dict) -> dict:
    """One row for a list: whole numbers and short text only."""
    return {"id": e.get("id", 0), "t": e.get("t", 0), "kind": e.get("kind", ""), "run": e.get("run", ""),
            "tool": e.get("tool", ""), "what": e.get("what") or e.get("task") or e.get("outcome", ""),
            "outcome": e.get("outcome", ""), "reversible": bool(e.get("reversible")) and not e.get("undone"),
            "undone": e.get("undone", 0)}


def new_run_id() -> str:
    return secrets.token_hex(6)


def with_journal(paths: Paths, authority: Authority, action: str, target: str, fn):
    """Run ``fn(journal)`` inside a fresh password grant for ``action`` and wipe the key after."""
    with authority.authorize(action, target) as grant:
        j = Journal.open(paths, grant)
    try:
        return fn(j)
    finally:
        j.close()
