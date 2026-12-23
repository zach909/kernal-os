"""System-wide search and memory, on this computer only: find anything you worked on, and let the assistant recall it.

One index of the folders **you** choose (``search.add``), sealed at rest, searched together with two things KOS
already keeps sealed: the assistant's notes (``kos/agenttools.py`` ``remember``) and the AI journal (what the
assistant did, ``kos/aijournal.py``). The Search popup (``apps/search``) and the assistant's ``search_computer``
tool both ask through the ``search.*`` services, so every search is a password decision in the authorization log.

How it holds to the KOS rules
-----------------------------
* **Local only.** Nothing here opens a connection. There is no model, no embedding service, no cloud index: words
  are matched against an inverted index with BM25 ranking, computed with whole numbers and exact fractions.
* **You choose what is indexed.** Nothing is indexed until a folder is added with your password. Inside it, hidden
  folders (``.git``, ``.cache`` ...), symlinks, devices, files over ``MAX_FILE`` bytes, binary files and names
  that look like secrets (keys, ``.env``, passwords, credentials, wallets) are skipped.
* **Sealed at rest** (rule 8): ``<state>/search/index.bin`` under the purpose ``search-index``, with the owner's
  DEK opened from the password of the call and wiped after. Wrong key or flipped byte: the one error
  ``the search index cannot be opened``. It holds words, counts, paths and the first lines of each file - that is,
  readable text about your files - so it is never written in clear.
* **Regular files only** (rule 9): file content comes through ``kos/fileread.py``, which never follows a link.
* **Bounded:** ``MAX_ROOTS`` folders, ``MAX_DOCS`` files, the first ``MAX_READ`` bytes of each.

What it is not: semantic search. "budget" does not find "spending" unless the word is there. A local model could
add that later; it would run on this computer and its vectors would be sealed the same way.

Whole numbers only (ranking uses ``Fraction`` and an integer log). Standard library plus ``cryptography``.
"""

from __future__ import annotations

import json
import os
import re
import stat
from fractions import Fraction
from pathlib import Path
from typing import Iterable, Optional

from . import fileread
from .paths import Paths, atomic_write

PURPOSE = "search-index"
ERROR = "the search index cannot be opened"
MAX_ROOTS = 16
MAX_DOCS = 5000
MAX_FILE = 4 << 20               # files bigger than this are listed by name only
MAX_READ = 16_384                # bytes of each file that are read and indexed
MAX_DEPTH = 12
HEAD = 240                       # characters of each file kept for the result line
MAX_TERMS_PER_DOC = 2000
MAX_RESULTS = 50
K1 = Fraction(6, 5)              # BM25's usual constants, held exactly
B = Fraction(3, 4)

_WORD = re.compile(r"[^\W_]{2,40}")
_SKIP_DIRS = {".git", ".hg", ".svn", ".cache", "__pycache__", "node_modules", ".venv", "venv", ".Trash", ".local",
              ".mozilla", ".config", ".ssh", ".gnupg", ".kos"}
_SECRET = re.compile(r"(^|[._-])(id_rsa|id_ed25519|id_ecdsa|env|pem|key|keys|p12|pfx|kdbx|wallet|secret|secrets|"
                     r"token|tokens|passwd|password|passwords|credential|credentials|shadow)([._-]|$)", re.I)


class RecallError(Exception):
    """A refusal fit to show the owner."""


def tokens(text: str) -> list[str]:
    return _WORD.findall(text.lower())


def log2_q8(num: int, den: int) -> int:
    """256 * log2(num / den), rounded down, for num >= den > 0, with whole numbers only (binary long division of the
    logarithm: shift for the whole part, then eight squarings for eight fractional bits)."""
    if den <= 0 or num < den:
        return 0
    k = num.bit_length() - den.bit_length()
    if (den << k) > num:
        k -= 1
    one = 1 << 32
    y = (num << 32) // (den << k)            # num / (den * 2^k) in [1, 2), as a 32-bit fixed point
    frac = 0
    for _ in range(8):
        y = (y * y) >> 32
        frac <<= 1
        if y >= 2 * one:
            y >>= 1
            frac |= 1
    return k * 256 + frac


def secret_name(name: str) -> bool:
    return bool(_SECRET.search(name)) or name.startswith(".")


# ---- the index ----------------------------------------------------------------------------------------

class Index:
    """The sealed index. ``data`` is plain JSON-able: roots, docs, postings."""

    def __init__(self, paths: Paths, dek: bytearray):
        self.paths, self.dek = paths, dek
        self.data = {"v": 1, "roots": [], "docs": {}, "terms": {}, "next": 1, "built": 0}

    @property
    def file(self) -> Path:
        return self.paths.state.joinpath("search", "index.bin")

    @classmethod
    def open(cls, paths: Paths, grant) -> "Index":
        from . import crypto
        try:
            dek = crypto.dek_for(paths, grant, create=True)
        except crypto.CryptoError as e:
            raise RecallError(str(e) if crypto._NO_LIB in str(e) else ERROR) from None
        ix = cls(paths, dek)
        try:
            ix.load()
        except RecallError:
            ix.close()
            raise
        return ix

    def close(self) -> None:
        from . import crypto
        crypto.wipe(self.dek)

    def load(self) -> None:
        from . import crypto
        try:
            blob = self.file.read_bytes()
        except FileNotFoundError:
            return
        try:
            d = json.loads(crypto.open_(self.dek, PURPOSE, blob))
            if not isinstance(d, dict) or d.get("v") != 1:
                raise ValueError
        except (crypto.CryptoError, ValueError, UnicodeDecodeError):
            raise RecallError(ERROR) from None
        self.data = d

    def save(self) -> None:
        from . import crypto
        self.file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write(self.file, crypto.seal(self.dek, PURPOSE, json.dumps(self.data, separators=(",", ":")).encode()))

    # ---- roots ---------------------------------------------------------------------------------

    def add_root(self, root: str) -> dict:
        r = os.path.realpath(root)
        if not os.path.isdir(r) or os.path.islink(root):
            raise RecallError(f"{root} is not a folder")
        roots = self.data["roots"]
        if any(r == x or r.startswith(x.rstrip("/") + "/") for x in roots):
            return self.refresh([x for x in roots if r == x or r.startswith(x.rstrip("/") + "/")])
        if len(roots) >= MAX_ROOTS:
            raise RecallError(f"at most {MAX_ROOTS} folders can be searched; forget one first")
        roots[:] = [x for x in roots if not x.startswith(r.rstrip("/") + "/")] + [r]   # a parent replaces children
        return self.refresh([r])

    def forget_root(self, root: str) -> dict:
        r = os.path.realpath(root)
        if r not in self.data["roots"]:
            raise RecallError(f"{root} is not one of the searched folders")
        self.data["roots"].remove(r)
        gone = [i for i, d in self.data["docs"].items() if d[0] == r or d[0].startswith(r.rstrip("/") + "/")]
        self._drop(gone)
        self.save()
        return {"removed": len(gone), "files": len(self.data["docs"])}

    # ---- building ------------------------------------------------------------------------------

    def _drop(self, idents) -> None:
        """Take files out of the index: one pass over the postings, however many files go."""
        idents = set(idents)
        if not idents:
            return
        for i in idents:
            self.data["docs"].pop(i, None)
        for t in list(self.data["terms"]):
            post = self.data["terms"][t]
            for i in idents & post.keys():
                del post[i]
            if not post:
                del self.data["terms"][t]

    def _walk(self, root: str) -> Iterable[tuple[str, os.stat_result]]:
        stack = [(root, 0)]
        while stack:
            folder, depth = stack.pop()
            try:
                entries = sorted(os.scandir(folder), key=lambda e: e.name)
            except OSError:
                continue
            for e in entries:
                if e.name in _SKIP_DIRS or secret_name(e.name):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if depth < MAX_DEPTH:
                        stack.append((e.path, depth + 1))
                elif stat.S_ISREG(st.st_mode):
                    yield e.path, st

    def refresh(self, roots: Optional[list[str]] = None) -> dict:
        """Bring the index up to date for ``roots`` (all of them by default): new and changed files are read again,
        files that went away are dropped. Returns counts."""
        roots = list(self.data["roots"] if roots is None else roots)
        docs = self.data["docs"]
        by_path = {d[0]: i for i, d in docs.items()}
        seen, added, changed, skipped, stale = set(), 0, 0, 0, []
        todo: list = []
        for root in roots:
            for path, st in self._walk(root):
                seen.add(path)
                old = by_path.get(path)
                if old is not None and docs[old][2] == st.st_mtime_ns and docs[old][3] == st.st_size:
                    continue
                if old is None and len(docs) >= MAX_DOCS:
                    skipped += 1
                    continue
                if old is not None:
                    stale.append(old)
                    changed += 1
                else:
                    added += 1
                todo.append((path, st))
        gone = [i for i, d in docs.items()
                if any(d[0].startswith(r.rstrip("/") + "/") for r in roots) and d[0] not in seen]
        self._drop(gone + stale)
        for path, st in todo:
            self._add(path, st)
        from .aijournal import _now
        self.data["built"] = _now()
        self.save()
        return {"added": added, "changed": changed, "removed": len(gone), "skipped": skipped,
                "files": len(docs), "words": len(self.data["terms"])}

    def _add(self, path: str, st: os.stat_result) -> None:
        name = os.path.basename(path)
        text = ""
        if st.st_size <= MAX_FILE:
            try:
                raw = fileread.read_bytes(Path(path), MAX_READ)
            except Exception:                    # NotAFile, ReadFailed, OSError: index the name only
                raw = b""
            if b"\x00" not in raw:
                text = raw.decode("utf-8", "replace")
        counts: dict[str, int] = {}
        for t in tokens(name.replace(".", " ")) * 3 + tokens(text):    # the name weighs three times a word in it
            if len(counts) >= MAX_TERMS_PER_DOC and t not in counts:
                continue
            counts[t] = counts.get(t, 0) + 1
        ident = str(self.data["next"])
        self.data["next"] += 1
        head = " ".join(text[:HEAD * 4].split())[:HEAD]
        self.data["docs"][ident] = [path, head, st.st_mtime_ns, st.st_size, sum(counts.values())]
        for t, c in counts.items():
            self.data["terms"].setdefault(t, {})[ident] = c

    # ---- searching -----------------------------------------------------------------------------

    def search(self, query: str, n: int = 20) -> list[dict]:
        words = list(dict.fromkeys(tokens(query)))[:16]
        docs, terms = self.data["docs"], self.data["terms"]
        if not words or not docs:
            return []
        total = len(docs)
        avg = Fraction(sum(d[4] for d in docs.values()) or 1, total)
        scores: dict[str, Fraction] = {}
        for w in words:
            post = terms.get(w)
            if post is None and len(w) >= 3:                 # no exact word: the words that start with it
                post = {}
                for t, p in terms.items():
                    if t.startswith(w):
                        for i, c in p.items():
                            post[i] = post.get(i, 0) + c
            if not post:
                continue
            idf = log2_q8(total + 1, len(post)) + 1           # whole number, never negative
            for i, tf in post.items():
                dl = docs[i][4] or 1
                part = Fraction(idf * tf * (K1 + 1), tf + K1 * (1 - B + B * Fraction(dl, avg)))
                scores[i] = scores.get(i, Fraction(0)) + part
        ranked = sorted(scores, key=lambda i: (-scores[i], docs[i][0]))[:n]
        return [{"kind": "file", "path": docs[i][0], "title": os.path.basename(docs[i][0]),
                 "snippet": snippet(docs[i][1], words), "size": docs[i][3]} for i in ranked]

    def status(self) -> dict:
        return {"roots": list(self.data["roots"]), "files": len(self.data["docs"]),
                "words": len(self.data["terms"]), "built": self.data["built"]}


def snippet(head: str, words: list[str], width: int = 120) -> str:
    low = head.lower()
    at = min((low.find(w) for w in words if low.find(w) >= 0), default=0)
    start = max(0, at - width // 4)
    return head[start:start + width]


# ---- notes and the journal ----------------------------------------------------------------------------

def _match(text: str, words: list[str]) -> int:
    low = text.lower()
    return sum(low.count(w) for w in words)


def search_memory(paths: Paths, dek: bytearray, query: str, n: int = 10) -> list[dict]:
    """The assistant's notes and the AI journal, matched word by word (they are small and already sealed)."""
    from . import crypto
    words = list(dict.fromkeys(tokens(query)))[:16]
    if not words:
        return []
    out: list[tuple[int, int, dict]] = []
    try:
        blob = paths.state.joinpath("agent", "memory.bin").read_bytes()
        notes = json.loads(crypto.open_(dek, "agent-memory", blob))
    except (OSError, crypto.CryptoError, ValueError, UnicodeDecodeError):
        notes = []
    for k, note in enumerate(notes if isinstance(notes, list) else []):
        if isinstance(note, str) and _match(note, words):
            out.append((_match(note, words), k, {"kind": "note", "path": "", "title": "assistant's note",
                                                 "snippet": note[:200], "size": len(note)}))
    from .aijournal import Journal, JournalError
    try:
        rows = Journal(paths, dek).entries()
    except JournalError:
        rows = []
    for r in rows:
        text = " ".join(str(r.get(k, "")) for k in ("task", "what", "final", "why"))
        if _match(text, words):
            title = {"run": "assistant task", "end": "assistant answer", "undo": "undo"}.get(r.get("kind"), "assistant action")
            out.append((_match(text, words), r["id"], {"kind": "ai", "path": f"#{r['id']}", "title": title,
                                                       "snippet": " ".join(text.split())[:200], "size": 0}))
    out.sort(key=lambda x: (-x[0], -x[1]))
    return [x[2] for x in out[:n]]


def find(paths: Paths, grant, query: str, n: int = 20) -> dict:
    """Everything that matches: files first, then notes and what the assistant did."""
    ix = Index.open(paths, grant)
    try:
        files = ix.search(query, n)
        memory = search_memory(paths, ix.dek, query, max(1, n // 2))
        return {"query": query[:200], "results": files + memory, "status": ix.status()}
    finally:
        ix.close()
