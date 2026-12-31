"""The quick assistant: say it in your own words, get one KOS command, as fast as this computer can.

``kos line`` turns a line into a command with a word list (kos/lang.py), instantly and without a model. What the
word list does not know ("is anybody getting into my computer?") goes to the model on this computer
(kos/localmodel.py), which answers with **a command, never with prose**.

    kos line --ai          the line shell with the assistant listening (or type ``ai on`` in the shell)
    kos do WORDS...        one line; the assistant is asked only if the word list does not know it

Where the speed comes from
--------------------------
* **It reads while you type.** Each finished word is sent to the model at once, so when you press Enter it has
  already read the line. When you stop for ``PAUSE_MS`` it also works out the answer and shows it dimmed behind
  what you typed; if you press Enter then, nothing is left to wait for. Typing on drops that work.
* **It can only write a command.** A grammar holds the model to the lines in ``FORMS``, so an answer is a few
  tokens, never a paragraph, and is never malformed.
* **The long part is read once.** The command table is the same every time and comes first, so the server keeps
  it (its prompt cache) and only the new words cost anything.
* **Small and always the most likely word.** Accuracy is traded for speed: the smallest model, no sampling. So
  the assistant can pick the wrong command. The next part is why that is safe.

What it may do
--------------
* The model's text is not trusted. ``parse`` checks it again against ``FORMS`` in this process; anything else is
  no answer. The result is an argument list for ``kos.cli.main``, never a string for a shell, and an argument
  can not start with ``-`` (it can not become an option).
* A command that only looks (tier ``look``, kos/cmdtiers.py), or only opens an app, runs. One that changes something is shown and runs
  after Enter. One that is hard to undo (``lasting``, ``admin``) is only shown: you type it yourself.
* It gives no permission. Each command asks for its own password, proof and permit exactly as if you typed it.
* Only what you type goes to the model: no file, web page or app text. It goes to the server KOS started, on
  127.0.0.1. ``ai.command`` is asked for once, when the assistant is turned on.

*Gap:* it works in the line shell and ``kos do``. A graphical app can not use it yet.

Whole numbers only. Standard library only.
"""

from __future__ import annotations

import codecs
import http.client
import json
import os
import re
import select
import socket
import sys
import threading
import time
import unicodedata
from typing import Callable, Optional

from .auth import AuditLog, AuthError
from .cmdtiers import CHANGE, LOOK, TIER
from .paths import Paths
from .prompt import Ask, available, line as ask_line, only_enter, ours
from .termtext import shown

MAX_TYPED = 400                     # characters of one line the model reads
MAX_LINE = 4096                     # characters of one line; what is typed after that is dropped
MAX_TOKENS = 48                     # an answer is one command
PAUSE_MS = 180                      # no key for this long: work the answer out already
TIMEOUT = 60                        # seconds; only the first read of the command table comes near it
MAX_REPLY = 1 << 16
SLOT = 0

NONE = "none"
# What the model may write, and when. ``{}`` is one argument: an app name (``app``) or anything on one line (``text``).
FORMS: tuple[tuple[str, str, str], ...] = (
    ("open {}", "app", "open an app: calculator, web-browser, calendar-manager, email-client, files ..."),
    ("close {}", "app", "close an open app"),
    ("list", "", "which apps are installed"),
    ("ps", "", "which apps are open now"),
    ("activity", "", "what happened lately, what is going on"),
    ("audit", "", "who used a password or got in; the authorization log"),
    ("security", "", "is this computer safe; check it"),
    ("doctor", "", "which protections the kernel has"),
    ("connections", "", "wifi, bluetooth, internet, linked devices"),
    ("programs", "", "which programs run, what is slow or eats memory; stop one"),
    ("disks", "", "how full the disk is, what fills it"),
    ("checksum", "", "is a download intact; SHA-256 of a file"),
    ("hex", "", "raw bytes of a file"),
    ("duplicates", "", "files that are there twice"),
    ("firmware", "", "management chips such as Intel ME"),
    ("ls {}", "text", "what is in a folder"),
    ("view {}", "text", "show or read a file"),
    ("scan file {}", "text", "check a file for a virus"),
    ("spaces", "", "shared folders and who may use them"),
    ("backup list", "", "which backups there are"),
    ("backup add {}", "text", "back up a file or folder"),
    ("snapshot list", "", "which system snapshots there are"),
    ("snapshot create", "", "save the whole system so it can be rolled back"),
    ("optimize", "", "free disk space, clean up"),
    ("owed", "", "maintenance still to do"),
    ("settle", "", "do that maintenance now"),
    ("keyboard", "", "keyboard layout, key repeat, Caps Lock"),
    ("shortcuts list", "", "keyboard shortcuts"),
    ("autofill", "", "my name, email and address for forms"),
    ("aiaudit", "", "what the assistant did; undo it"),
    ("searchfolders", "", "which folders search looks in"),
    ("folders list", "", "the standard data folders"),
    ("model status", "", "which AI model is running"),
    ("install {}", "text", "install an app from a .kapp file"),
    ("update {}", "text", "update an app from a .kapp file"),
    ("permit {}", "app", "allow an app to run"),
    ("remove {}", "app", "delete an app"),
    ("passwd", "", "change my password"),
    ("boot desktop", "", "the desktop, the graphical screen"),
    ("help", "", "what can I do here"),
)
_ARG = {"app": re.compile(r"[a-z][a-z0-9-]{0,40}"), "text": re.compile(r"[^\s\-][^\x00-\x1f\x7f]{0,199}")}
# The same two shapes for the server.
_ARG_GRAMMAR = {"app": "[a-z] [a-z0-9-]{0,40}", "text": r"[^ \t\r\n\x00-\x1f\x7f-] [^\x00-\x1f\x7f]{0,199}"}

# Lines that only read, or only open an app's own screen, though other uses of the same command change something.
ALSO_RUN = frozenset({"open {}", "scan file {}", "backup list", "snapshot list", "shortcuts list", "folders list",
                      "model status", "connections", "programs", "keyboard", "autofill", "aiaudit", "searchfolders"})

RUN, CONFIRM, SHOW = "run", "confirm", "show"


class QuickError(Exception):
    """The assistant can not answer; the reason is fit to show the owner."""


# ---- what it is told, and what it may say ---------------------------------------------------------

def prefix() -> str:
    """The unchanging start of every prompt. It must not depend on anything, or the server reads it again."""
    table = "\n".join(f"{form.replace('{}', 'NAME' if arg == 'app' else 'PATH')} = {what}" for form, arg, what in FORMS)
    return ("<|im_start|>system\nTurn what the user says into one KOS command. Reply with the command only.\n"
            f"{table}\n{NONE} = nothing here fits\n"
            "Examples:\nI need to do some maths -> open calculator\nhas somebody been on my computer -> audit\n"
            "my disk is full -> optimize\nwhat does notes.txt say -> view notes.txt\nhow tall is Everest -> none"
            "<|im_end|>\n<|im_start|>user\n")


SUFFIX = "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"


def clean(typed: str) -> str:
    """One line of what was typed: no control characters, and no text the model would take for a marker."""
    text = "".join(c if c.isprintable() else " " for c in typed)
    while "<|" in text or "|>" in text:
        text = text.replace("<|", " ").replace("|>", " ")
    return " ".join(text.split())[:MAX_TYPED]


def grammar() -> str:
    """GBNF for the server: exactly the lines of ``FORMS``, or ``none``."""
    alts = []
    for form, arg, _ in FORMS:
        head = form.replace("{}", "")
        alts.append(json.dumps(head) + (f" {arg}" if arg else ""))
    rules = "".join(f"{k} ::= {v}\n" for k, v in _ARG_GRAMMAR.items())
    return f"root ::= {' | '.join(alts)} | {json.dumps(NONE)}\n{rules}"


def parse(text: str) -> Optional[list[str]]:
    """The command as an argument list, or None for ``none`` and for anything that is not in ``FORMS``."""
    line = text.strip()
    if not line.isprintable():                   # it is shown to the owner: nothing that moves or reorders text
        return None
    for form, arg, _ in FORMS:
        if not arg:
            if line == form:
                return form.split()
            continue
        head = form.replace("{}", "")
        if line.startswith(head) and _ARG[arg].fullmatch(line[len(head):]):
            return [*head.split(), line[len(head):]]
    return None


def gate(argv: list[str]) -> str:
    """What may happen with it: run at once, run after Enter, or only be shown."""
    for form, arg, _ in FORMS:
        words = form.replace("{}", "").split()
        if form in ALSO_RUN and argv[:len(words)] == words and len(argv) == len(words) + bool(arg):
            return RUN
    tier = TIER.get(argv[0])
    return RUN if tier == LOOK else CONFIRM if tier == CHANGE else SHOW


# ---- the connection -------------------------------------------------------------------------------

class Client:
    """One request at a time to the server on this computer. ``cancel`` may be called from another thread: it closes
    the connection, and the server then drops the work."""

    def __init__(self, port: int):
        self.port = port
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None         # kept here: http.client lets go of it early
        self._cancelled = False

    def begin(self) -> None:
        """Forget an earlier ``cancel``. Called where the next job is chosen, so a later cancel is never lost."""
        self._cancelled = False

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True
            if self._sock is not None:
                try:
                    self._sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _post(self, body: dict) -> dict:
        """The reply's text and last event; ``{}`` if it was cancelled."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=TIMEOUT)      # never through a proxy
        try:
            conn.connect()
            with self._lock:
                if self._cancelled:
                    return {}
                self._sock = conn.sock
            conn.request("POST", "/completion", json.dumps(body), {"Content-Type": "application/json"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise QuickError(f"the model server answered HTTP {resp.status}")
            text, read = [], 0
            while True:                                   # server-sent events: one ``data: {...}`` line per token
                line = resp.readline(MAX_REPLY)
                read += len(line)
                if not line or read > MAX_REPLY:
                    if self._cancelled:
                        return {}
                    raise QuickError("the model server's answer was cut short")
                if not line.startswith(b"data: "):
                    continue
                event = json.loads(line[6:])
                text.append(event.get("content", ""))
                if event.get("stop"):
                    return {"text": "".join(text), "timings": event.get("timings", {})}
        except (OSError, http.client.HTTPException, ValueError, AttributeError, TypeError):
            if self._cancelled:
                return {}
            raise QuickError("could not reach the model on this computer (kos model status)") from None
        finally:
            with self._lock:
                self._sock = None
            conn.close()

    def read(self, typed: str) -> dict:
        """Let the model read this much of the line and write nothing."""
        return self._post({"prompt": prefix() + clean(typed), "n_predict": 0, "cache_prompt": True, "id_slot": SLOT,
                           "stream": True})

    def answer(self, typed: str) -> dict:
        return self._post({"prompt": prefix() + clean(typed) + SUFFIX, "n_predict": MAX_TOKENS, "cache_prompt": True,
                           "id_slot": SLOT, "stream": True, "temperature": 0, "grammar": grammar()})


# ---- reading along --------------------------------------------------------------------------------

class Live:
    """Follows a line while it is typed. One worker thread, one job at a time, and only the newest matters."""

    def __init__(self, client: Client, guess: Callable[[str, Optional[list[str]]], None] = lambda typed, argv: None):
        self.client, self.guess = client, guess
        self._wake = threading.Condition()
        self._job: Optional[tuple[str, str]] = None        # ("read" | "answer", text)
        self._busy: Optional[tuple[str, str]] = None
        self._done: dict[str, Optional[list[str]]] = {}    # the answers of this line
        self._read = ""                                    # the last words sent to be read
        self._error = ""
        self._closed = False
        self._thread = threading.Thread(target=self._work, name="kos-quickai", daemon=True)
        self._thread.start()

    def typed(self, text: str) -> None:
        """The line so far. The model reads whole words only: the word being typed may still change."""
        words = clean(text.rpartition(" ")[0])
        with self._wake:
            if self._busy and self._busy[0] == "answer" and self._busy[1] != clean(text):
                self.client.cancel()                       # an answer to a line that has changed
                self._busy = ("cancelled", "")
            if self._job and self._job[0] == "answer":
                self._job = None
            if words and words != self._read:
                self._read = words
                self._put(("read", words))

    def paused(self, text: str) -> None:
        """The typing stopped: work the answer out now."""
        text = clean(text)
        with self._wake:
            if text and text not in self._done and self._busy != ("answer", text):
                self._put(("answer", text))

    def ask(self, text: str) -> Optional[list[str]]:
        """The answer, waiting for what is still missing."""
        text = clean(text)
        with self._wake:
            self._error = ""
            if not text:
                return None
            if text not in self._done and self._busy != ("answer", text):
                self._put(("answer", text))
            while text not in self._done:
                if self._error or self._closed:
                    raise QuickError(self._error or "the assistant is off")
                self._wake.wait()
            return self._done[text]

    def close(self) -> None:
        with self._wake:
            self._closed = True
            self.client.cancel()
            self._wake.notify_all()
        self._thread.join(2)

    def _put(self, job: tuple[str, str]) -> None:
        self._job = job
        self._wake.notify_all()

    def _work(self) -> None:
        while True:
            with self._wake:
                while self._job is None and not self._closed:
                    self._wake.wait()
                if self._closed:
                    return
                kind, text = self._busy = self._job
                self._job = None
                self.client.begin()
            reply, error = {}, ""
            try:
                reply = self.client.read(text) if kind == "read" else self.client.answer(text)
            except QuickError as e:
                error = str(e)
            with self._wake:
                self._busy = None
                answered = kind == "answer" and "text" in reply
                if answered:
                    self._done[text] = parse(reply["text"])
                if error:
                    self._error = error
                self._wake.notify_all()
            if answered:
                self.guess(text, parse(reply["text"]))


# ---- the keyboard ---------------------------------------------------------------------------------

def _width(text: str) -> int:
    return sum(0 if unicodedata.category(c) in ("Mn", "Me") else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


class LiveReader:
    """``input()`` that says what is typed as it is typed. The fallback of ``CoreReader``: a change to one is a change
    to both. Backspace, Ctrl-U, Ctrl-C and Ctrl-D work as usual.
    ``known(text)`` is the command the word list already has for a line, or None: then the model is asked."""

    def __init__(self, live: Live, known: Callable[[str], Optional[list[str]]] = lambda text: None, fd: int = 0,
                 out: Optional[Callable[[str], None]] = None):
        self.live, self.known, self.fd = live, known, fd
        self._out = out or self._stdout
        self._guesses: list[tuple[str, Optional[list[str]]]] = []
        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_w, False)
        live.guess = self._guessed

    @staticmethod
    def _stdout(s: str) -> None:
        sys.stdout.write(s)
        sys.stdout.flush()

    def _guessed(self, typed: str, argv: Optional[list[str]]) -> None:       # called by the worker thread
        self._guesses.append((typed, argv))
        try:
            os.write(self._wake_w, b"x")
        except OSError:
            pass

    def close(self) -> None:
        self.live.guess = lambda typed, argv: None
        os.close(self._wake_r)
        os.close(self._wake_w)

    def __call__(self, prompt: str) -> str:
        import termios
        import tty
        old = termios.tcgetattr(self.fd)
        self._out(prompt)
        try:
            tty.setcbreak(self.fd, termios.TCSANOW)         # keeps what was typed before the prompt
            mode = termios.tcgetattr(self.fd)
            mode[3] &= ~termios.ISIG                       # Ctrl-C drops the line, below
            termios.tcsetattr(self.fd, termios.TCSANOW, mode)
            return self._line(prompt)
        finally:
            termios.tcsetattr(self.fd, termios.TCSANOW, old)

    def _columns(self) -> int:
        try:
            return os.get_terminal_size(self.fd).columns or 80         # 0: a terminal that does not say
        except OSError:
            return 80

    def _show(self, prompt: str, text: str) -> None:
        """The newest guess, dimmed, behind the line, if it is about this line and fits."""
        while self._guesses:
            typed, argv = self._guesses.pop(0)
            if typed == clean(text) and argv:
                hint = "   kos " + " ".join(argv)
                if _width(prompt) + _width(text) + _width(hint) < self._columns():
                    self._out(f"\x1b7\x1b[2m{shown(hint)}\x1b[0m\x1b8")

    def _line(self, prompt: str) -> str:
        text, decode, escape, quiet = "", codecs.getincrementaldecoder("utf-8")("replace"), "", False
        keys = select.poll()
        for fd in (self.fd, self._wake_r):
            keys.register(fd, select.POLLIN)
        while True:
            ready = [fd for fd, _ in keys.poll(None if quiet or not text else PAUSE_MS)]
            if not ready:
                quiet = True
                have = self.known(text)
                if have is None:
                    self.live.paused(text)
                else:
                    self._guesses.append((clean(text), have))
                    self._show(prompt, text)
                continue
            if self._wake_r in ready:
                os.read(self._wake_r, 4096)
                self._show(prompt, text)
            if self.fd not in ready:
                continue
            data = os.read(self.fd, 1024)
            if not data:
                raise EOFError
            changed = False
            for ch in decode.decode(data):
                if escape:                                 # an arrow or function key: swallowed whole
                    escape += ch
                    if (len(escape) == 2 and ch not in "[O") or (len(escape) > 2 and "@" <= ch <= "~"):
                        escape = ""
                elif ch == "\x1b":
                    escape = ch
                elif ch in "\r\n":
                    self._out("\x1b[K\n")
                    return text
                elif ch == "\x04" and not text:
                    raise EOFError
                elif ch == "\x03":
                    self._out("\x1b[K^C\n" + prompt)
                    changed, text = changed or bool(text), ""
                elif ch in "\x7f\x08" and text:
                    w = _width(text[-1])
                    changed, text = True, text[:-1]
                    self._out("\b" * w + "\x1b[K")
                elif ch == "\x15" and text:
                    w = _width(text)
                    changed, text = True, ""
                    self._out("\b" * w + "\x1b[K")
                elif ch.isprintable() and len(text) < MAX_LINE:
                    changed, text = True, text + ch
                    self._out(ch + "\x1b[K")
            if changed:
                quiet = False
                self.live.typed(text)


class CoreReader(LiveReader):
    """The same with the keys, the line and what is drawn in ``kos-core ask FD live`` (store/core/native/live.s). What
    is here is when to ask the model, and what it answered."""

    def __call__(self, prompt: str) -> str:
        sys.stdout.flush()
        with Ask(self.fd, "live", prompt) as ask:
            ask.begin()
            text, changes, quiet = "", 0, False
            keys = select.poll()
            for fd in (ask.fileno(), self._wake_r):
                keys.register(fd, select.POLLIN)
            while True:
                ready = [fd for fd, _ in keys.poll(None if quiet or not text else PAUSE_MS)]
                if not ready:
                    quiet = True
                    have = self.known(text)
                    if have is None:
                        self.live.paused(text)
                        continue
                    self._guesses.append((clean(text), have))
                elif self._wake_r in ready:
                    os.read(self._wake_r, 4096)
                while self._guesses:
                    typed, argv = self._guesses.pop(0)
                    if typed == clean(text) and argv:
                        ask.hint(changes, self._columns(), "   kos " + " ".join(argv))
                if ask.fileno() not in ready:
                    continue
                kind, now = ask.event()
                if kind == 0:
                    raise EOFError
                if kind == 1:
                    return now
                text, changes, quiet = now, changes + 1, False
                self.live.typed(text)


# ---- turning it on --------------------------------------------------------------------------------

def connect(paths: Paths, authority) -> Client:
    """The password for ``ai.command``, then a client for the server KOS itself started (kos model start)."""
    from . import localmodel
    run = localmodel.running(paths)
    if run is None:
        raise QuickError("the assistant's model is not running (kos model fetch, then kos model start)")
    where = f"127.0.0.1:{run['port']}"
    with authority.authorize("ai.command", where):
        pass
    AuditLog(paths).record("net.ai", f"quick assistant -> {where}", "allowed")
    return Client(run["port"])


def carry_out(paths: Paths, argv: Optional[list[str]], execute: Callable[[list[str]], int],
              say: Callable[[str], None], confirm: Callable[[str], bool]) -> int:
    """Do with an answer what its tier allows."""
    if argv is None:
        say("No KOS command does that. Type 'help'.")
        return 65
    line, todo = "kos " + " ".join(argv), gate(argv)
    log = AuditLog(paths)
    name = f"quick assistant: kos {argv[0]} [{TIER.get(argv[0], '?')}]"
    if todo == SHOW:
        log.record("command.run", name, "shown")
        say(f"That is: {line}\nIt is hard to undo, so the assistant does not run it. Type it yourself if you mean it.")
        return 0
    if todo == CONFIRM:
        if not confirm(f"{line}   Enter runs it, anything else does not: "):
            log.record("command.run", name, "declined")
            say("not run")
            return 0
    else:
        say(line)
    log.record("command.run", name, "asked")
    return execute(argv)


class Assistant:
    """What the line shell (kos/lang.py ``run_shell``) holds. ``known`` as in ``LiveReader``; ``get_authority`` is
    called only when the assistant is turned on. No thread of it is alive while a command runs: starting an app
    forks, and enters namespaces a process with threads can not."""

    def __init__(self, paths: Paths, get_authority: Callable, known: Callable[[str], Optional[list[str]]],
                 say: Callable[[str], None] = print):
        self.paths, self.get_authority, self.known, self.say = paths, get_authority, known, say
        self.client: Optional[Client] = None
        self._answer: Optional[tuple[str, Optional[list[str]], str]] = None      # (line, command, error)

    @property
    def on(self) -> bool:
        return self.client is not None

    def switch(self, on: bool) -> None:
        if not on:
            self.client = None
            self.say("the assistant is off")
            return
        try:
            self.client = connect(self.paths, self.get_authority())
        except (QuickError, AuthError) as e:         # a wrong password must not end the shell
            self.say(f"the assistant stays off: {e}")
            return
        self.say("The assistant reads along. Say what you want; it answers with a command. 'ai off' stops it.")

    def read(self, prompt: str) -> str:
        """The next line. If the word list does not know it, the answer is ready when this returns."""
        self._answer = None
        if self.client is None:
            return ask_line(prompt)
        live = Live(self.client)
        try:
            if sys.stdin.isatty():
                fd = sys.stdin.fileno()
                reader = (CoreReader if ours(fd) and available() else LiveReader)(live, self.known, fd)
                try:
                    line = reader(prompt)
                finally:
                    reader.close()
            else:
                line = ask_line(prompt)
            if line.strip() and self.known(line) is None:
                try:
                    self._answer = (line, live.ask(line), "")
                except QuickError as e:
                    self._answer = (line, None, str(e))
                except KeyboardInterrupt:
                    self._answer = (line, None, "stopped")
            return line
        finally:
            live.close()

    def answer(self, line: str, execute: Callable[[list[str]], int]) -> int:
        if self._answer is None or self._answer[0] != line:
            return 65
        _, argv, error = self._answer
        if error:
            self.say(f"the assistant could not answer: {error}")
            return 1
        return carry_out(self.paths, argv, execute, self.say, only_enter)
