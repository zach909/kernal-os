"""Ways of asking the human something.

There is deliberately no way to feed a password from a file, an environment
variable or a pipe: the only production prompter reads from the controlling
terminal (``/dev/tty``) with echo off. Inside a running app session the
session's own on-screen prompter is used instead (see ``session.py``), which
draws the prompt as a trusted overlay the app cannot draw over or read.

Where ``kos-core`` is built, ``kos-core ask`` (store/core/native/ask.s) writes the question, hides what is typed and
reads the answer; the code after each ``if available()`` here is the fallback. A change to one is a change to both.
"""

from __future__ import annotations

import fcntl
import os
import struct
import sys
import termios
from typing import Callable, Iterable, Optional, Protocol

from . import corelaunch
from .corehelper import Helper
from .termtext import shown

LINE = 1 << 16                 # bytes in an answer at the most


class Prompter(Protocol):
    def password(self, prompt: str) -> Optional[bytes]: ...
    def confirm(self, question: str) -> bool: ...
    def info(self, message: str) -> None: ...


class NoTTY(RuntimeError):
    pass


class PromptError(NoTTY):
    """The program that asks is missing, or ended."""


def available() -> bool:
    if corelaunch.available():
        return True
    if corelaunch.required():
        raise PromptError("this system asks for passwords only with kos-core, and it is missing")
    return False


def _question(s: str) -> str:
    """Nothing in it that a terminal could take for something other than a character, but new lines."""
    return "\n".join(map(shown, s.split("\n")))


class Ask(Helper):
    """One question on the terminal ``fd``. Leaving the ``with`` calls it off, if it is not answered, and waits until
    the terminal is as it was."""

    Error = PromptError
    STOPPED = "the program that asks for passwords stopped"
    WAIT = 5

    def __init__(self, fd: int, kind: str, question: str):
        super().__init__()
        termios.tcdrain(fd)                     # stops us here, if we are in the background of a shell
        self.fd, self.kind, self._saved = fd, kind, termios.tcgetattr(fd)
        raw = question.encode("utf-32-le", "surrogatepass")
        copy = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)
        try:
            self._start("ask", str(copy), kind, pass_fds=(copy,), with_us=True)
        finally:
            os.close(copy)
        self._question = struct.pack("<II", 4 + len(raw), len(raw) // 4) + raw

    def fileno(self) -> int:
        """There is something to read from it when ``event`` will not wait."""
        return self._proc.stdout.fileno()

    def answer(self) -> tuple[int, bytes]:
        """(0 or 1, the line). For ``hold``: once it may be typed."""
        status, more = self._exchange(self._question, self._answer)
        if status > 1:
            raise OSError(more, os.strerror(more))
        return status, more

    def _answer(self) -> tuple:
        status, = struct.unpack("<I", self._read(4))
        if self.kind == "hold" and not status:
            return 0, b""
        size, = struct.unpack("<I", self._read(4))
        if status == 2:
            return status, size
        if size > LINE:
            raise PromptError("the program that asks for passwords gave a wrong answer")
        return status, self._read(size)

    # ``live`` only (store/core/native/live.s):

    def begin(self) -> None:
        self._exchange(self._question, lambda: None)

    def event(self) -> tuple[int, str]:
        """(3, the line so far), (1, the line) for Enter, or (0, "") for the end of the input."""
        status, more = self._exchange(b"", self._answer)
        if status == 2:
            raise OSError(more, os.strerror(more))
        return status, more.decode("utf-32-le")

    def hint(self, changes: int, columns: int, text: str) -> None:
        """Shown behind the line, if it has room and the line is still the one of the event number ``changes``."""
        raw = text.encode("utf-32-le", "surrogatepass")
        self._exchange(struct.pack("<IIII", 12 + len(raw), changes, columns, len(raw) // 4) + raw, lambda: None)

    def close(self) -> None:
        if self._running() and self._finish(b"q", self.WAIT) < 0:       # it was killed
            termios.tcsetattr(self.fd, termios.TCSAFLUSH, self._saved)
        super().close()

    def __enter__(self) -> "Ask":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def ours(fd: int = 0) -> bool:
    """Is ``fd`` a terminal we can write the question on too? (``kos line < /dev/tty`` cannot.)"""
    return os.isatty(fd) and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR


def line(question: str) -> str:
    """``input()``, with the question and the line in ``kos-core``. Text from a pipe or a file is still ``input()``."""
    if not (sys.stdout.isatty() and ours() and available()):
        return input(question)
    sys.stdout.flush()
    with Ask(0, "line", question) as ask:
        try:
            typed, text = ask.answer()
        except OSError:                         # hung up
            typed = 0
    if not typed:
        raise EOFError
    return text.decode("utf-8", "replace")


def only_enter(question: str) -> bool:
    """Only a bare Enter, typed after the question appeared, on a real keyboard."""
    if not sys.stdin.isatty():
        return False
    fd = sys.stdin.fileno()
    if ours(fd) and available():
        sys.stdout.flush()
        with Ask(fd, "enter", question) as ask:
            return ask.answer()[0] == 1
    termios.tcflush(fd, termios.TCIFLUSH)
    try:
        return input(question) == ""
    except EOFError:
        return False


def read_line(fd: int) -> Optional[bytes]:
    """One line, a byte at a time. ``kos-core keys`` reads passwords in the same way (store/core/native/keys.s)."""
    buf = bytearray()
    while True:
        ch = os.read(fd, 1)
        if not ch or ch == b"\x04":  # EOF / Ctrl-D
            return None if not buf else bytes(buf)
        if ch in (b"\n", b"\r"):
            return bytes(buf)
        buf += ch


class TTYPrompter:
    def __init__(self, tty_path: str = "/dev/tty"):
        try:
            self.fd = os.open(tty_path, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        except OSError as e:
            raise NoTTY("KOS only accepts passwords typed on a terminal") from e

    def _write(self, s: str) -> None:
        os.write(self.fd, s.encode())

    def _readline(self) -> Optional[bytes]:
        return read_line(self.fd)

    def password(self, prompt: str) -> Optional[bytes]:
        if not available():
            return self.hidden(prompt, self._readline)
        try:
            with Ask(self.fd, "hidden", prompt) as ask:
                typed, line = ask.answer()
                return line if typed else None
        except KeyboardInterrupt:
            return None

    def hidden(self, prompt: str, read: Callable):
        """What ``read`` gives, with the echo off while it runs. The password itself is read by whatever ``read``
        is: for KOS's own passwords that is ``kos-core keys`` (kos/corekeys.py), not this process."""
        if available():
            try:
                with Ask(self.fd, "hold", prompt) as ask:
                    ask.answer()
                    return read()
            except KeyboardInterrupt:
                return None
        self._write(_question(prompt))
        old = termios.tcgetattr(self.fd)
        new = termios.tcgetattr(self.fd)
        new[3] &= ~(termios.ECHO | termios.ECHONL)
        try:
            termios.tcsetattr(self.fd, termios.TCSAFLUSH, new)
            line = read()
        except KeyboardInterrupt:
            line = None
        finally:
            termios.tcsetattr(self.fd, termios.TCSAFLUSH, old)
            self._write("\n")
        return line

    def confirm(self, question: str) -> bool:
        return self._yes(question, "yesno")

    def _yes(self, question: str, kind: str) -> bool:
        question = f"{question} [y/N] "
        if available():
            with Ask(self.fd, kind, question) as ask:
                return bool(ask.answer()[0])
        if kind == "fresh":
            termios.tcflush(self.fd, termios.TCIFLUSH)
        self._write(_question(question))
        line = self._readline() or b""
        return line.strip().lower() in (b"y", b"yes")

    def approve(self, question: str) -> bool:
        """A yes that stands in for the password (kos/elevate.py): keys typed before the question do not count."""
        return self._yes(question, "fresh")

    def info(self, message: str) -> None:
        self._write(message + "\n")

    def close(self) -> None:
        os.close(self.fd)


class ScriptedPrompter:
    """Test double. Answers come from a list; every question is recorded."""

    def __init__(self, answers: Iterable):
        self.answers = list(answers)
        self.asked: list[str] = []
        self.messages: list[str] = []

    def _next(self, prompt: str):
        self.asked.append(prompt)
        if not self.answers:
            raise AssertionError(f"unexpected prompt: {prompt!r}")
        return self.answers.pop(0)

    def password(self, prompt: str) -> Optional[bytes]:
        a = self._next(prompt)
        return a.encode() if isinstance(a, str) else a

    def confirm(self, question: str) -> bool:
        return bool(self._next(question))

    def info(self, message: str) -> None:
        self.messages.append(message)


SECRET_MAX = 4095               # bytes of a password typed inside an app's screen (store/core/native/secret.s)


def secret_key(buf: bytearray, key: str) -> int:
    """One more key of a password in ``buf``, where that is done here: the characters there are now."""
    if key == "backspace":
        while buf and buf.pop() & 0xC0 == 0x80:         # all bytes of the last character
            pass
    elif len(key) == 1 and len(buf) + 4 <= SECRET_MAX:
        buf += key.encode()
    return sum(b & 0xC0 != 0x80 for b in buf)


def typed_in_secret(devices, events, show: Callable[[int], None]) -> Optional[bool]:
    """A password typed on ``devices`` while an app or an admin command has them: True once it waits in
    ``devices.secret_fd``, False if the person let it be, None if they pressed Ctrl-Q or the events ended.
    ``show`` is told how many characters there are. The characters never come here (store/core/native/secret.s)."""
    which = devices.secret(True)
    on, started = True, False
    try:
        for ev in events:
            if ev["type"] == "interrupt":
                return None
            if ev["type"] == "secret" and "start" in ev:
                started = ev["start"] == which
            elif ev["type"] == "secret" and started:                    # before that: about an earlier one
                if "done" in ev:
                    on = False
                    return ev["done"]
                show(ev["length"])
        return None
    finally:
        if on:
            devices.secret(False)


def eprint(*a) -> None:
    print(*a, file=sys.stderr)
