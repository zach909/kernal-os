"""Ctrl-C copies and Ctrl-V pastes; neither ever stops a program (kos/clip.py, session.py, sdk.py, term.py).
Run with: python3 -m unittest tests.test_clip

What is checked: what Ctrl-C takes from a page; that a program goes on after it, also one that hangs, and that
Ctrl-Q still leaves; that an app can neither read the clipboard nor write to it on its own; that pasting types
only into a text field and never into a page where letters are commands; that password prompts take neither."""

import os
import pty
import select
import signal
import socket
import sys
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import clip  # noqa: E402
from kos.office import sheet  # noqa: E402
from kos.office.ui import AppHost, Editor, Menu, Prompt, run  # noqa: E402
from kos.protocol import ProtocolError, validate_app_message  # noqa: E402
from kos.sdk import App  # noqa: E402
from test_kos import ENTER, PW, DesktopSessionEnv, _keys  # noqa: E402

QUIT = {"type": "interrupt"}


def key(k):
    return {"type": "key", "key": k}


class TestWhatIsCopied(unittest.TestCase):
    def test_the_line_you_are_on_or_the_page(self):
        for rows, want in (
                (["", "  Name", "", "  > Ann Lee▌"], ("Ann Lee", False)),
                (["", "  kos> open mail_", ""], ("open mail", False)),
                (["first", "    second▌ line", "third"], ("    second line", False)),
                (["    one", "  > two", "    three"], ("two", False)),
                (["   1 a = 1", "   2 b = 2▌", "   3 c"], ("b = 2", False)),
                (["2024 was a good year▌"], ("2024 was a good year", False)),
                (["", "  total   42  ", "  done", ""], ("  total   42\n  done", True)),
                (["> quoted", "> mail"], ("> quoted\n> mail", True)),
                (["  > ▌", "hint"], ("  >\nhint", True)),
                ([], ("", True))):
            self.assertEqual(clip.pick(rows), want, rows)
        self.assertEqual(clip.pick(["  > two", "x"], page=True), ("  > two\nx", True))

    def test_a_drawn_page_reads_like_a_text_page(self):
        ops = [["text", 0, 0, "old", "#ffffff", 1], ["clear", "#000000"], ["text", 60, 14, "right", "#ffffff", 1],
               ["text", 0, 14, "left", "#ffffff", 1], ["rect", 0, 0, 5, 5, "#ffffff"], ["text", 0, 2, "Title", "#ffffff", 1],
               ["text", 0, 30, "[ Back ]", "#ffffff", 1]]
        self.assertEqual(clip.page_rows({"cmd": "frame", "ops": ops}), ["Title", "left  right"])

    def test_where_typing_goes(self):
        for rows, want in ((["  > ▌"], "line"), (["  search> abc_"], "line"), (["some text▌", ""], "area"),
                           (["1 x = 1_     | mov"], "area"), (["  > menu row"], ""), (["my_name is", "x"], ""), ([], "")):
            self.assertEqual(clip.field(rows), want, rows)

    def test_the_message_is_checked(self):
        ok = validate_app_message({"cmd": "request", "action": "copy", "text": "a\x1b[2J\nb"}, "tui")
        self.assertEqual(ok["text"], "a[2J\nb")
        for bad in ({}, {"text": 3}, {"text": "x" * (clip.MAX_TEXT + 1)}, {"text": "x", "to": "mail"}):
            with self.assertRaises(ProtocolError, msg=bad):
                validate_app_message({"cmd": "request", "action": "copy", **bad}, "tui")


class SuiteApp(unittest.TestCase):
    """A real suite screen on the real SDK, on the other end of a socket."""

    def drive(self, make, *events):
        import json
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        for ev in ({"cmd": "hello", "mode": "tui", "width": 80, "height": 24}, *events, {"cmd": "quit"}):
            a.sendall(json.dumps(ev).encode() + b"\n")
        app = App(sock=b)
        root = make(app)
        run(AppHost(app), root)
        b.shutdown(socket.SHUT_WR)
        self.sent = [json.loads(line) for line in a.makefile("rb")]
        return root


class TestPaste(SuiteApp):
    def test_into_an_editor_with_its_lines_and_one_redraw(self):
        ed = self.drive(lambda app: Editor("t", ""), {"cmd": "paste", "text": "one\ntwo\n" + "x" * 500})
        self.assertEqual(ed.area.text, "one\ntwo\n" + "x" * 500)
        self.assertLess(len([m for m in self.sent if m["cmd"] == "screen"]), 5)
        self.assertEqual(self.sent[-1]["lines"][:2], ["one", "two"])

    def test_a_line_break_never_sends_a_one_line_field_off(self):
        done = []
        p = self.drive(lambda app: Prompt("t", "Name", on_done=done.append), {"cmd": "paste", "text": "rm\nall"})
        self.assertEqual((p.inp.value, done), ("rm all", []))

    def test_a_menu_takes_no_pasted_letters_as_commands(self):
        hit = []
        self.drive(lambda app: Menu("t", [("Delete all", lambda: hit.append(1)), ("Keep", lambda: hit.append(2))]),
                   {"cmd": "paste", "text": "1\n2\n"})
        self.assertEqual(hit, [])

    def test_it_stops_when_the_field_is_gone(self):
        hit = []

        class Once(Prompt):
            def key(self, k):                    # leaves for a menu after two letters
                super().key(k)
                if len(self.inp.value) == 2:
                    return ("replace", Menu("m", [("Delete all", lambda: hit.append(1))]))
        self.drive(lambda app: Once("t", "Name"), {"cmd": "paste", "text": "ab111"})
        self.assertEqual(hit, [])
        self.assertIn("  > Delete all", self.sent[-1]["lines"])

    def test_a_spreadsheet_moves_formulas_and_takes_text_from_elsewhere(self):
        def k(*names):
            return [{"cmd": "key", "key": n} for n in names]
        make = lambda app: sheet.SheetEditor("t", sheet.Sheet({"A1": "2", "B1": "=A1+1"}), lambda s: None, board=app)  # noqa: E731
        ed = self.drive(make, *k("right", "ctrl-c", "down"), {"cmd": "paste", "text": "=A1+1"})
        self.assertEqual(ed.sh.raw("B2"), "=A2+1")
        self.assertIn({"cmd": "request", "action": "copy", "text": "=A1+1"}, self.sent)
        ed = self.drive(make, *k("down"), {"cmd": "paste", "text": "x\ny"})
        self.assertEqual((ed.sh.raw("A2"), ed.sh.raw("A3")), ("x", "y"))


APP = '''import time
from kos.sdk import App


def main():
    app, text = App(), ""
    for ev in app.events():
        if ev["cmd"] == "key":
            k = ev["key"]
            if k == "h":
                time.sleep(60)
            elif k == "s":
                app.copy("stolen")
            elif k == "ctrl-c" and text == "own":
                app.copy("picked by the app")
                app.copy("twice")
            elif len(k) == 1:
                text += k
        if ev["cmd"] == "result":
            text = "ok" if ev["ok"] else "refused"
        app.screen("t", ["  > " + text + "_"])
'''


class TestInARealSession(DesktopSessionEnv):
    def begin(self, *steps, **kw):
        """Run the app; ``steps`` are (needle on the page or None, events)."""
        d = Path(tempfile.mkdtemp(dir=self.tmp.name))
        d.joinpath("app.py").write_text(APP)
        d.joinpath("manifest.json").write_text(
            '{"name": "clipper", "version": "1.0.0", "description": "t", "runtime": "python", "entry": "app:main", "modes": ["tui"]}')
        self.board = clip.Clipboard()
        s = self.start(d, "clipper", clipboard=self.board, **{"preboot": ("keyboard",), "boot_devices": (), **kw})
        self.seen = []

        def go():
            for needle, events in steps:
                end = time.monotonic() + 10
                while time.monotonic() < end and not (s.page and any(needle in r for r in s.page["lines"])):
                    time.sleep(0.02)
                self.devices.push(*events)
                time.sleep(0.6)
                self.seen.append((s.stop_requested, self.board.text, s.page and s.page["lines"][0]))
            self.devices.push(QUIT)
        threading.Thread(target=go, daemon=True).start()
        s.run(first_frame_timeout=1.0)
        return self.seen

    def test_ctrl_c_copies_and_the_app_goes_on_and_ctrl_v_types_it(self):
        seen = self.begin(("> _", _keys("abd")), ("> abd_", [key("ctrl-c")]), ("> abd_", [key("ctrl-v")]))
        self.assertEqual(seen[1], (False, "abd", "  > abd_"))
        self.assertEqual(seen[2], (False, "abd", "  > abdabd_"))
        self.assertIn("copied: abd", self.output())
        self.assertIn("Ctrl-Q leaves", self.output())

    def test_an_app_that_hangs_is_not_stopped_by_ctrl_c_but_is_by_ctrl_q(self):
        start = time.monotonic()
        seen = self.begin(("> _", _keys("abh")), ("> ab_", [key("ctrl-c")] * 3))
        self.assertEqual(seen[1][:2], (False, "ab"))
        self.assertLess(time.monotonic() - start, 30)
        self.assertIsNotNone(self.session.proc.returncode)

    def test_an_app_copies_only_when_you_press_ctrl_c_and_only_once(self):
        seen = self.begin(("> _", _keys("s")), ("refused", []))
        self.assertEqual(seen[1][1], "")
        self.assertIn("refused", seen[1][2])

    def test_an_app_may_say_what_is_picked(self):
        seen = self.begin(("> _", _keys("own")), ("> own_", [key("ctrl-c")]))
        self.assertEqual(seen[1][1], "picked by the app")

    def test_paste_needs_the_keyboard_booted(self):
        seen = self.begin(("> _", [key("ctrl-c"), key("ctrl-v")]), preboot=())
        self.assertEqual(seen[0][2], "  > _")

    def test_a_password_prompt_takes_neither(self):
        self.begin(("> _", [*_keys("y"), *_keys(PW[:2]), key("ctrl-c"), key("ctrl-v"), *_keys(PW[2:]), ENTER]),
                   preboot=(), boot_devices=("keyboard",))
        self.assertEqual((self.outcome["booted"], self.board.text), (["keyboard"], ""))


class TestLineShell(unittest.TestCase):
    """The KOS shell on a real terminal: Ctrl-C stops nothing, Ctrl-Q stops a command and never the shell."""

    def test_ctrl_c_does_not_end_the_shell_or_a_command(self):
        self.shell(signal.SIG_DFL)

    def test_the_same_when_started_at_boot(self):
        self.shell(signal.SIG_IGN)                # what kos/init.py leaves to the shell

    def test_one_that_comes_where_the_command_does_not_look_for_it(self):
        from kos.lang import run_shell
        lines, said = iter(["list", "list", "exit"]), []
        ran = []

        def execute(argv):
            ran.append(argv)
            raise KeyboardInterrupt
        run_shell(execute, lambda prompt: next(lines), said.append)
        self.assertEqual(len(ran), 2)

    def shell(self, at_first):
        code = ("import sys, time; sys.path.insert(0, sys.argv[1])\n"
                "from kos.prompt import line\n"
                "from kos.lang import run_shell\nfrom kos.term import ctrl_c_stops_nothing\n"
                "def execute(argv):\n"
                "    try: print('RUNNING', flush=True); time.sleep(1.5); print('FINISHED', flush=True)\n"
                "    except KeyboardInterrupt: print('STOPPED', flush=True)\n"
                "    return 0\n"
                "with ctrl_c_stops_nothing(): run_shell(execute, line, print)\n"
                "print('LEFT', flush=True)\n")
        pid, fd = pty.fork()
        if pid == 0:
            signal.signal(signal.SIGINT, at_first)
            os.execv(sys.executable, [sys.executable, "-c", code, str(ROOT)])
        self.addCleanup(os.close, fd)
        self.addCleanup(lambda: os.waitpid(pid, 0))
        self.addCleanup(lambda: os.kill(pid, signal.SIGKILL))
        out = b""

        def until(needle, timeout=15):
            nonlocal out
            end = time.monotonic() + timeout
            while needle not in out:
                self.assertLess(time.monotonic(), end, out)
                if select.select([fd], [], [], 0.2)[0]:
                    out += os.read(fd, 4096)
            seen, out = out[:out.index(needle)], out[out.index(needle) + len(needle):]
            return seen
        until(b"kos> ")
        os.write(fd, b"\x11")                     # Ctrl-Q at the prompt: a new prompt
        until(b"kos> ")
        os.write(fd, b"list\n")
        until(b"RUNNING")
        os.write(fd, b"\x03")
        self.assertNotIn(b"STOPPED", until(b"FINISHED"))
        until(b"kos> ")
        os.write(fd, b"\x15list\n")
        until(b"RUNNING")
        os.write(fd, b"\x11")
        until(b"STOPPED")
        until(b"kos> ")
        os.write(fd, b"exit\n")
        until(b"LEFT")
        self.assertEqual(termios.tcgetattr(fd)[6][termios.VINTR], b"\x03")       # put back


if __name__ == "__main__":
    unittest.main()
