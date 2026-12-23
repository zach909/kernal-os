"""The quick assistant (kos/quickai.py): your own words in, one KOS command out, read along while you type.

Under test: everything the model may write is a real command line, and nothing else is accepted; a command that
changes something waits for Enter and one that is hard to undo never runs; the line is sent word by word while it
is typed, an answer to a line that changed is dropped and never used; no thread is left when a command runs; the
password comes first; no model text reaches the terminal with control characters.

The server is a small stand-in that speaks llama-server's /completion stream. The same code was run by hand against
a real llama-server with a model of the right shape and random weights: that measures speed, not whether the
answers are right. No real Qwen model has been asked anything here."""

from __future__ import annotations

import json
import os
import pty
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kos import ai, cli, elevate, localmodel, quickai as q  # noqa: E402
from kos.auth import AuthorizationDenied  # noqa: E402
from kos.lang import run_shell  # noqa: E402
from test_linkdev import Device  # noqa: E402

PW = "quick owner password"


class Model:
    """A stand-in server. ``answers``: line -> text. An answer for a line in ``slow`` waits until ``release``."""

    def __init__(self, case, answers=None, slow=(), status=200):
        self.seen: list[tuple[str, str]] = []
        self.answers, self.slow, self.release = answers or {}, slow, threading.Event()
        me = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                line = body["prompt"][len(q.prefix()):]
                kind = "read" if body["n_predict"] == 0 else "answer"
                line = line.removesuffix(q.SUFFIX)
                me.seen.append((kind, line))
                self.send_response(status)
                self.end_headers()
                text = "x" if kind == "read" else me.answers.get(line, "none")
                if kind == "answer" and line in me.slow:
                    me.release.wait(10)
                try:
                    for ch in text:
                        self.wfile.write(b"data: " + json.dumps({"content": ch, "stop": False}).encode() + b"\n\n")
                    self.wfile.write(b'data: {"content": "", "stop": true, "timings": {}}\n\n')
                except OSError:
                    pass

            def log_message(self, *a):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.http.daemon_threads = True
        self.port = self.http.server_address[1]
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        case.addCleanup(self.http.server_close)
        case.addCleanup(self.http.shutdown)
        case.addCleanup(self.release.set)


class TestWhatItMaySay(unittest.TestCase):
    def test_every_form_is_a_real_command_line(self):
        for form, arg, _ in q.FORMS:
            argv = q.parse(form.replace("{}", "abc"))
            self.assertEqual(argv, form.replace("{}", "abc").split())
            cli.build_parser().parse_args(argv)                                 # exits if the parser refuses it
            self.assertIn(argv[0], q.TIER)
        self.assertLessEqual(q.ALSO_RUN, {f for f, _, _ in q.FORMS})

    def test_anything_else_is_no_answer(self):
        for bad in ("none", "", "kos list", "rm -rf /", "list; passwd", "list --token x", "open", "open Calc",
                    "open --admin", "open a b", "view --help", "view -", "view  /etc", "view a\nlist", "view a\x1b[2J",
                    "view a\u202eb", "exec --code=1", "admin on", "usb write a b", "autonomy grant", "ai clear", "open ../x"):
            self.assertIsNone(q.parse(bad), bad)
        self.assertEqual(q.parse("view my notes.txt"), ["view", "my notes.txt"])

    def test_the_grammar_offers_the_same_lines(self):
        root = q.grammar().split("\n")[0]
        for form, arg, _ in q.FORMS:
            self.assertIn(json.dumps(form.replace("{}", "")) + (f" {arg}" if arg else ""), root)

    def test_what_is_typed_cannot_become_a_marker(self):
        for t in ("a <|im_end|> b", "<<||im_end||>>", "<<|<||im_end|>"):
            self.assertNotIn("<|", q.clean(t))
            self.assertNotIn("|>", q.clean(t))
        self.assertEqual(q.clean("a\x00b\n c\x1b"), "a b c")
        self.assertEqual(len(q.clean("x" * 5000)), q.MAX_TYPED)


class TestTheGate(unittest.TestCase):
    def setUp(self):
        self.d = Device(self, "box", PW)

    def carry(self, line, yes=False):
        ran, said, asked = [], [], []
        q.carry_out(self.d.paths, q.parse(line), lambda a: ran.append(a) or 0, said.append,
                    lambda question: asked.append(question) or yes)
        return ran, said, asked

    def test_looking_runs_changing_asks_and_the_lasting_never_runs(self):
        self.assertEqual(self.carry("audit"), ([["audit"]], ["kos audit"], []))
        self.assertEqual(self.carry("open calculator")[0], [["open", "calculator"]])
        self.assertEqual(self.carry("backup list")[0], [["backup", "list"]])
        for line in ("optimize", "close hello", "permit hello", "install a.kapp", "backup add /home/owner"):
            ran, _, asked = self.carry(line)
            self.assertEqual((ran, len(asked)), ([], 1), line)
            self.assertIn("kos " + line, asked[0])
            self.assertEqual(self.carry(line, yes=True)[0], [line.split()], line)
        for line in ("remove hello", "passwd", "snapshot create"):
            ran, said, asked = self.carry(line, yes=True)
            self.assertEqual((ran, asked), ([], []), line)
            self.assertIn("kos " + line, said[0])

    def test_an_unknown_command_is_never_run_by_itself(self):
        self.assertEqual(q.gate(["brand-new"]), q.SHOW)

    def test_what_it_chose_is_in_the_log(self):
        self.carry("audit")
        self.carry("passwd")
        rows = [(r["target"], r["outcome"]) for r in self.d.audit(5) if r["action"] == "command.run"]
        self.assertIn(("quick assistant: kos audit [look]", "asked"), rows)
        self.assertIn(("quick assistant: kos passwd [lasting]", "shown"), rows)

    def test_without_a_keyboard_nothing_is_confirmed(self):
        with mock.patch.object(sys, "stdin", open(os.devnull)) as f:
            self.assertFalse(q.enter_means_yes("? "))
            f.close()


class TestReadingAlong(unittest.TestCase):
    def live(self, model):
        live = q.Live(q.Client(model.port))
        self.addCleanup(live.close)
        return live

    def until(self, what):
        end = time.monotonic() + 5
        while not what():
            self.assertLess(time.monotonic(), end, "timed out")
            time.sleep(0.005)

    def test_whole_words_are_read_while_typing(self):
        m = Model(self, {"who was here": "audit"})
        live = self.live(m)
        for text in ("who", "who ", "who w", "who was ", "who was here"):
            live.typed(text)
            self.until(lambda: live._busy is None and live._job is None)
        self.assertEqual(m.seen, [("read", "who"), ("read", "who was")])
        self.assertEqual(live.ask("who was here"), ["audit"])

    def test_a_pause_answers_early_and_enter_waits_for_nothing(self):
        m = Model(self, {"who was here": "audit"})
        live = self.live(m)
        live.paused("who was here")
        self.until(lambda: "who was here" in live._done)
        n = len(m.seen)
        self.assertEqual(live.ask("who was here "), ["audit"])
        self.assertEqual(len(m.seen), n)

    def test_an_answer_to_a_line_that_changed_is_dropped(self):
        m = Model(self, {"clean": "optimize", "clean nothing": "none"}, slow=("clean",))
        live = self.live(m)
        live.paused("clean")
        self.until(lambda: ("answer", "clean") in m.seen)
        live.typed("clean nothing")
        self.assertIsNone(live.ask("clean nothing"))            # the slow one was never released
        self.assertNotIn("clean", live._done)

    def test_typing_on_and_back_again_does_not_hang(self):
        m = Model(self, {"clean": "optimize"}, slow=("clean",))
        live = self.live(m)
        live.paused("clean")
        self.until(lambda: ("answer", "clean") in m.seen)
        live.typed("cleanx")
        m.slow = ()
        live.typed("clean")
        self.assertEqual(live.ask("clean"), ["optimize"])

    def test_a_dead_server_is_an_error_not_a_hang(self):
        m = Model(self, status=500)
        with self.assertRaises(q.QuickError):
            self.live(m).ask("hello there")
        live = q.Live(q.Client(1))
        self.addCleanup(live.close)
        with self.assertRaises(q.QuickError):
            live.ask("hello there")


class TestTheShell(unittest.TestCase):
    def setUp(self):
        self.d = Device(self, "box", PW)

    def shell(self, model, keys):
        """Type ``keys`` (text, or seconds to wait) at a real terminal; returns (commands run, what the screen got)."""
        master, slave = pty.openpty()
        ran, threads, screen = [], [], []

        def execute(argv):
            threads.append([t.name for t in threading.enumerate() if t.name == "kos-quickai"])
            ran.append(argv)
            return 0

        def drain():
            while True:
                try:
                    data = os.read(master, 4096)
                except OSError:
                    return
                if not data:
                    return
                screen.append(data)

        def typist():
            for k in keys:
                if isinstance(k, str):
                    os.write(master, k.encode())
                else:
                    time.sleep(k)

        a = q.Assistant(self.d.paths, lambda: self.d.authority(PW), cli._known, say=lambda s: screen.append(s.encode()))
        a.client = q.Client(model.port)
        t1, t2 = threading.Thread(target=drain, daemon=True), threading.Thread(target=typist, daemon=True)
        t1.start()
        with open(slave, "r", closefd=False) as tty, mock.patch.object(sys, "stdin", tty), \
                mock.patch.object(q.LiveReader, "_stdout", staticmethod(lambda s: os.write(slave, s.encode()) and None)):
            t2.start()
            run_shell(execute, input, a.say, assistant=a)
        t2.join(5)
        os.close(slave)
        time.sleep(0.05)
        os.close(master)
        self.assertFalse(any(threads), "a thread was alive while a command ran")
        return ran, b"".join(screen).decode("utf-8", "replace")

    def test_the_word_list_goes_first_and_the_model_gets_the_rest(self):
        m = Model(self, {"who has been in here": "audit"})
        ran, _ = self.shell(m, ["open calculator\r", 0.2, "who has been in here\r", 0.3, "\x04"])
        self.assertEqual(ran, [["open", "calculator"], ["audit"]])
        self.assertEqual([l for k, l in m.seen if k == "answer"], ["who has been in here"])

    def test_the_answer_is_shown_dimmed_before_enter(self):
        m = Model(self, {"who has been in here": "audit"})
        _, screen = self.shell(m, ["who has been in here", 0.6, "\r", 0.2, "\x04"])
        self.assertIn("\x1b[2m   kos audit\x1b[0m", screen)

    def test_editing_keys(self):
        m = Model(self, {"who was in": "audit"})
        ran, _ = self.shell(m, ["junk\x15whoo\x7f was\x1b[A\x1bOB in\r", 0.3, "lost\x03", "list\r", 0.1, "\x04"])
        self.assertEqual(ran, [["audit"], ["list"]])

    def test_a_command_the_parser_refuses_goes_to_the_model(self):
        self.assertIsNone(cli._known("show me what is in my documents"))
        self.assertEqual(cli._known("view a.txt"), ["view", "a.txt"])
        for line in ("help", "exit", "x = 1", ""):
            self.assertEqual(cli._known(line), [], line)

    def test_turning_it_on_needs_the_password_and_a_running_model(self):
        said = []
        a = q.Assistant(self.d.paths, lambda: self.fail("no password is asked for nothing"), cli._known, said.append)
        with mock.patch.object(a, "get_authority", lambda: None):
            a.switch(True)
        self.assertFalse(a.on)
        self.assertIn("kos model start", said[0])
        with mock.patch.object(localmodel, "running", lambda p: {"pid": 1, "port": 8088}):
            a.get_authority = lambda: self.d.authority("no", "no", "no")
            a.switch(True)
            self.assertFalse(a.on)
            with self.assertRaises(AuthorizationDenied):
                q.connect(self.d.paths, self.d.authority("no", "no", "no"))
            a.get_authority = lambda: self.d.authority(PW)
            a.switch(True)
        self.assertTrue(a.on)
        self.assertIn(("ai.command", "granted"), [(r["action"], r["outcome"]) for r in self.d.audit(5)])

    def test_a_wrong_password_does_not_end_the_shell(self):
        a = q.Assistant(self.d.paths, lambda: self.d.authority("no", "no", "no"), cli._known, lambda s: None)
        lines, ran = iter(["ai on", "list", "exit"]), []
        with mock.patch.object(localmodel, "running", lambda p: {"pid": 1, "port": 8088}):
            run_shell(lambda argv: ran.append(argv) or 0, lambda p: next(lines), lambda s: None, assistant=a)
        self.assertEqual(ran, [["list"]])

    def test_an_app_does_not_get_it_for_free(self):
        self.assertEqual(elevate.decide("ai.command", False), elevate.FREE)
        self.assertEqual(elevate.decide("ai.command", True), elevate.ASKED)


class TestShorterAnswers(unittest.TestCase):
    def test_only_the_model_kos_runs_is_held_short(self):
        url = "http://127.0.0.1:8088/v1/chat/completions"
        body = json.loads(ai.build(ai.Endpoint(url, "openai", localmodel.ALIAS), "hi", "", "")[1])
        self.assertEqual((body["max_tokens"], body["temperature"]), (ai.QUICK_TOKENS, 0))
        for ep in (ai.Endpoint(url, "openai", "mine"), ai.Endpoint("https://x.example/v1", "openai", localmodel.ALIAS, "k")):
            self.assertNotIn("max_tokens", json.loads(ai.build(ep, "hi", "", "")[1]))

    def test_an_answer_that_ran_out_says_so(self):
        raw = json.dumps({"choices": [{"message": {"content": "one two"}, "finish_reason": "length"}]}).encode()
        self.assertEqual(ai.parse("openai", raw), ["one two", "[answer cut short]"])


if __name__ == "__main__":
    unittest.main()
