"""Keyboard layouts and typing settings (kos/keylayout.py), and the Keyboard app (store/apps/keyboard).
Run with: python3 -m unittest tests.test_keyboard

What is checked: every layout is complete and can be drawn; the real-key translator reads it, dead keys, AltGr
and Caps Lock included; a layout never changes what a password prompt takes, and never moves Ctrl-Q out of
reach; an app never sees the password reading of a key; changing takes the password and only known names are
stored or believed; the app draws, types and saves, by key and by click."""

import json
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import font, keylayout, servicespec  # noqa: E402
from kos.devices import _US, INPUT_EVENT, EvdevTranslator  # noqa: E402
from kos.guard import Guard  # noqa: E402
from kos.keylayout import LAYOUTS, KeyboardError, Settings  # noqa: E402
from kos.protocol import validate_app_message  # noqa: E402
from kos.services import ServiceHost  # noqa: E402
from test_apps_folder import APPS, load  # noqa: E402
from test_kos import ENTER, PW, DesktopSessionEnv, _keys  # noqa: E402
from test_linkdev import Device  # noqa: E402

SHIFT, CTRL, ALT, ALTGR, CAPS, SPACE, BACKSPACE = 42, 29, 56, 100, 58, 57, 14


def raw(code, value):
    return INPUT_EVENT.pack(0, 0, 1, code, value)


def tap(*codes):
    *mods, key = codes
    return b"".join(raw(m, 1) for m in mods) + raw(key, 1) + raw(key, 0) + b"".join(raw(m, 0) for m in mods)


def reader(layout="us", **kw):
    return EvdevTranslator(80, 24, Settings(layout, **kw))


def typed(events):
    """What an app gets: the key events the guard lets through."""
    g = Guard()
    return [e["key"] for e in (g.input_event(e, 80, 24) for e in events) if e]


def secret(events):
    """What a password prompt takes (session.SessionPrompter.password), as text."""
    keys = [e.get("plain", e.get("key", "")) for e in events if e["type"] in ("key", "dead")]
    return "".join(k for k in keys if len(k) == 1)


class TestLayouts(unittest.TestCase):
    def test_every_layout_is_complete_and_the_os_can_draw_it(self):
        for lay in LAYOUTS.values():
            for level in filter(None, (lay.plain, lay.shift, lay.altgr)):
                self.assertEqual([len(r) for r in level], [len(r) for r in keylayout.ROWS], lay.name)
                for ch in "".join(level):
                    self.assertIsNot(font.glyph(keylayout.ACCENTS.get(ch, ch)), font._UNKNOWN, (lay.name, ch))
            everything = "".join(lay.plain + lay.shift + lay.altgr)
            for ch in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@.-_/:":
                self.assertIn(ch, everything, lay.name)

    def test_the_service_offers_exactly_these(self):
        self.assertEqual(servicespec.KEYBOARD_LAYOUTS, tuple(LAYOUTS))
        self.assertEqual(servicespec.KEYBOARD_REPEATS, keylayout.REPEATS)
        self.assertEqual(servicespec.KEYBOARD_CAPS, keylayout.CAPS)

    def test_us_types_what_it_always_did(self):
        for code in _US:
            for mods in ((), (SHIFT,), (CTRL,), (ALT,), (ALTGR,), (CTRL, SHIFT), (125,)):
                self.assertEqual(reader().feed(tap(*mods, code)), EvdevTranslator(80, 24).feed(tap(*mods, code)))


class TestTranslating(unittest.TestCase):
    def test_letters_move_with_the_layout(self):
        self.assertEqual(typed(reader("german").feed(tap(21) + tap(44) + tap(SHIFT, 26))), ["z", "y", "Ü"])
        self.assertEqual(typed(reader("french").feed(tap(16) + tap(3) + tap(SHIFT, 3))), ["a", "é", "2"])
        self.assertEqual(typed(reader("dvorak").feed(tap(31) + tap(32))), ["o", "e"])

    def test_altgr_is_a_third_level_only_where_the_layout_has_one(self):
        self.assertEqual(typed(reader("german").feed(tap(ALTGR, 16) + tap(ALTGR, 18))), ["@", "€"])
        self.assertEqual(typed(reader("us").feed(tap(ALTGR, 16))), ["alt-q"])
        self.assertEqual(typed(reader("german").feed(tap(ALT, 16))), ["alt-q"])      # the left Alt is always Alt

    def test_dead_keys_wait_for_their_letter(self):
        f = reader("french")
        self.assertEqual(typed(f.feed(tap(26))), [])
        self.assertEqual(typed(f.feed(tap(18))), ["ê"])
        self.assertEqual(typed(f.feed(tap(26) + tap(SPACE))), ["^"])
        self.assertEqual(typed(f.feed(tap(26) + tap(26))), ["^"])
        self.assertEqual(typed(f.feed(tap(26) + tap(45))), ["^", "x"])                 # no such letter: both
        self.assertEqual(typed(f.feed(tap(26) + tap(BACKSPACE) + tap(18))), ["e"])     # taken back
        self.assertEqual(typed(f.feed(tap(26) + tap(28))), ["^", "enter"])
        self.assertEqual(typed(reader("us-intl").feed(tap(40) + tap(20))), ["'", "t"])
        self.assertEqual(typed(reader("spanish").feed(tap(40) + tap(SHIFT, 30))), ["Á"])

    def test_caps_lock(self):
        t = reader()
        self.assertEqual(typed(t.feed(tap(CAPS) + tap(30) + tap(2) + tap(SHIFT, 30) + tap(CAPS) + tap(30))),
                         ["A", "1", "a", "a"])
        self.assertEqual(typed(reader("french").feed(tap(CAPS) + tap(3) + tap(SHIFT, 3))), ["É", "2"])
        self.assertEqual(typed(reader(caps="ctrl").feed(tap(CAPS, 45))), ["ctrl-x"])
        self.assertEqual(typed(reader(caps="escape").feed(tap(CAPS))), ["escape"])
        self.assertEqual(typed(reader(caps="off").feed(tap(CAPS) + tap(30))), ["a"])

    def test_repeat_can_be_switched_off(self):
        held = raw(30, 1) + raw(30, 2) * 3 + raw(30, 0)
        self.assertEqual(typed(reader().feed(held)), ["a"] * 4)
        self.assertEqual(typed(reader(repeat="off").feed(held)), ["a"])

    def test_ctrl_q_leaves_and_ctrl_c_copies_with_the_keys_that_type_q_and_c_in_every_layout(self):
        for lay in LAYOUTS.values():
            q, c = (next(k for row in keylayout.ROWS for k in row if lay.levels(k)[0] == ch) for ch in "qc")
            self.assertEqual(reader(lay.name).feed(tap(CTRL, q)), [{"type": "interrupt"}], lay.name)
            for mods, key in (((CTRL,), "ctrl-c"), ((CTRL, SHIFT), "ctrl-shift-c"), ((CTRL, ALT), "ctrl-c"), ((CTRL, 125), "ctrl-c")):
                self.assertEqual(typed(reader(lay.name).feed(tap(*mods, c))), [key], (lay.name, mods))

    def test_everything_a_layout_can_send_is_one_the_guard_knows(self):
        g = Guard()
        for lay in LAYOUTS.values():
            for code in [c for row in keylayout.ROWS for c in row] + [SPACE, 28, 1, 103]:
                for mods in ((), (SHIFT,), (ALTGR,), (ALTGR, SHIFT), (CTRL,), (ALT,), (125,), (CTRL, SHIFT)):
                    for ev in reader(lay.name).feed(tap(*mods, code)):
                        g.input_event(ev, 80, 24)
        self.assertNotIn("refused", g.stats[("input", "event-shape")])


class TestPasswords(unittest.TestCase):
    def test_the_same_fingers_type_the_same_password_in_every_layout(self):
        press = b"".join(tap(c) + tap(SHIFT, c) for c in _US)
        want = secret(EvdevTranslator(80, 24).feed(press))
        self.assertEqual(len(want), 2 * len(_US))
        for name in LAYOUTS:
            self.assertEqual(secret(reader(name).feed(press)), want, name)
            self.assertEqual(secret(reader(name).feed(tap(CAPS) + press)), want, f"{name}, Caps Lock on")

    def test_taking_back_an_accent_is_a_backspace_in_the_prompt(self):
        evs = reader("french").feed(tap(26) + tap(BACKSPACE))
        self.assertEqual([e["plain"] for e in evs], ["[", "backspace"])

    def test_an_app_never_gets_the_password_reading(self):
        for ev in reader("french").feed(tap(16) + tap(26) + tap(18)):
            out = Guard().input_event(ev, 80, 24)
            self.assertTrue(out is None or set(out) == {"type", "key"}, out)


class TestChoice(unittest.TestCase):
    def setUp(self):
        self.d = Device(self, "a", PW)

    def call(self, name, args, *answers, groups=("keyboard",)):
        return ServiceHost(self.d.paths, "keyboard", frozenset(groups)).call(
            {"cmd": "service", "id": 1, "name": name, "args": args}, self.d.authority(*answers))

    def test_showing_asks_nothing_and_changing_asks_for_the_password(self):
        want = {"layout": "german", "repeat": "fast", "caps": "ctrl"}
        self.assertEqual(self.call("keyboard.show", {})["data"]["layout"], "us")
        self.assertFalse(self.call("keyboard.change", want, "wrong", "wrong", "wrong")["ok"])
        self.assertEqual(keylayout.current(self.d.paths), Settings())
        r = self.call("keyboard.change", want, PW)
        self.assertEqual((r["ok"], r["data"]), (True, want))
        self.assertEqual(keylayout.current(self.d.paths), Settings("german", "fast", "ctrl"))

    def test_an_app_without_the_permission_or_with_a_made_up_name_is_refused(self):
        good = {"layout": "german", "repeat": "fast", "caps": "ctrl"}
        self.assertFalse(self.call("keyboard.change", good, PW, groups=("audit",))["ok"])
        for bad in ({"layout": "../x"}, {"layout": 7}, {"repeat": "faster"}, {"caps": None}, {"extra": "x"}):
            self.assertFalse(self.call("keyboard.change", {**good, **bad}, PW)["ok"], bad)
        self.assertEqual(keylayout.current(self.d.paths), Settings())

    def test_a_broken_file_is_refused_and_the_app_is_told(self):
        f = self.d.paths.state / "keyboard.json"
        for bad in ("", "[]", '{"layout":"german"}', '{"layout":"klingon","repeat":"fast","caps":"off"}',
                    '{"layout":["us"],"repeat":"fast","caps":"off"}'):
            f.write_text(bad)
            with self.assertRaises(KeyboardError, msg=bad):
                keylayout.current(self.d.paths)
            r = self.call("keyboard.show", {})
            self.assertEqual((r["ok"], r["data"]["layout"]), (True, "us"))
            self.assertTrue(r["data"]["problem"])


class TestAppLogic(unittest.TestCase):
    def setUp(self):
        self.m = load("store/apps/keyboard/app.py", "keyboard_app")
        self.kb = self.m.Keyboard()
        self.kb.load({**Settings().as_dict(), "problem": "", "layouts": keylayout.describe(),
                      "accents": keylayout.ACCENTS})
        self.kb.fields = {"backend": "evdev"}

    def test_the_app_and_the_os_agree_on_where_the_keys_are(self):
        self.assertEqual(self.m.ROWS, keylayout.ROWS)
        self.assertEqual(tuple(n for n, _ in self.m.CHOICES["repeat"]), keylayout.REPEATS)
        self.assertEqual(tuple(n for n, _ in self.m.CHOICES["caps"]), keylayout.CAPS)

    def test_clicking_types_what_the_real_key_would(self):
        for lay in LAYOUTS.values():
            self.kb.want["layout"] = lay.name
            for code in (c for row in keylayout.ROWS for c in row):
                for shift, caps, altgr in ((0, 0, 0), (1, 0, 0), (0, 1, 0), (1, 1, 0), (0, 0, 1), (1, 0, 1)):
                    if altgr and not lay.altgr:
                        continue
                    k = self.kb
                    k.text = k.accent = ""
                    k.shift, k.caps, k.altgr = bool(shift), bool(caps), bool(altgr)
                    k.click_key(code)
                    self.assertEqual(k.text + k.accent, lay.char(code, bool(shift), bool(caps), bool(altgr)),
                                     (lay.name, code, shift, caps, altgr))

    def test_an_accent_and_a_letter_make_one(self):
        self.kb.want["layout"] = "french"
        self.kb.click_key(26)
        self.kb.click_key(18)
        self.kb.click_key(26)
        self.kb.click_key(45)
        self.assertEqual(self.kb.text, "ê^x")

    def test_a_pressed_key_lights_the_key_it_is_on_in_the_layout_in_force(self):
        self.kb.want["layout"] = "german"                   # looking at German, still typing on US
        self.kb.typed("z")
        self.assertEqual(self.kb.lit, 44)
        self.kb.saved["layout"] = "german"
        self.kb.typed("z")
        self.assertEqual(self.kb.lit, 21)

    def test_every_size_of_screen_can_be_drawn_and_every_box_clicked(self):
        for lay in LAYOUTS:
            self.kb.want["layout"] = lay
            for w, h in ((40, 24), (80, 44), (480, 264), (640, 480), (1920, 1080)):
                canvas, boxes, _ = self.m.draw_graphical(self.kb, w, h)
                validate_app_message({"cmd": "frame", "ops": canvas.ops}, "graphical")
            for cols, rows in ((20, 5), (80, 22), (200, 60)):
                lines, boxes = self.m.draw_text(self.kb, cols, rows)
                self.assertLessEqual(len(lines), rows)
                self.assertLessEqual(max(map(len, lines)), cols)
                for x, y, bw, bh, kind, what in boxes:
                    self.assertEqual(self.m.hit(boxes, x + bw - 1, y + bh - 1), (kind, what))
        self.assertEqual(self.m.hit(boxes, 0, 59), (None, None))


class TestAppInItsSandbox(DesktopSessionEnv):
    def test_choose_a_layout_save_it_with_the_password_and_the_keyboard_follows(self):
        s = self.start(APPS / "keyboard", "keyboard", status_ok=True,
                       services=ServiceHost(self.paths, "keyboard", frozenset({"keyboard"})))
        told = []
        self.devices.set_keyboard = told.append
        self.boot_both()
        self.when_modal("keyboard layout", [*_keys(PW), ENTER], timeout=30)
        threading.Timer(3.0, lambda: self.devices.push({"type": "key", "key": "é", "plain": "SECRET"},
                                                       *({"type": "key", "key": "right"},) * 3, ENTER)).start()
        threading.Timer(7.0, lambda: self.devices.push({"type": "interrupt"})).start()
        s.run(first_frame_timeout=1.0)
        out = self.output()
        self.assertIn("German (QWERTZ)", out)
        self.assertIn("Try it: é", out)
        self.assertIn("Saved. It works in every app now.", out)
        self.assertNotIn("SECRET", out)
        self.assertEqual(json.loads((self.paths.state / "keyboard.json").read_text())["layout"], "german")
        self.assertEqual(told, [Settings("german", "normal", "lock")])

    def test_a_password_prompt_reads_us_keys_whatever_the_layout(self):
        s = self.start(APPS / "keyboard", "keyboard", status_ok=True)
        yes = {"type": "key", "key": "y", "plain": "z"}       # the key marked Y on a German keyboard
        pw = [{"type": "key", "key": "§", "plain": c} for c in PW[:-1]] + [{"type": "dead", "plain": PW[-1]}]
        self.devices.push(yes, *pw, ENTER, yes, *pw, ENTER)
        threading.Timer(2.5, lambda: self.devices.push({"type": "interrupt"})).start()
        s.run(first_frame_timeout=1.0)
        self.assertEqual(self.outcome["booted"], ["keyboard", "mouse"])


if __name__ == "__main__":
    unittest.main()
