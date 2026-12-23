"""Shortcut profiles (kos/shortcuts.py): the keys people know from another system.
Run with: python3 -m unittest tests.test_shortcuts

What is checked: chords are written one way by the keyboard and by the profiles; only the desktop's own moves
can be bound; reserved keys can never be; the owner's choice is a password action and only a known name is
ever stored or loaded; a chord a profile takes never reaches the app; the desktop makes the moves."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import shortcuts  # noqa: E402
from kos.auth import AuthorizationDenied  # noqa: E402
from kos.desktop import Desktop  # noqa: E402
from kos.devices import INPUT_EVENT, EvdevTranslator  # noqa: E402
from kos.guard import Guard  # noqa: E402
from kos.kapp import KAppError  # noqa: E402
from test_kos import EXAMPLE, DesktopSessionEnv  # noqa: E402
from test_linkdev import Device  # noqa: E402

EV_KEY = 1
CODES = {"ctrl": 29, "shift": 42, "alt": 56, "super": 125, "escape": 1, "tab": 15, "e": 18, "t": 20, "s": 31,
         "c": 46, "q": 16, "v": 47, "space": 57, "period": 52, "slash": 53, "f2": 60, "f5": 63, "print": 99, "x": 45, "a": 30}


def raw(code, value):
    return INPUT_EVENT.pack(0, 0, EV_KEY, code, value)


def press(*names):
    """Hold the modifiers, tap the last key, let go: what a person does."""
    *mods, key = names
    seq = b"".join(raw(CODES[m], 1) for m in mods) + raw(CODES[key], 1) + raw(CODES[key], 0)
    return seq + b"".join(raw(CODES[m], 0) for m in reversed(mods))


class TestChordNames(unittest.TestCase):
    def test_written_like_the_reference_and_sent_by_the_keyboard_agree(self):
        cases = {"Win + E": ("super", "e"), "Ctrl + Shift + Esc": ("ctrl", "shift", "escape"),
                 "Alt + Tab": ("alt", "tab"), "Ctrl + Alt + T": ("ctrl", "alt", "t"),
                 "Cmd + Space": ("super", "space"), "Win + Shift + S": ("shift", "super", "s"),
                 "Cmd + Option + Esc": ("alt", "super", "escape"), "Alt + F2": ("alt", "f2"),
                 "Cmd + Shift + .": ("shift", "super", "period"), "Ctrl + Alt + ?": ("ctrl", "alt", "shift", "slash"),
                 "Search + Esc": ("super", "escape"), "Ctrl + Shift + F5": ("ctrl", "shift", "f5")}
        for written, keys in cases.items():
            out = EvdevTranslator(80, 24).feed(press(*keys))
            self.assertEqual(out, [{"type": "key", "key": shortcuts.chord(written)}], written)

    def test_every_chord_the_keyboard_sends_passes_the_input_guard(self):
        g = Guard()
        for p in shortcuts.PROFILES.values():
            for written, _ in p.keys:
                c = shortcuts.chord(written)
                self.assertEqual(g.input_event({"type": "key", "key": c}, 80, 24), {"type": "key", "key": c}, c)

    def test_ctrl_c_is_never_the_interrupt_and_ctrl_q_is(self):
        for keys, want in ((("ctrl", "c"), "ctrl-c"), (("ctrl", "shift", "c"), "ctrl-shift-c"), (("ctrl", "alt", "c"), "ctrl-c"),
                           (("ctrl", "super", "c"), "ctrl-c"), (("ctrl", "v"), "ctrl-v"), (("super", "c"), "super-c")):
            self.assertEqual(EvdevTranslator(80, 24).feed(press(*keys)), [{"type": "key", "key": want}], keys)
        self.assertEqual(EvdevTranslator(80, 24).feed(press("ctrl", "q")), [{"type": "interrupt"}])

    def test_keys_without_alt_or_super_are_as_before(self):
        t = EvdevTranslator(80, 24)
        self.assertEqual(t.feed(press("ctrl", "x")), [{"type": "key", "key": "ctrl-x"}])
        self.assertEqual(t.feed(press("shift", "a")), [{"type": "key", "key": "A"}])
        self.assertEqual(t.feed(press("escape")), [{"type": "key", "key": "escape"}])

    def test_the_windows_key_alone_is_still_search(self):
        self.assertEqual(EvdevTranslator(80, 24).feed(raw(125, 1) + raw(125, 0)), [{"type": "search"}])

    def test_nonsense_is_refused(self):
        for bad in ("", "Win +", "Hyper + E", "Ctrl + ", "Ctrl + Banana", "+"):
            with self.assertRaises(shortcuts.ShortcutError, msg=bad):
                shortcuts.chord(bad)


class TestProfiles(unittest.TestCase):
    def test_all_six_systems_and_the_default_are_there(self):
        self.assertEqual(set(shortcuts.PROFILES), {"kos", "windows", "debian", "macos", "chromeos", "android", "ios"})
        for alias, name in (("Ubuntu", "debian"), ("mac", "macos"), ("iphone", "ios"), ("win11", "windows")):
            self.assertEqual(shortcuts.profile(alias).name, name)
        with self.assertRaises(shortcuts.ShortcutError):
            shortcuts.profile("beos")

    def test_every_binding_is_a_known_action_and_every_move_is_one_the_desktop_makes(self):
        for p in shortcuts.PROFILES.values():
            for _, act in p.keys + p.gestures:
                self.assertIn(act, shortcuts.ACTIONS)
            for c, (kind, arg) in shortcuts.desktop_moves(p).items():
                self.assertIn(kind, ("search", "library", "home", "back", "open"))
                if kind == "open":
                    self.assertTrue((ROOT / "apps" / arg).is_dir(), f"{p.name}: {c} opens a missing app {arg}")

    def test_an_action_kos_does_not_have_is_never_bound_and_says_why(self):
        for a in shortcuts.ACTIONS.values():
            self.assertTrue(bool(a.move) != bool(a.missing), a.id)
        b = shortcuts.bindings(shortcuts.PROFILES["windows"])
        self.assertNotIn("super-l", b)          # lock: not in KOS, so Win+L still reaches the app
        self.assertNotIn("shift-super-s", b)    # screenshot
        self.assertEqual(b["super-e"], "files")
        text = "\n".join(shortcuts.describe(shortcuts.PROFILES["windows"]))
        self.assertIn("not in KOS yet", text)
        self.assertIn("Ctrl+C copies", text)

    def test_no_profile_binds_a_reserved_key(self):
        for p in shortcuts.PROFILES.values():
            self.assertFalse(set(shortcuts.bindings(p)) & shortcuts.RESERVED, p.name)
        for key in ("Ctrl + C", "Ctrl + V", "Ctrl + Q"):
            with self.assertRaises(shortcuts.ShortcutError):
                shortcuts.bindings(shortcuts.Profile("bad", "bad", ((key, "home"),)))

    def test_touch_profiles_name_a_key_for_each_gesture_kos_can_do(self):
        for name in ("android", "ios"):
            p = shortcuts.PROFILES[name]
            keyed = {a for _, a in p.keys}
            for g, act in p.gestures:
                if shortcuts.ACTIONS[act].move:
                    self.assertIn(act, keyed, f"{name}: {g}")


class TestChoice(unittest.TestCase):
    def setUp(self):
        self.dev = Device(self, "pc", "correct horse battery")

    def test_default_is_kos_and_choosing_needs_the_password(self):
        self.assertEqual(shortcuts.current(self.dev.paths).name, "kos")
        with self.assertRaises(AuthorizationDenied):
            shortcuts.choose(self.dev.paths, self.dev.authority("wrong", "wrong", "wrong"), "windows")
        self.assertEqual(shortcuts.current(self.dev.paths).name, "kos")
        shortcuts.choose(self.dev.paths, self.dev.authority(self.dev.pw), "Ubuntu")
        self.assertEqual(shortcuts.current(self.dev.paths).name, "debian")
        self.assertEqual(json.loads(self.dev.paths.state.joinpath("shortcuts.json").read_text()), {"profile": "debian"})

    def test_an_unknown_name_is_refused_before_the_password(self):
        with self.assertRaises(shortcuts.ShortcutError):
            shortcuts.choose(self.dev.paths, self.dev.authority(), "custom")

    def test_a_hand_edited_file_can_not_add_bindings(self):
        f = self.dev.paths.state.joinpath("shortcuts.json")
        f.parent.mkdir(parents=True, exist_ok=True)
        for bad in (b'{"profile": "evil"}', b'{"profile": "kos", "keys": {"ctrl-c": "home"}}', b"[]", b"{", b"\xff"):
            f.write_bytes(bad)
            with self.assertRaises(shortcuts.ShortcutError, msg=bad):
                shortcuts.current(self.dev.paths)


class TestSessionTakesTheChord(DesktopSessionEnv):
    def routed(self, **kw):
        s = self.start(EXAMPLE, "hello", "cmd", **kw)
        self.addCleanup(lambda: (s.proc.kill(), s.proc.wait()))
        return s

    def test_a_bound_chord_moves_and_an_unbound_one_reaches_the_app(self):
        s = self.routed(shortcuts={"super-e": ("open", "files")})
        sent = []
        s._send = sent.append
        s.route({"type": "key", "key": "super-e"})
        self.assertIsNone(s.switch)                      # keyboard not booted: nothing
        s.booted.add("keyboard")
        s.route({"type": "key", "key": "super-l"})
        self.assertEqual(sent[-1], {"cmd": "key", "key": "super-l"})
        self.assertIsNone(s.switch)
        s.route({"type": "key", "key": "super-e"})
        self.assertEqual(s.switch, ("open", "files"))
        self.assertNotIn({"cmd": "key", "key": "super-e"}, sent)


class TestDesktopMoves(unittest.TestCase):
    def run_desktop(self, script, **kw):
        calls = []

        def attach(target, ctx):
            calls.append((target, dict(ctx)))
            return script.pop(0)
        Desktop("desktop-1", "library-2", attach, search="search-3", **kw).run()
        return calls

    def test_the_session_gets_instance_switches_for_the_popups(self):
        moves = shortcuts.desktop_moves(shortcuts.PROFILES["windows"])
        calls = self.run_desktop([{"exit_code": 0}], shortcuts=moves)
        got = calls[0][1]["shortcuts"]
        self.assertEqual(got["super-r"], ("instance", "search-3"))
        self.assertEqual(got["super-x"], ("instance", "library-2"))
        self.assertNotIn("super-d", got)                 # already home
        self.assertNotIn("super-e", got)                 # no way to open apps given: the key goes to the app

    def test_open_back_and_home(self):
        opened = []

        def open_app(name):
            opened.append(name)
            if name == "missing":
                raise KAppError("not installed")
            return "files-9"
        moves = {"super-e": ("open", "files"), "alt-tab": ("back", ""), "super-d": ("home", ""),
                 "super-m": ("open", "missing")}
        calls = self.run_desktop([{"switch": ("open", "files")},        # home -> files
                                  {"switch": ("back", "")},             # files -> home
                                  {"switch": ("back", "")},             # home -> files
                                  {"switch": ("open", "missing")},      # stays in files
                                  {"switch": ("home", "")},             # files -> home
                                  {"exit_code": 0}], shortcuts=moves, open_app=open_app)
        self.assertEqual([c[0] for c in calls], ["desktop-1", "files-9", "desktop-1", "files-9", "files-9", "desktop-1"])
        self.assertEqual(opened, ["files", "missing"])


if __name__ == "__main__":
    unittest.main()
