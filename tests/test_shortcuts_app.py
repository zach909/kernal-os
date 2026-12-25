"""The Shortcuts app, its scripts, and the owner's own keys (kos/shortcuts.py, the shortcuts.* services, apps/shortcuts).
Run with: python3 -m unittest tests.test_shortcuts_app

What is checked: a key of the owner's can only make a move the desktop already has, open an app, or be off; it can
never be Ctrl-C, Ctrl-V, Ctrl-Q, the bare Windows key or ordinary typing; every key that is accepted is one the keyboard really sends;
reading and changing need the password; the file is sealed and a damaged one costs the keys, never the desktop; the
running desktop gets a change at once; and the app does all of it by scripted keys against the real services."""

import contextlib
import io
import itertools
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import cli, crypto, routine, servicespec, shortcuts  # noqa: E402
from kos.auth import AuthorizationDenied  # noqa: E402
from kos.autonomy import RedeemedGrant  # noqa: E402
from kos.desktop import Desktop  # noqa: E402
from kos.devices import _NAMED, _US, EvdevTranslator  # noqa: E402
from kos.guard import Guard  # noqa: E402
from kos.kapp import pack  # noqa: E402
from kos.office.ui import FakeHost, run  # noqa: E402
from kos.office.pack_system import make_shortcuts  # noqa: E402
from kos.protocol import validate_app_message  # noqa: E402
from kos.services import ServiceHost  # noqa: E402
from kos.store import AppStore  # noqa: E402
from test_linkdev import Device  # noqa: E402
from test_shortcuts import raw  # noqa: E402

PW = "correct horse battery"
MODS = {"ctrl": 29, "alt": 56, "shift": 42, "super": 125}


class Env(unittest.TestCase):
    def setUp(self):
        self.dev = Device(self, "pc", PW)
        self.paths = self.dev.paths
        self.addCleanup(shortcuts.on_change, None)

    def auth(self, *answers):
        return self.dev.authority(*(answers or (PW,)))

    def own(self):
        with self.auth().authorize("shortcuts.read") as g:
            return shortcuts.load_own(self.paths, g)

    def boot(self):
        with self.auth().authorize("device.desktop") as g:
            return shortcuts.boot_moves(self.paths, g)


class TestWhatAKeyMayBe(unittest.TestCase):
    def test_written_and_as_the_keyboard_sends_it_are_the_same_key(self):
        for a, b, want in (("Win + B", "super-b", "super-b"), ("ctrl+alt+N", "ctrl-alt-n", "ctrl-alt-n"),
                           ("Ctrl + -", "ctrl--", "ctrl-minus"), ("Ctrl + /", "ctrl-/", "ctrl-slash"), ("F5", "f5", "f5"),
                           ("Shift + Cmd + 3", "shift-super-3", "shift-super-3")):
            self.assertEqual((shortcuts.own_chord(a), shortcuts.own_chord(b)), (want, want))

    def test_the_os_keys_and_ordinary_typing_are_refused(self):
        for bad in ("Ctrl + C", "Ctrl + V", "Ctrl + Q", "Ctrl + Shift + V", "ctrl-c", "Ctrl + Shift + C", "Ctrl + Alt + C", "Win + Ctrl + C", "Win", "Ctrl", "a", "Enter",
                    "Esc", "Tab", "Shift + A", "Shift + Tab", "Ctrl + Tab", "Ctrl + Up", "", "+", "Win + ", "Win + Banana",
                    "Ctrl + Alt + Shift + Win + Backspace", "Win + \x1b", "Win + e\n+ x"):
            with self.assertRaises(shortcuts.ShortcutError, msg=repr(bad)):
                shortcuts.own_chord(bad)

    def test_every_key_the_keyboard_can_send_works_if_it_is_accepted(self):
        """For every combination of modifiers and key: bound under the name it is accepted as, the desktop's table
        has exactly the name the keyboard sends, and the input guard lets it by."""
        guard, checked = Guard(), 0
        names = {**{c: n for c, n in _NAMED.items()}, **{c: pair[0] for c, pair in _US.items()}}
        for n in range(5):
            for mods in itertools.combinations(MODS, n):
                for code, name in names.items():
                    try:
                        c = shortcuts.own_chord(" + ".join([*mods, {" ": "space"}.get(name, name)]))
                    except shortcuts.ShortcutError:
                        continue
                    seq = b"".join(raw(MODS[m], 1) for m in mods) + raw(code, 1)
                    ev = EvdevTranslator(80, 24).feed(seq)[-1]
                    self.assertIsNotNone(guard.input_event(ev, 80, 24), ev)
                    self.assertIn(ev["key"], shortcuts.desktop_moves(shortcuts.PROFILES["kos"], {c: "home"}), ev)
                    checked += 1
        self.assertGreater(checked, 500)

    def test_a_key_can_only_do_what_the_desktop_can(self):
        for ok in ("files", "home", "off", "open:calculator"):
            self.assertEqual(shortcuts.check_does(ok), ok)
        for bad in ("lock", "screenshot", "rm -rf /", "open:", "open:../x", "open:A", "open:a b", "open:a\n", "", None, 3, ["home"]):
            with self.assertRaises(shortcuts.ShortcutError, msg=repr(bad)):
                shortcuts.check_does(bad)


class TestOwnKeys(Env):
    def test_changing_needs_the_password_and_the_prompt_says_what_for(self):
        with self.assertRaises(AuthorizationDenied):
            shortcuts.set_own(self.paths, self.auth("wrong", "wrong", "wrong"), "Win + B", "files")
        self.assertFalse(shortcuts.own_file(self.paths).exists())
        shortcuts.set_own(self.paths, self.auth(), "Win + B", "files")
        self.assertEqual(self.own(), {"super-b": "files"})
        line = [e for e in self.dev.audit() if e["action"] == "shortcuts.change"][-1]
        self.assertEqual(line["target"], "Win + B: Open Files")
        with self.assertRaises(AuthorizationDenied):
            shortcuts.clear_own(self.paths, self.auth("wrong", "wrong", "wrong"))
        self.assertEqual(self.own(), {"super-b": "files"})

    def test_a_bad_key_or_job_is_refused_before_the_password(self):
        for key, does in (("Ctrl + C", "home"), ("Win + B", "lock"), ("a", "home")):
            with self.assertRaises(shortcuts.ShortcutError):
                shortcuts.set_own(self.paths, self.dev.authority(), key, does)      # no answer to give: never asked

    def test_an_app_that_is_not_installed_is_only_named_after_the_password(self):
        with self.assertRaises(AuthorizationDenied):
            shortcuts.set_own(self.paths, self.auth("wrong", "wrong", "wrong"), "Win + B", "open:nope", lambda: self.fail("read"))
        with self.assertRaisesRegex(shortcuts.ShortcutError, "installed"):
            shortcuts.set_own(self.paths, self.auth(), "Win + B", "open:nope", lambda: ["calculator"])
        self.assertEqual(self.own(), {})

    def test_a_key_chosen_before_the_os_took_it_costs_only_that_key(self):
        shortcuts.set_own(self.paths, self.auth(), "Win + B", "files")
        with self.auth().authorize("shortcuts.change") as g:
            shortcuts._save_own(self.paths, g, {"super-b": "files", "ctrl-q": "home", "ctrl-v": "search"})
        self.assertEqual(self.own(), {"super-b": "files"})

    def test_own_keys_go_on_top_of_any_profile_and_come_off_again(self):
        shortcuts.choose(self.paths, self.auth(), "windows")
        shortcuts.set_own(self.paths, self.auth(), "Win + E", "open:calculator")
        shortcuts.set_own(self.paths, self.auth(), "Win + D", "off")
        moves, problem = self.boot()
        self.assertEqual((moves["super-e"], problem), (("open", "calculator"), ""))
        self.assertNotIn("super-d", moves)
        self.assertEqual(moves["super-i"], ("open", "device-settings"))
        shortcuts.clear_own(self.paths, self.auth(), "Win + E")
        self.assertEqual(self.boot()[0]["super-e"], ("open", "files"))
        with self.assertRaises(shortcuts.ShortcutError):
            shortcuts.clear_own(self.paths, self.auth(), "Win + E")
        shortcuts.clear_own(self.paths, self.auth())
        self.assertEqual(self.boot()[0], shortcuts.desktop_moves(shortcuts.PROFILES["windows"]))
        self.assertFalse(shortcuts.own_file(self.paths).exists())

    def test_the_number_of_keys_is_limited(self):
        full = {f"alt-{m}super-{k}": "home" for m in ("", "shift-") for k in "abcdefghijklmnopqrstuvwxyz0123456789"}
        full.update({f"ctrl-alt-{k}": "home" for k in "abdefghijklmnopqrstuvwxyz012"})
        self.assertEqual(len(full), shortcuts.MAX_OWN)
        with self.auth().authorize("shortcuts.change") as g:
            shortcuts._save_own(self.paths, g, full)
        with self.assertRaises(shortcuts.ShortcutError):
            shortcuts.set_own(self.paths, self.auth(), "Win + F1", "home")
        shortcuts.set_own(self.paths, self.auth(), "Alt + Win + A", "files")          # one that is there may change

    def test_the_file_is_sealed_and_a_changed_one_opens_nothing(self):
        shortcuts.set_own(self.paths, self.auth(), "Win + B", "open:calculator")
        f = shortcuts.own_file(self.paths)
        good = f.read_bytes()
        self.assertNotIn(b"calculator", good)
        flipped = bytearray(good)
        flipped[-3] ^= 1
        with self.auth().authorize("shortcuts.read") as g:
            dek = crypto.dek_for(self.paths, g)
            other = crypto.seal(dek, "routines", b'{"format": 1, "keys": {}}')
            evil = [crypto.seal(dek, shortcuts.PURPOSE, d) for d in (
                b'{"format": 1, "keys": {"ctrl-c": "home"}}', b'{"format": 1, "keys": {"a": "home"}}',
                b'{"format": 1, "keys": {"super-b": "lock"}}', b'{"format": 2, "keys": {}}', b'{"format": 1}', b"[]",
                b'{"format": 1, "keys": ["super-b"]}', b"\xff")]
        for bad in (bytes(flipped), good[:-1], b"", b"{}", other, *evil):
            f.write_bytes(bad)
            with self.assertRaises(crypto.CryptoError) as e:
                self.own()
            self.assertEqual(str(e.exception), "cannot decrypt")
            moves, problem = self.boot()                                  # the desktop still starts, with the profile
            self.assertEqual(moves, shortcuts.desktop_moves(shortcuts.PROFILES["kos"]))
            self.assertIn("not loaded", problem)
            with self.assertRaises(crypto.CryptoError):                   # and a change does not write over it
                shortcuts.set_own(self.paths, self.auth(), "Win + B", "home")
            self.assertEqual(f.read_bytes(), bad)
        shortcuts.clear_own(self.paths, self.auth())                      # the way out
        self.assertEqual(self.own(), {})

    def test_another_password_can_not_open_it(self):
        shortcuts.set_own(self.paths, self.auth(), "Win + B", "files")
        other = Device(self, "other", "another password")
        shortcuts.set_own(other.paths, other.authority("another password"), "Win + X", "files")
        shortcuts.own_file(self.paths).write_bytes(shortcuts.own_file(other.paths).read_bytes())
        with self.assertRaises(crypto.CryptoError):
            self.own()

    def test_a_token_opens_the_desktop_with_the_profile_only(self):
        self.assertEqual(shortcuts.boot_moves(self.paths, RedeemedGrant("device.desktop", ""))[1], "")
        shortcuts.set_own(self.paths, self.auth(), "Win + B", "files")
        moves, problem = shortcuts.boot_moves(self.paths, RedeemedGrant("device.desktop", ""))
        self.assertNotIn("super-b", moves)
        self.assertIn("not loaded", problem)

    def test_a_lost_keyring_is_not_replaced_over_sealed_keys(self):
        shortcuts.set_own(self.paths, self.auth(), "Win + B", "files")
        self.paths.keyring_file.unlink()
        with self.auth().authorize("shortcuts.read") as g:
            with self.assertRaises(crypto.CryptoError):
                crypto.dek_for(self.paths, g, create=True)

    def test_the_running_desktop_gets_every_change(self):
        got = []
        shortcuts.on_change(got.append)
        shortcuts.set_own(self.paths, self.auth(), "Win + B", "files")
        self.assertEqual(got[-1]["super-b"], ("open", "files"))
        shortcuts.choose(self.paths, self.auth(), "windows")
        self.assertEqual((got[-1]["super-b"], got[-1]["super-x"]), (("open", "files"), ("library", "")))
        shortcuts.clear_own(self.paths, self.auth())
        self.assertNotIn("super-b", got[-1])

    def test_the_command_line_does_the_same(self):
        def kos(*a):
            out = io.StringIO()
            args = SimpleNamespace(**dict(zip(("shortcuts_cmd", "os", "does"), (*a, "", "")[:3])))
            with contextlib.redirect_stdout(out):
                self.assertEqual(shortcuts.cmd_shortcuts(args, self.paths, self.auth), 0)
            return out.getvalue()
        self.assertIn("Win + B: Open Files", kos("set", "Win+B", "files"))
        self.assertIn("Win + B", kos("mine"))
        kos("clear", "Win+B")
        self.assertIn("No keys of your own", kos("mine"))
        for bad in (("set", "Win+B"), ("set", "Win+B", "open:nope"), ("clear", "Win+B")):
            with self.assertRaises(shortcuts.ShortcutError):
                kos(*bad)


class TestTheApp(Env):
    def install(self, *names):
        import json
        for n in names:
            d = Path(self.dev.tmp.name) / ("src-" + n)
            d.mkdir()
            d.joinpath("manifest.json").write_text(json.dumps({"name": n, "version": "1.0", "runtime": "python",
                                                               "entry": "app:main", "modes": ["tui"], "permissions": []}))
            d.joinpath("app.py").write_text("def main():\n    pass\n")
            pack(d, d.with_suffix(".kapp"))
            AppStore(self.paths).install(d.with_suffix(".kapp"), self.auth())

    def drive(self, keys, answers=(PW,) * 20, groups=("shortcuts",), width=80, height=24):
        authority = self.dev.authority(*answers)
        door = ServiceHost(self.paths, "shortcuts", frozenset(groups))

        def services(name, args):
            return door.call(validate_app_message({"cmd": "service", "id": 1, "name": name, "args": args}, "tui"), authority)
        h = FakeHost(keys, services=services, width=width, height=height)
        run(h, make_shortcuts(h))
        return h

    def test_nothing_is_asked_until_r(self):
        h = self.drive(["n", "p", "x"])
        self.assertEqual(h.service_calls, [])
        h = self.drive(["r"])
        self.assertIn("Alt + Tab", h.text)
        self.assertEqual(len(h.service_calls), 1)

    def test_a_wrong_password_shows_nothing(self):
        h = self.drive(["r"], answers=("no", "no", "no"))
        self.assertNotIn("Alt + Tab", h.text)
        self.assertIn("refused", h.text)

    def test_without_the_permission_the_os_refuses(self):
        self.assertIn("service:shortcuts", self.drive(["r"], groups=()).text)

    def test_make_a_new_key_by_holding_it_and_by_typing_it(self):
        self.install("calculator")
        h = self.drive(["r", "n", "super-b", "enter", *"calcul", "enter"])
        self.assertEqual(self.own(), {"super-b": "open:calculator"})
        self.assertRegex(h.text, r"> Win \+ B +yours +Open the app 'calculator'")       # and it is the one selected
        self.assertEqual(len(h.service_calls), 2)                                      # one change is one password
        self.drive(["r", "n", *"ctrl + alt + n", "enter", *"go to the desk", "enter"])
        self.assertEqual(self.own()["ctrl-alt-n"], "home")
        self.drive(["r", "n", "ctrl- ", "enter", *"go to the desk", "enter"])
        self.assertEqual(self.own()["ctrl-space"], "home")

    def test_a_key_that_is_not_allowed_says_why(self):
        h = self.drive(["r", "n", "a", "enter", "enter"])
        self.assertIn("Ctrl, Alt or Win", h.text)
        self.assertIn("Nothing was changed", h.text)

    def test_choose_a_system_change_one_of_its_keys_turn_one_off_and_undo(self):
        h = self.drive(["r", "p", *"windows", "enter"])
        self.assertEqual(shortcuts.current(self.paths).name, "windows")
        self.assertIn("Keys from: Windows", h.text)
        self.drive(["r", "down", "enter", *"settings", "enter"])                       # the second row is Win+E
        self.assertEqual(self.own(), {"super-e": "settings"})
        h = self.drive(["r", "down", "x"])
        self.assertEqual(self.own(), {"super-e": "off"})
        self.assertRegex(h.text, r"> Win \+ E +off")
        self.drive(["r", "down", "u"])
        self.assertEqual(self.own(), {})
        self.drive(["r", "down", "x", "z", "n"])
        self.assertEqual(self.own(), {"super-e": "off"})
        self.drive(["r", "z", "y"])
        self.assertEqual(self.own(), {})

    def test_the_search_key_stays(self):
        h = self.drive(["r", "x"])
        self.assertIn("can not be changed", h.text)
        self.assertEqual(self.own(), {})

    def test_find(self):
        h = self.drive(["r", "/", *"terminal", "enter"])
        self.assertIn("Ctrl + Alt + T", h.text)
        self.assertNotIn("Alt + Tab", h.text)
        self.assertEqual(len(h.service_calls), 1)

    def test_damaged_keys_are_said_and_can_be_put_back(self):
        shortcuts.set_own(self.paths, self.auth(), "Win + B", "files")
        shortcuts.own_file(self.paths).write_bytes(b"junk")
        self.assertIn("PROBLEM", self.drive(["r"]).text)
        self.assertNotIn("PROBLEM", self.drive(["r", "z", "y"]).text)
        self.paths.state.joinpath("shortcuts.json").write_bytes(b"junk")
        self.assertIn("choose a profile again", self.drive(["r"]).text)
        self.assertNotIn("PROBLEM", self.drive(["r", "p", *"macos", "enter"]).text)

    def test_every_line_fits_the_screen(self):
        for name in shortcuts.PROFILES:
            shortcuts.choose(self.paths, self.auth(), name)
            for frame in self.drive(["r", "i", "escape", "n", "escape", "s", "escape", "p"]).frames:
                self.assertLessEqual(max(map(len, [*frame[1], frame[2]])), 80, frame)

    def test_the_two_lists_of_profiles_agree(self):
        self.assertEqual(servicespec.SHORTCUT_PROFILES, tuple(shortcuts.PROFILES))

    # ---- scripts ----
    def scripts(self):
        return {r.name: r.lines() for r in routine.listing(self.paths, self.auth())}

    def test_write_a_script_change_it_and_delete_it(self):
        h = self.drive(["r", "s", "n", *"my day", "enter", *"open calculator", "enter", *"backup list", "ctrl-s"])
        self.assertNotIn("Refused", h.text)
        self.assertEqual(self.scripts(), {"my day": ["kos open calculator", "kos backup list"]})
        self.assertIn("2 step(s): open calculator | backup list", h.text)
        self.drive(["r", "s", "e", "end", *" -h" , "ctrl-u", "escape", "n"])                # left without saving
        self.assertEqual(len(self.scripts()["my day"]), 2)
        self.drive(["r", "s", "e", *"ps", "enter", "ctrl-s"])
        self.assertEqual(self.scripts()["my day"][0], "kos ps")
        self.drive(["r", "s", "x", "n"])
        self.assertEqual(len(self.scripts()), 1)
        self.assertIn("no scripts yet", self.drive(["r", "s", "x", "y"]).text)
        self.assertEqual(self.scripts(), {})

    def test_a_script_is_saved_only_with_the_password(self):
        h = self.drive(["r", "s", "n", "a", "enter", *"ps", "ctrl-s"], answers=(PW, "no", "no", "no"))
        self.assertIn("Not saved", h.text)
        self.assertEqual(self.scripts(), {})

    def test_a_step_that_is_not_allowed_is_refused_and_the_text_is_kept(self):
        for step in ("passwd", "rm -rf /", "routine run x", "chip remove", "snapshot restore x", "setup"):
            h = self.drive(["r", "s", "n", "a", "enter", *step, "ctrl-s", "enter"])
            self.assertIn(step, h.text)                                                    # back in the editor
            self.assertEqual(self.scripts(), {}, step)

    def test_a_key_for_a_script(self):
        routine.add(self.paths, self.auth(), "my day", ["ps"])
        h = self.drive(["r", "s", "k", "super-m", "enter", "enter", "escape"])
        self.assertEqual(self.own(), {"super-m": "script:my day"})
        self.assertRegex(h.text, r"Win \+ M +yours +Run the script 'my day'")
        self.assertEqual(self.boot()[0]["super-m"], ("script", "my day"))
        with self.assertRaisesRegex(shortcuts.ShortcutError, "no script"):
            shortcuts.set_own(self.paths, self.auth(), "Win + N", "script:nope")
        for bad in ("script:", "script: x", "script:a\nb", "script:" + "a" * 61):
            with self.assertRaises(shortcuts.ShortcutError, msg=bad):
                shortcuts.check_does(bad)

    def test_starting_from_the_app_only_asks_the_desktop(self):
        routine.add(self.paths, self.auth(), "my day", ["ps"])
        self.assertIn("kos boot desktop", self.drive(["r", "s", "enter"]).text)             # no desktop here
        shortcuts.on_change(lambda moves: None)
        door = ServiceHost(self.paths, "shortcuts", frozenset({"shortcuts"}))
        call = {"cmd": "service", "id": 1, "name": "shortcuts.run-script", "args": {"name": "my day"}}
        self.assertTrue(door.call(call, self.dev.authority())["ok"])
        self.assertEqual(door.go, ("script", "my day"))
        self.assertFalse(ServiceHost(self.paths, "x", frozenset()).call(call, self.dev.authority())["ok"])

    def test_damaged_scripts_are_said_and_the_keys_still_show(self):
        routine.add(self.paths, self.auth(), "my day", ["ps"])
        self.paths.routines_file.write_bytes(b"junk")
        h = self.drive(["r"])
        self.assertIn("scripts can not be read", h.text)
        self.assertIn("Alt + Tab", h.text)


class TestTheDesktopRunsAScript(Env):
    """cli._desktop_script: what the key, or the app, starts."""

    def run_it(self, name, *answers, code=0, ran=None):
        prompter = SimpleNamespace(close=lambda: None)
        auth = self.dev.authority(*answers)
        ran = [] if ran is None else ran
        out = io.StringIO()
        with mock.patch.object(cli, "_authority", lambda p: (auth, prompter)), \
                mock.patch.object(cli, "_execute_line", lambda argv: ran.append(argv) or code), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            where = cli._desktop_script(self.paths, name, pause=lambda text: None)
        return where, ran, out.getvalue()

    def test_no_password_no_step(self):
        routine.add(self.paths, self.auth(), "my day", ["ps", "backup list"])
        where, ran, text = self.run_it("my day", "no", "no", "no")
        self.assertEqual((where, ran), (None, []))
        self.assertIn("not authorized", text)
        self.assertEqual(self.run_it("my day", PW)[1], [["ps"], ["backup", "list"]])

    def test_it_stops_at_a_failure_and_never_starts_a_second_desktop(self):
        routine.add(self.paths, self.auth(), "my day", ["ps", "backup list"])
        self.assertEqual(self.run_it("my day", PW, code=1)[1], [["ps"]])
        routine.add(self.paths, self.auth(), "again", ["boot desktop", "ps"])
        self.assertEqual(self.run_it("again", PW)[1], [])
        self.assertIn("no routine called", self.run_it("gone", PW)[2])

    def test_every_step_asks_its_own_password(self):
        """Through the real command line: the password that starts the script does not pay for its steps."""
        routine.add(self.paths, self.auth(), "my day", ["ps"])
        auth = self.dev.authority(PW, "no", "no", "no")
        with mock.patch.object(cli, "_authority", lambda p: (auth, SimpleNamespace(close=lambda: None))), \
                mock.patch.dict("os.environ", {"KOS_ROOT": str(self.paths.root)}), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
            cli._desktop_script(self.paths, "my day", pause=lambda text: None)
        self.assertIn("0 of 1 step(s) done", out.getvalue())
        self.assertNotIn("no apps open", out.getvalue())
        self.assertEqual([(e["action"], e["outcome"]) for e in self.dev.audit()][-2:],
                         [("state.view", "bad-password"), ("state.view", "denied")])

    def test_the_desktop_goes_to_what_it_opened_or_stays(self):
        calls, went = [], {"a": "calc-1", "b": None}

        def attach(target, ctx):
            calls.append((target, ctx["shortcuts"].get("super-m")))
            return script.pop(0)
        script = [{"switch": ("script", "a")}, {"switch": ("script", "b")}, {"switch": ("home", "")}, {"exit_code": 0}]
        Desktop("home-1", "lib-2", attach, shortcuts={"super-m": ("script", "a")}, run_script=went.get).run()
        self.assertEqual([c[0] for c in calls], ["home-1", "calc-1", "calc-1", "home-1"])
        self.assertEqual(calls[0][1], ("script", "a"))
        calls.clear()
        script = [{"exit_code": 0}]
        Desktop("home-1", "lib-2", attach, shortcuts={"super-m": ("script", "a")}).run()
        self.assertIsNone(calls[0][1])                       # nothing to run it with: the key goes to the app


if __name__ == "__main__":
    unittest.main()
