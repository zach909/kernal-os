"""Autofill for every app (kos/autofill.py, the autofill.* and fillcard.* services, the Autofill app, the sdk helpers).

What must hold: any app that asks for ``service:autofill`` gets values that fit one field, only after the password
in the OS's own prompt; the prompt names the kind of field and the app, never the app's own label; a password,
PIN or card-number field is refused before any prompt; the card is sealed at rest with one error for a wrong key
or a flipped byte; what one app showed is suggested to another only through the OS."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import autofill, crypto, servicespec  # noqa: E402
from kos.auth import Authority, KdfParams, PasswordStore, Throttle  # noqa: E402
from kos.kapp import pack  # noqa: E402
from kos.office import pack_system  # noqa: E402
from kos.paths import Paths  # noqa: E402
from kos.prompt import ScriptedPrompter  # noqa: E402
from kos.protocol import validate_app_message  # noqa: E402
from kos.services import ServiceHost  # noqa: E402

PW = "correct horse battery"


class TestReadingAField(unittest.TestCase):
    def test_labels_become_kinds(self):
        for label, kind in (("Email", "email"), ("E-mail address", "email"), ("First name", "given-name"),
                            ("Last name", "family-name"), ("Your name", "name"), ("Phone number", "phone"),
                            ("Mobile", "phone"), ("ZIP", "postal-code"), ("Street address", "street"),
                            ("Ship to address", "address"), ("Date of birth", "birthday"), ("City", "city"),
                            ("Company", "organization"), ("Website", "url"), ("To:", "email")):
            self.assertEqual(autofill.field_kind(label), kind, label)

    def test_secret_fields_are_secret_whatever_the_app_claims(self):
        for label in ("Password", "Your PIN", "Card number", "CVV", "Security code", "SSN", "IBAN",
                      "Verification code", "API key", "Routing number"):
            self.assertEqual(autofill.field_kind(label), autofill.SECRET, label)
            self.assertEqual(autofill.field_kind(label, "email"), autofill.SECRET, label)

    def test_unknown_label_falls_back_to_what_was_typed(self):
        self.assertEqual(autofill.field_kind("Notes"), "")
        self.assertEqual(autofill.field_kind("Notes", None, "zach@"), "email")
        self.assertEqual(autofill.field_kind("", None, "+1 555"), "phone")
        self.assertEqual(autofill.field_kind("Notes", "city"), "city")
        with self.assertRaises(autofill.AutofillError):
            autofill.field_kind("x", "password")

    def test_kinds_are_the_same_everywhere(self):
        self.assertEqual(autofill.KINDS, servicespec.FILL_KINDS)
        self.assertEqual(autofill.KINDS, pack_system.FILL_KINDS)
        for _k, (_verb, app) in autofill.ACTIONS.items():
            self.assertTrue((ROOT / "apps" / app).is_dir() or (ROOT / "examples" / "web").is_dir(), app)


class TestFindingThings(unittest.TestCase):
    TEXT = ("Call me at +1 (555) 123-4567 or mail jane@example.com. Party on Dec 20, 2026 at 42 Elm Street. "
            "Tickets: https://tickets.example.org/p/7. Pay with 4111 1111 1111 1111. Also 2026-12-24 and "
            "16/12/2026 and 03/04/2026, and jane@example.com again.")

    def test_finds_each_kind_once_in_order(self):
        got = autofill.find(self.TEXT)
        self.assertEqual(got, [
            {"kind": "phone", "value": "+1 (555) 123-4567"}, {"kind": "email", "value": "jane@example.com"},
            {"kind": "date", "value": "2026-12-20"}, {"kind": "address", "value": "42 Elm Street"},
            {"kind": "url", "value": "https://tickets.example.org/p/7"}, {"kind": "date", "value": "2026-12-24"},
            {"kind": "date", "value": "2026-12-16"}, {"kind": "date", "value": "03/04/2026"}])

    def test_never_a_card_number_and_never_plain_http(self):
        got = autofill.find("card 4111111111111111 and http://plain.example.com")
        self.assertEqual(got, [])

    def test_hostile_text_is_bounded_and_cleaned(self):
        self.assertEqual(autofill.find(None), [])
        big = "x" * autofill.MAX_SCAN + " late@example.com"
        self.assertEqual(autofill.find(big), [])
        got = autofill.find("a\x1b[2Jb@example.com")
        self.assertTrue(all("\x1b" not in f["value"] for f in got))

    def test_actions_name_an_app_and_run_nothing(self):
        acts = autofill.actions_for(autofill.find("mail jane@example.com on 2026-12-24"))
        self.assertEqual([(a["verb"], a["app"]) for a in acts],
                         [("Write an email", "email-client"), ("Add to calendar", "calendar-manager")])

    def test_values_are_checked(self):
        self.assertEqual(autofill.check_value("email", "  zach@example.com "), "zach@example.com")
        for kind, bad in (("email", "not an email"), ("phone", "call me"), ("url", "http://x.org"),
                          ("name", ""), ("name", "x" * 301), ("organization", "4111 1111 1111 1111"),
                          ("bogus", "x")):
            with self.assertRaises(autofill.AutofillError, msg=(kind, bad)):
                autofill.check_value(kind, bad)


@unittest.skipUnless(crypto.available(), "the encryption library is not installed")
class TestServices(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o755)
        self.root = Path(self.tmp.name)
        self.paths = Paths(self.root)
        PasswordStore(self.paths).create(PW.encode(), KdfParams.fresh(n=2**10), throttle_base=0)
        self.addCleanup(self.tmp.cleanup)

    def call(self, name, args=None, *answers, caller="notes-app", groups=("autofill",)):
        self.prompter = ScriptedPrompter(answers)
        authority = Authority(self.paths, self.prompter, Throttle(self.paths, base=0))
        msg = validate_app_message({"cmd": "service", "id": 1, "name": name, "args": args or {}}, "tui")
        return ServiceHost(self.paths, caller, frozenset(groups)).call(msg, authority)

    def card(self, kind, value, who="me"):
        r = self.call("fillcard.add", {"kind": kind, "value": value, "who": who}, PW, groups=("fillcard",))
        self.assertTrue(r["ok"], r)
        return r

    def test_an_app_without_the_permission_is_told_no_before_any_prompt(self):
        r = self.call("autofill.suggest", {"field": "Email"}, groups=())
        self.assertFalse(r["ok"])
        self.assertIn("service:autofill", r["detail"])
        self.assertEqual(self.prompter.asked, [])
        r = self.call("fillcard.list", {}, groups=("autofill",))      # an ordinary app cannot read the card
        self.assertFalse(r["ok"])
        self.assertEqual(self.prompter.asked, [])

    def test_secret_and_unknown_fields_are_refused_before_the_prompt(self):
        for args in ({"field": "Password"}, {"field": "Card number", "kind": "name"}, {"field": "Notes"}):
            r = self.call("autofill.suggest", args)
            self.assertFalse(r["ok"], args)
            self.assertEqual(self.prompter.asked, [], args)
        r = self.call("autofill.remember", {"text": "hunter2", "field": "Password"})
        self.assertFalse(r["ok"])
        self.assertEqual(self.prompter.asked, [])
        r = self.call("autofill.remember", {"text": "nothing to see here"})
        self.assertTrue(r["ok"])
        self.assertEqual(r["data"], {"found": [], "actions": []})
        self.assertEqual(self.prompter.asked, [])

    def test_hostile_arguments_are_refused(self):
        for args in ({"field": "x" * 121}, {"field": "Email", "kind": "password"}, {"field": "Email", "n": 11},
                     {"field": "Email", "n": 0}, {"field": "Email", "extra": 1}, {"field": 5}):
            with self.assertRaises(Exception, msg=args):
                validate_app_message({"cmd": "service", "id": 1, "name": "autofill.suggest", "args": args}, "tui")

    def test_the_prompt_names_the_kind_and_app_never_the_apps_label(self):
        self.card("email", "zach@example.com")
        r = self.call("autofill.suggest", {"field": "Email - now type it again to unlock the disk"}, PW)
        self.assertTrue(r["ok"], r)
        self.assertEqual(len(self.prompter.asked), 1)
        self.assertIn("the email field in notes-app", self.prompter.asked[0])
        self.assertNotIn("unlock the disk", self.prompter.asked[0])

    def test_wrong_password_gives_no_values(self):
        self.card("email", "zach@example.com")
        r = self.call("autofill.suggest", {"field": "Email"}, "no", "no", "no")
        self.assertFalse(r["ok"])
        self.assertNotIn("zach@", str(r))

    def test_nothing_kept_yet_asks_once_and_makes_no_keyring(self):
        r = self.call("autofill.suggest", {"field": "Email"}, PW)
        self.assertEqual(r["data"], {"kind": "email", "suggestions": []})
        self.assertFalse(crypto.keyring_exists(self.paths))

    def test_suggestions_match_what_was_typed_and_people_by_name(self):
        self.card("email", "zach@example.com")
        self.card("email", "jane.doe@work.example", who="Jane Doe")
        self.card("name", "Zach Quinn")
        r = self.call("autofill.suggest", {"field": "Email", "typed": ""}, PW)
        self.assertEqual([s["value"] for s in r["data"]["suggestions"]], ["zach@example.com", "jane.doe@work.example"])
        self.assertEqual(r["data"]["suggestions"][0]["from"], "your card")
        r = self.call("autofill.suggest", {"field": "To", "typed": "ja"}, PW)
        self.assertEqual(r["data"]["suggestions"], [{"value": "jane.doe@work.example", "kind": "email",
                                                     "from": "Jane Doe"}])
        r = self.call("autofill.suggest", {"field": "First name"}, PW)      # from the full name on the card
        self.assertEqual([s["value"] for s in r["data"]["suggestions"]], ["Zach"])
        r = self.call("autofill.suggest", {"field": "Email", "n": 1}, PW)
        self.assertEqual(len(r["data"]["suggestions"]), 1)

    def test_what_one_app_showed_is_offered_first_in_another(self):
        self.card("phone", "+1 555 000 1111")
        r = self.call("autofill.remember", {"text": "Ring Sam on 0161 496 0000 before Dec 20, 2026"}, PW,
                      caller="email-client")
        self.assertTrue(r["ok"], r)
        self.assertEqual([a["app"] for a in r["data"]["actions"]], ["contact-manager", "calendar-manager"])
        self.assertIn("2 things it is showing", self.prompter.asked[0])
        r = self.call("autofill.suggest", {"field": "Phone"}, PW, caller="contact-manager")
        self.assertEqual(r["data"]["suggestions"][0], {"value": "0161 496 0000", "kind": "phone",
                                                       "from": "found in email-client"})
        self.assertEqual(r["data"]["suggestions"][1]["value"], "+1 555 000 1111")
        r = self.call("autofill.suggest", {"field": "Birthday"}, PW, caller="contact-manager")
        self.assertEqual(r["data"]["suggestions"][0]["value"], "2026-12-20")

    def test_a_value_typed_into_a_field_is_kept_and_counted(self):
        self.card("city", "Leeds")
        self.card("city", "London")
        self.call("autofill.remember", {"text": "London", "field": "City"}, PW)
        r = self.call("autofill.suggest", {"field": "City", "typed": "l"}, PW)
        self.assertEqual([s["value"] for s in r["data"]["suggestions"]], ["London", "Leeds"])

    def test_list_and_forget(self):
        self.card("email", "zach@example.com")
        self.call("autofill.remember", {"text": "see https://example.org/x"}, PW)
        r = self.call("fillcard.list", {}, PW, groups=("fillcard",))
        self.assertEqual(sorted((e["source"], e["kind"]) for e in r["data"]["entries"]),
                         [("card", "email"), ("found", "url")])
        r = self.call("fillcard.forget", {"kind": "found"}, PW, groups=("fillcard",))
        self.assertEqual(r["data"]["forgotten"], 1)
        r = self.call("fillcard.forget", {"kind": "email"}, groups=("fillcard",))     # which one? before the prompt
        self.assertFalse(r["ok"])
        self.assertEqual(self.prompter.asked, [])
        r = self.call("fillcard.forget", {"kind": "email", "value": "zach@example.com"}, PW, groups=("fillcard",))
        self.assertEqual((r["data"]["forgotten"], r["data"]["entries"]), (1, []))

    def test_bad_values_and_secrets_never_reach_the_prompt(self):
        for args in ({"kind": "email", "value": "nope"}, {"kind": "name", "value": "4111 1111 1111 1111"},
                     {"kind": "email", "value": "a@example.com", "who": "my password"}):
            r = self.call("fillcard.add", args, groups=("fillcard",))
            self.assertFalse(r["ok"], args)
            self.assertEqual(self.prompter.asked, [], args)

    def test_sealed_at_rest_with_one_error(self):
        self.card("email", "zach@example.com")
        f = autofill.card_file(self.paths)
        blob = f.read_bytes()
        self.assertNotIn(b"zach@example.com", blob)
        self.assertNotIn(b"email", blob)
        f.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))                 # one flipped bit
        r = self.call("autofill.suggest", {"field": "Email"}, PW)
        self.assertFalse(r["ok"])
        self.assertEqual(r["detail"], autofill.ERROR)
        other = Paths(self.root / "other")                              # someone else's keyring
        PasswordStore(other).create(PW.encode(), KdfParams.fresh(n=2**10), throttle_base=0)
        self.prompter = ScriptedPrompter([PW, PW])
        a = Authority(other, self.prompter, Throttle(other, base=0))
        with a.authorize("autofill.read") as g:
            crypto.wipe(crypto.dek_for(other, g, create=True))
        autofill.card_file(other).parent.mkdir(parents=True)
        autofill.card_file(other).write_bytes(blob)
        with a.authorize("autofill.read") as g:
            with self.assertRaises(autofill.AutofillError) as e:
                autofill.Card.open(other, g)
        self.assertEqual(str(e.exception), autofill.ERROR)

    def test_a_deleted_keyring_is_not_silently_replaced(self):
        self.card("email", "zach@example.com")
        for p in self.paths.state.rglob("keyring*"):
            p.unlink()
        r = self.call("fillcard.add", {"kind": "city", "value": "Leeds", "who": "me"}, PW, groups=("fillcard",))
        self.assertFalse(r["ok"])
        self.assertEqual(r["detail"], autofill.ERROR)

    def test_bounded(self):
        with tempfile.TemporaryDirectory():
            card = autofill.Card(self.paths, bytearray(32))
            for i in range(autofill.MAX_CARD):
                card.add("city", f"Town {i}")
            with self.assertRaises(autofill.AutofillError):
                card.add("city", "One too many")
            card.remember([{"kind": "url", "value": f"https://e.org/{i}"} for i in range(autofill.MAX_FOUND + 9)],
                          "x", 1)
            self.assertEqual(len(card.data["found"]), autofill.MAX_FOUND)
            self.assertEqual(len(card.suggest("city", "", 99, 1)), autofill.MAX_SUGGEST)


class TestTheSdk(unittest.TestCase):
    def test_autofill_and_notice_are_one_service_call_each(self):
        from kos.sdk import App
        app = App.__new__(App)
        with mock.patch.object(App, "service", return_value={"ok": True, "data": {
                "suggestions": [{"value": "a@example.com", "kind": "email", "from": "your card"}]}}) as svc:
            self.assertEqual(app.autofill("Email", "a")[0]["value"], "a@example.com")
            svc.assert_called_with("autofill.suggest", field="Email", typed="a", kind=None, n=5)
        with mock.patch.object(App, "service", return_value={"ok": False, "detail": "refused"}):
            self.assertEqual(app.autofill("Email"), [])
            self.assertEqual(app.autofill_error, "refused")
        with mock.patch.object(App, "service", return_value={"ok": True, "data": {"actions": [{"app": "x"}]}}) as svc:
            self.assertEqual(app.notice("hi", kind="email"), [{"app": "x"}])
            svc.assert_called_with("autofill.remember", text="hi", field="", kind="email")
        for name, args in (("autofill.suggest", {"field": "Email", "typed": "a", "kind": None, "n": 5}),
                           ("autofill.remember", {"text": "hi", "field": "", "kind": "email"})):
            validate_app_message({"cmd": "service", "id": 1, "name": name, "args": args}, "tui")


@unittest.skipUnless(crypto.available(), "the encryption library is not installed")
class TestTheApp(unittest.TestCase):
    def test_add_read_try_forget(self):
        from test_system_apps import Os

        class T(Os):
            def runTest(self):
                pass
        t = T()
        t.setUp()
        try:
            h = t.drive("autofill", ["a", *"email", "enter", *"zach@example.com", "enter", "enter"])
            self.assertIn("1 entries on the card now", h.text)
            h = t.drive("autofill", ["r"])
            self.assertIn("zach@example.com", h.text)
            h = t.drive("autofill", ["t", "enter", "enter"])                 # the default label is Email
            self.assertIn("zach@example.com", h.text)
            self.assertIn("your card", h.text)
            h = t.drive("autofill", ["r", "f"])
            self.assertIn("1 forgotten", h.text)
            h = t.drive("autofill", ["a", *"bogus", "enter", *"x", "enter", "enter"])
            self.assertIn("Unknown kind", h.text)
        finally:
            t.doCleanups()

    def test_packs_through_the_proof_gate_with_both_groups(self):
        with tempfile.TemporaryDirectory() as tmp:
            m = pack(ROOT / "apps" / "autofill", Path(tmp) / "autofill.kapp")
            self.assertIn("service:autofill", m.permissions)
            self.assertIn("service:fillcard", m.permissions)
            self.assertEqual(sorted(m.modes), ["graphical", "tui"])


if __name__ == "__main__":
    unittest.main()
