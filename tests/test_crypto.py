"""Encryption at rest (kos/crypto.py), the Credential Manager (kos/credentials.py, the ``credentials`` service
group) and the crash-safe password change. Rebuilt from PR #69's tests onto the service architecture.

Proved by tests that try to break it (no Z3 here): every way of opening a blob wrongly gives the same error;
the AEAD wiring is real AES-GCM (NIST vectors); a password change can be stopped at any step, including a hard
crash, and nothing sealed is lost; no planted secret ever reaches the disk, the audit log or an error."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import cli as kcli  # noqa: E402
from kos import credentials as C  # noqa: E402
from kos import crypto  # noqa: E402
from kos.auth import Authority, KdfParams, PasswordStore, Throttle  # noqa: E402
from kos.kapp import Manifest  # noqa: E402
from kos.paths import Paths  # noqa: E402
from kos.prompt import ScriptedPrompter  # noqa: E402
from kos.protocol import ProtocolError, validate_app_message  # noqa: E402
from kos.services import ServiceHost  # noqa: E402
from kos.servicespec import SPECS  # noqa: E402

PW, NEW = "correct horse battery", "another staple correct"
SECRET, LABEL, USER = "PLANTED-secret-Zq81-\u00e6\u00f8", "PLANTED-label-Mx42", "PLANTED-user-Kd07"
PLANTS = (SECRET, LABEL, USER)
BAD = "cannot decrypt"
APP = "credential-manager"


class Env(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o755)
        self.paths = Paths(Path(self.tmp.name))
        PasswordStore(self.paths).create(PW.encode(), KdfParams.fresh(n=2**10), throttle_base=0)

    def tearDown(self):
        self.tmp.cleanup()

    def authority(self, *answers):
        self.prompter = ScriptedPrompter(answers)
        return Authority(self.paths, self.prompter, Throttle(self.paths, base=0))

    def master(self, pw=PW):
        return PasswordStore(self.paths).verify(pw.encode())

    def scan(self, *extra):
        """No planted plaintext in any byte of any file under the whole root (state, logs, temp files)."""
        for dp, _, fs in os.walk(self.tmp.name):
            for f in fs:
                data = (Path(dp) / f).read_bytes()
                for p in PLANTS + extra:
                    self.assertNotIn(p.encode(), data, (f, "plaintext on disk"))
                    self.assertNotIn(p.encode("utf-16-le"), data, f)
        leftovers = [f for dp, _, fs in os.walk(self.tmp.name) for f in fs if ".tmp." in f]
        self.assertEqual(leftovers, [])

    def call(self, name, *answers, groups=("credentials",), **args):
        """One service call as the OS gets it: through the protocol's check, then the ServiceHost."""
        msg = validate_app_message({"cmd": "service", "id": 1, "name": name, "args": args}, "tui")
        return ServiceHost(self.paths, APP, frozenset(groups)).call(msg, self.authority(*answers))

    def add(self, *answers, label=LABEL, secret=SECRET):
        return self.call("credentials.add", *answers, label=label, username=USER, secret=secret,
                         url="https://e.example", notes="n")


# ================================================================ the blob ====
class TestBlob(Env):
    def dek(self):
        return os.urandom(32)

    def test_refusals_are_all_the_same_error(self):
        dek = self.dek()
        blob = crypto.seal(dek, "p", b"hello world")
        cases = {
            "magic": bytes([blob[0] ^ 1]) + blob[1:],
            "version": blob[:3] + b"\x02" + blob[4:],
            "nonce": blob[:6] + bytes([blob[6] ^ 1]) + blob[7:],
            "ciphertext": blob[:20] + bytes([blob[20] ^ 1]) + blob[21:],
            "tag": blob[:-1] + bytes([blob[-1] ^ 1]),
            "truncated by one": blob[:-1], "truncated to header": blob[:16], "truncated to magic": blob[:4],
            "empty": b"", "extended": blob + b"\0",
        }
        for name, bad in cases.items():
            with self.assertRaises(crypto.CryptoError, msg=name) as cm:
                crypto.open_(dek, "p", bad)
            self.assertEqual(str(cm.exception), BAD, name)
            self.assertIsNone(cm.exception.__cause__, name)
        with self.assertRaises(crypto.CryptoError) as wrong_key:
            crypto.open_(self.dek(), "p", blob)
        with self.assertRaises(crypto.CryptoError) as wrong_purpose:
            crypto.open_(dek, "q", blob)
        self.assertEqual(str(wrong_key.exception), str(wrong_purpose.exception))
        self.assertEqual(crypto.open_(dek, "p", blob), b"hello world")       # and the good case does work
        for junk in (None, 5, "str", object()):
            with self.assertRaises(crypto.CryptoError):
                crypto.open_(dek, "p", junk)
        for bad_purpose in ("", None, "x" * 65, "café", "a\nb"):
            with self.assertRaises(crypto.CryptoError):
                crypto.seal(dek, bad_purpose, b"x")

    def test_a_blob_for_another_purpose_cannot_be_opened_as_credentials(self):
        dek = self.dek()
        blob = crypto.seal(dek, "something-else", b"k")
        with self.assertRaises(crypto.CryptoError):
            crypto.open_(dek, C.PURPOSE, blob)

    def test_known_answer_of_the_aead_wiring(self):
        """NIST/McGrew-Viega AES-GCM test cases 2 and 4: proves crypto._aead is real AES-GCM."""
        ct = crypto._aead(bytes(16)).encrypt(bytes(12), bytes(16), None)
        self.assertEqual(ct.hex(), "0388dace60b6a392f328c2b971b2fe78" "ab6e47d42cec13bdf53a67b21257bddf")
        key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
        iv = bytes.fromhex("cafebabefacedbaddecaf888")
        pt = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                           "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
        aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        want = ("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091" "5bc94fbc3221a5db94fae95ae7121a47")
        self.assertEqual(crypto._aead(key).encrypt(iv, pt, aad).hex(), want)
        # and the blob layout round-trips through exactly that primitive
        blob = crypto._seal(key, aad, pt)
        self.assertEqual(blob[:4], crypto.MAGIC)
        self.assertEqual(crypto._aead(key).decrypt(blob[4:16], blob[16:], aad), pt)

    def test_ten_thousand_seals_never_repeat_a_nonce(self):
        dek = self.dek()
        nonces = {crypto.seal(dek, "p", b"x")[4:16] for _ in range(10_000)}
        self.assertEqual(len(nonces), 10_000)

    def test_nonce_comes_from_urandom(self):
        dek = self.dek()
        with mock.patch("kos.crypto.os.urandom", return_value=b"\x07" * 12) as u:
            blob = crypto.seal(dek, "p", b"x")
        u.assert_called_with(12)
        self.assertEqual(blob[4:16], b"\x07" * 12)


# ============================================================== the keyring ====
class TestKeyring(Env):
    def test_wrong_password_cannot_open_the_keyring(self):
        dek = crypto.create_keyring(self.paths, self.master())
        self.assertEqual(len(dek), 32)
        other = PasswordStore(self.paths)
        other.create(NEW.encode(), KdfParams.fresh(n=2**10), throttle_base=0, overwrite=True)
        with self.assertRaises(crypto.CryptoError) as cm:
            crypto.unlock(self.paths, self.master(NEW))
        self.assertEqual(str(cm.exception), BAD)

    def test_tampered_or_missing_keyring_is_refused(self):
        m = self.master()
        crypto.create_keyring(self.paths, m)
        good = self.paths.keyring_file.read_bytes()
        for i in (0, 5, 20, len(good) - 1):
            self.paths.keyring_file.write_bytes(good[:i] + bytes([good[i] ^ 1]) + good[i + 1:])
            with self.assertRaises(crypto.CryptoError):
                crypto.unlock(self.paths, m)
        for bad in (b"", good[:-1], good[:10]):
            self.paths.keyring_file.write_bytes(bad)
            with self.assertRaises(crypto.CryptoError):
                crypto.unlock(self.paths, m)
        self.paths.keyring_file.unlink()
        with self.assertRaises(crypto.CryptoError):
            crypto.unlock(self.paths, m)

    def test_a_second_keyring_is_never_made_over_the_first(self):
        crypto.create_keyring(self.paths, self.master())
        before = self.paths.keyring_file.read_bytes()
        with self.assertRaises(crypto.CryptoError):
            crypto.create_keyring(self.paths, self.master())
        self.assertEqual(self.paths.keyring_file.read_bytes(), before)

    def test_a_deleted_keyring_is_not_silently_replaced_when_data_exists(self):
        self.assertTrue(self.add(PW)["ok"])
        self.paths.keyring_file.unlink()
        r = self.call("credentials.add", PW, label="other", username="", secret="s", url="", notes="")
        self.assertEqual((r["ok"], r["detail"]), (False, "unavailable"))
        self.assertFalse(self.paths.keyring_file.exists())

    def test_modes_are_0600_and_there_are_no_temp_files(self):
        self.add(PW)
        for f in (self.paths.keyring_file, self.paths.credentials_file):
            self.assertEqual(f.stat().st_mode & 0o777, 0o600, f.name)
        self.scan()

    def test_rewrap_keeps_the_dek_and_moves_it_to_the_new_password(self):
        old = self.master()
        dek = crypto.create_keyring(self.paths, old)
        blob = crypto.seal(dek, "p", b"data")
        new = KdfParams.fresh(n=2**10)
        from kos.auth import derive_master
        nm = derive_master(NEW.encode(), new)
        crypto.rewrap(self.paths, old, nm)
        self.assertEqual(bytes(crypto.unlock(self.paths, nm)), bytes(dek))
        self.assertEqual(crypto.open_(crypto.unlock(self.paths, nm), "p", blob), b"data")
        with self.assertRaises(crypto.CryptoError):
            crypto.unlock(self.paths, old)

# ===================================================== library missing: closed ====
class TestLibraryMissing(Env):
    def setUp(self):
        super().setUp()
        p = mock.patch.dict(sys.modules, {"cryptography.hazmat.primitives.ciphers.aead": None})
        p.start()
        self.addCleanup(p.stop)

    def files(self):
        return sorted(str(p.relative_to(self.tmp.name)) for p in Path(self.tmp.name).rglob("*") if p.is_file())

    def test_seal_and_open_fail_with_a_clear_error_not_plaintext(self):
        self.assertFalse(crypto.available())
        for fn in (lambda: crypto.seal(os.urandom(32), "p", b"x"), lambda: crypto.open_(os.urandom(32), "p", crypto.MAGIC + bytes(40)),
                   lambda: crypto.create_keyring(self.paths, self.master())):
            with self.assertRaises(crypto.CryptoError) as cm:
                fn()
            self.assertIn("unavailable", str(cm.exception))
        self.assertFalse(self.paths.keyring_file.exists())

    def test_credentials_write_nothing(self):
        before = self.files()
        r = self.call("credentials.add", PW, label=LABEL, username=USER, secret=SECRET, url="", notes="")
        self.assertEqual((r["ok"], r["detail"]), (False, "unavailable"))
        keep = lambda fs: [f for f in fs if "audit" not in f and "throttle" not in f]
        self.assertEqual(keep(self.files()), keep(before))
        self.scan()


# =========================================================== password change ====
class TestPasswordChange(Env):
    def run_passwd(self, *answers):
        out, err = io.StringIO(), io.StringIO()
        auth = self.authority(*answers)
        with mock.patch.dict(os.environ, {"KOS_ROOT": self.tmp.name}), \
                mock.patch("kos.cli._authority", return_value=(auth, self.prompter)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = kcli.main(["passwd", "--fast-kdf"])
        return code, out.getvalue() + err.getvalue()

    def fill(self):
        self.assertTrue(self.add(PW)["ok"])

    def test_encrypt_change_password_still_decrypts_under_new_and_not_old(self):
        self.fill()
        old_master = self.master()
        code, out = self.run_passwd(PW, NEW, NEW)
        self.assertEqual(code, 0, out)
        self.assertIsNone(PasswordStore(self.paths).verify(PW.encode()))
        nm = self.master(NEW)
        dek = crypto.unlock(self.paths, nm)
        self.assertEqual(C.get(self.paths, dek, LABEL)["secret"], SECRET)
        with self.assertRaises(crypto.CryptoError):
            crypto.unlock(self.paths, old_master)
        r = self.call("credentials.get", NEW, label=LABEL)                              # through the service too
        self.assertEqual(r["data"]["entry"]["secret"], SECRET)
        self.scan(NEW)

    def test_a_failure_writing_the_new_password_leaves_the_old_one_working(self):
        self.fill()
        ring, creds = self.paths.keyring_file.read_bytes(), self.paths.credentials_file.read_bytes()
        auth_before = self.paths.auth_file.read_bytes()
        with mock.patch("kos.auth.PasswordStore.write", side_effect=OSError("disk full")):
            code, out = self.run_passwd(PW, NEW, NEW)
        self.assertEqual(code, 1)
        self.assertEqual(self.paths.keyring_file.read_bytes(), ring)         # the OLD keyring is back
        self.assertEqual(self.paths.credentials_file.read_bytes(), creds)
        self.assertEqual(self.paths.auth_file.read_bytes(), auth_before)
        self.assertIsNotNone(PasswordStore(self.paths).verify(PW.encode()))
        self.assertEqual(C.get(self.paths, crypto.unlock(self.paths, self.master()), LABEL)["secret"], SECRET)
        self.assertNotIn(SECRET, out)

    def test_a_hard_crash_before_the_new_password_file_loses_nothing(self):
        """The process dies after staging the new keyring and before writing the password file: no cleanup runs."""
        self.fill()
        ring = self.paths.keyring_file.read_bytes()
        with mock.patch("kos.auth.PasswordStore.write", side_effect=KeyboardInterrupt), \
                mock.patch("kos.crypto.abandon_keyring"):                  # a killed process runs no except-block
            code, _ = self.run_passwd(PW, NEW, NEW)
        self.assertEqual(code, 130)
        staged = self.paths.keyring_file.with_name("keyring.bin.new")
        self.assertTrue(staged.exists())                                    # the stale staged file is left behind...
        self.assertEqual(self.paths.keyring_file.read_bytes(), ring)        # ...but the real keyring was never touched
        self.assertIsNotNone(PasswordStore(self.paths).verify(PW.encode())) # the old password still works
        self.assertEqual(C.get(self.paths, crypto.unlock(self.paths, self.master()), LABEL)["secret"], SECRET)
        self.assertFalse(staged.exists() and PasswordStore(self.paths).verify(NEW.encode()))    # and the new one does not exist yet
        code, out = self.run_passwd(PW, NEW, NEW)                           # a later change simply succeeds
        self.assertEqual(code, 0, out)
        self.assertEqual(C.get(self.paths, crypto.unlock(self.paths, self.master(NEW)), LABEL)["secret"], SECRET)
        self.assertFalse(staged.exists())

    def test_a_hard_crash_after_the_new_password_file_is_healed_by_the_next_unlock(self):
        """THE window: the new password is written but the keyring swap never happened. Nothing may be lost."""
        self.fill()
        ring = self.paths.keyring_file.read_bytes()
        old_master = self.master()
        with mock.patch("kos.crypto.finish_keyring", side_effect=KeyboardInterrupt):
            code, _ = self.run_passwd(PW, NEW, NEW)
        self.assertEqual(code, 130)
        staged = self.paths.keyring_file.with_name("keyring.bin.new")
        self.assertIsNotNone(PasswordStore(self.paths).verify(NEW.encode()))   # the new password is the real one now
        self.assertEqual(self.paths.keyring_file.read_bytes(), ring)           # the keyring is still the OLD one
        self.assertTrue(staged.exists())
        nm = self.master(NEW)
        dek = crypto.unlock(self.paths, nm)                                    # opens through the staged keyring...
        self.assertEqual(C.get(self.paths, dek, LABEL)["secret"], SECRET)      # ...and the data is all there
        self.assertFalse(staged.exists())                                      # ...and the swap was finished
        self.assertNotEqual(self.paths.keyring_file.read_bytes(), ring)
        with self.assertRaises(crypto.CryptoError):                            # the old password opens nothing any more
            crypto.unlock(self.paths, old_master)
        self.assertEqual(oct(self.paths.keyring_file.stat().st_mode & 0o777), "0o600")
        self.scan(NEW)

    def test_the_staged_keyring_opens_only_with_the_new_password(self):
        self.fill()
        old_master = self.master()                                             # taken BEFORE the password file changes
        with mock.patch("kos.crypto.finish_keyring", side_effect=KeyboardInterrupt):
            self.run_passwd(PW, NEW, NEW)
        staged = self.paths.keyring_file.with_name("keyring.bin.new")
        # In this window the OLD keyring file is still in place (sealed under the old password) until the next unlock
        # swaps the staged one in - the same as any old backup of the file. What must hold is that the STAGED file
        # is no way in for the old password: take the old file away and only the new password may open what is left.
        self.paths.keyring_file.unlink()
        with self.assertRaises(crypto.CryptoError):
            crypto.unlock(self.paths, old_master)
        self.assertTrue(staged.exists())                                       # a failed unlock changes nothing
        self.assertEqual(C.get(self.paths, crypto.unlock(self.paths, self.master(NEW)), LABEL)["secret"], SECRET)

    def test_a_failure_writing_the_new_keyring_changes_nothing(self):
        self.fill()
        ring, auth_before = self.paths.keyring_file.read_bytes(), self.paths.auth_file.read_bytes()
        with mock.patch("kos.crypto._write_keyring", side_effect=OSError("io error")):
            code, _ = self.run_passwd(PW, NEW, NEW)
        self.assertEqual(code, 1)
        self.assertEqual(self.paths.keyring_file.read_bytes(), ring)
        self.assertEqual(self.paths.auth_file.read_bytes(), auth_before)
        self.assertIsNotNone(PasswordStore(self.paths).verify(PW.encode()))

    def test_a_broken_keyring_stops_the_change_before_anything_is_touched(self):
        self.fill()
        self.paths.keyring_file.write_bytes(b"garbage")
        auth_before = self.paths.auth_file.read_bytes()
        code, out = self.run_passwd(PW, NEW, NEW)
        self.assertEqual(code, 1)
        self.assertIn(BAD, out)
        self.assertEqual(self.paths.auth_file.read_bytes(), auth_before)
        self.assertEqual(self.paths.keyring_file.read_bytes(), b"garbage")

    def test_without_a_keyring_the_change_works_as_before(self):
        code, _ = self.run_passwd(PW, NEW, NEW)
        self.assertEqual(code, 0)
        self.assertFalse(self.paths.keyring_file.exists())


# ======================================================= the credentials service ====
class TestCredentialService(Env):
    def test_the_four_calls_are_specs_and_nothing_else_is_in_the_group(self):
        self.assertEqual(sorted(n for n in SPECS if n.startswith("credentials.")),
                         ["credentials.add", "credentials.delete", "credentials.get", "credentials.list"])

    def test_add_list_get_delete_round_trip(self):
        self.assertTrue(self.add(PW)["ok"])
        r = self.call("credentials.list", PW)
        self.assertEqual(r["data"]["entries"], [{"id": 1, "label": LABEL, "username": USER, "url": "https://e.example"}])
        self.assertNotIn(SECRET, json.dumps(r))                            # list never returns a secret
        r = self.call("credentials.get", PW, label=LABEL)
        self.assertEqual(r["data"]["entry"]["secret"], SECRET)
        self.assertTrue(self.call("credentials.delete", PW, label=LABEL)["ok"])
        self.assertEqual(self.call("credentials.list", PW)["data"]["entries"], [])
        self.scan()

    def test_every_call_asks_the_password_and_the_prompt_names_the_credential(self):
        self.add(PW)
        self.assertIn(LABEL, self.prompter.asked[0])
        for name, args in (("credentials.list", {}), ("credentials.get", {"label": LABEL}),
                           ("credentials.delete", {"label": LABEL})):
            r = self.call(name, PW, **args)
            self.assertTrue(r["ok"], (name, r))
            self.assertEqual(len(self.prompter.asked), 1, name)
            if args:
                self.assertIn(LABEL, self.prompter.asked[0])

    def test_no_password_means_nothing_is_decrypted(self):
        self.add(PW)
        for name, args in (("credentials.list", {}), ("credentials.get", {"label": LABEL}),
                           ("credentials.delete", {"label": LABEL})):
            r = self.call(name, None, **args)                              # the owner cancels the prompt
            self.assertFalse(r["ok"], name)
            self.assertNotIn(SECRET, json.dumps(r))
        r = self.call("credentials.get", "wrong", "wrong", "wrong", label=LABEL)
        self.assertFalse(r["ok"])
        self.assertNotIn(SECRET, json.dumps(r))
        self.assertTrue(self.call("credentials.get", PW, label=LABEL)["ok"])     # still there

    def test_an_app_without_the_group_is_refused_before_any_prompt(self):
        self.add(PW)
        for groups in ((), ("files",), ("firewall", "audit")):
            r = self.call("credentials.get", groups=groups, label=LABEL)    # no answers: a prompt would fail the test
            self.assertFalse(r["ok"])
            self.assertIn("service:credentials", r["detail"])

    def test_the_audit_log_names_the_action_and_the_app_never_a_label_or_secret(self):
        self.add(PW)
        self.call("credentials.get", PW, label=LABEL)
        self.call("credentials.get", None, label=LABEL)
        self.call("credentials.delete", PW, label=LABEL)
        log = b"".join(p.read_bytes() for p in Path(self.tmp.name).rglob("*") if p.is_file() and "audit" in p.name)
        self.assertIn(b"credential.get", log)
        self.assertIn(APP.encode(), log)
        self.scan()

    def test_errors_are_short_codes_that_carry_nothing_stored(self):
        self.add(PW)
        self.assertEqual(self.add(PW)["detail"], "exists")
        self.assertEqual(self.call("credentials.get", PW, label="nope")["detail"], "not-found")
        self.assertEqual(self.call("credentials.delete", PW, label="nope")["detail"], "not-found")

    def test_hostile_fields_are_refused_before_the_password_and_nothing_is_written(self):
        cases = [dict(label=""), dict(label="a\nb"), dict(label="x" * 81), dict(label="a\u202eb"),
                 dict(secret=""), dict(secret="s" * 1025), dict(username="u\x1b[2J"), dict(url="\u2066u"),
                 dict(notes="n" * 1001)]
        for bad in cases:
            args = {"label": "ok", "username": "", "secret": "s", "url": "", "notes": "", **bad}
            with self.subTest(bad=repr(bad)[:40]):
                try:
                    r = self.call("credentials.add", **args)             # no answers: refused before any prompt
                except ProtocolError:
                    continue                                             # too long: the protocol refuses it first
                self.assertFalse(r["ok"])
                self.assertEqual(r["detail"], "refused")
        self.assertFalse(self.paths.credentials_file.exists())
        self.assertFalse(self.paths.keyring_file.exists())

    def test_the_store_is_capped(self):
        dek = crypto.create_keyring(self.paths, self.master())
        doc = {"next": C.MAX_ENTRIES + 1, "entries": [{"id": i, "label": f"l{i}", "username": "", "secret": "s", "url": "",
                                                       "notes": ""} for i in range(1, C.MAX_ENTRIES + 1)]}
        C._save_doc(self.paths, dek, doc)
        self.assertEqual(self.add(PW, label="one-more")["detail"], "full")

    def test_a_blob_swapped_in_from_elsewhere_is_refused(self):
        self.add(PW)
        good = self.paths.credentials_file.read_bytes()
        self.paths.credentials_file.write_bytes(crypto.seal(os.urandom(32), C.PURPOSE, b'{"next":1,"entries":[]}'))
        self.assertEqual(self.call("credentials.list", PW)["detail"], "unavailable")
        self.paths.credentials_file.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
        self.assertEqual(self.call("credentials.get", PW, label=LABEL)["detail"], "unavailable")
        self.paths.credentials_file.write_bytes(good)
        self.assertTrue(self.call("credentials.get", PW, label=LABEL)["ok"])

    def test_an_empty_store_lists_nothing_without_making_a_keyring(self):
        r = self.call("credentials.list", PW)
        self.assertEqual(r["data"], {"entries": []})
        self.assertFalse(self.paths.keyring_file.exists())

    def test_the_credentials_file_holds_no_plaintext_json(self):
        self.add(PW)
        raw = self.paths.credentials_file.read_bytes()
        self.assertTrue(raw.startswith(crypto.MAGIC))
        self.assertNotIn(b"entries", raw)
        self.assertNotIn(b"label", raw)


# ====================================================== the Credential Manager app ====
class TestCredentialManagerApp(Env):
    def entry(self):
        from kos.office.pack_os import ENTRIES
        return next(e for e in ENTRIES if e.title == "Credential Manager")

    def run_app(self, keys, *answers):
        from kos.office.ui import FakeHost, run
        auth = self.authority(*answers)
        host = ServiceHost(self.paths, APP, frozenset({"credentials"}))

        def services(name, args):
            msg = validate_app_message({"cmd": "service", "id": 1, "name": name, "args": args}, "tui")
            return host.call(msg, auth)
        h = FakeHost(keys, services=services)
        e = self.entry()
        run(h, e.args["make"](h, e))
        return h

    def test_it_is_a_built_partial_app_asking_only_for_its_group(self):
        e = self.entry()
        self.assertEqual((e.scope, e.name, list(e.services)), ("partial", APP, ["credentials"]))
        m = Manifest.parse((ROOT / "apps" / APP / "manifest.json").read_bytes())
        self.assertEqual([p for p in m.permissions if p.startswith("service:")], ["service:credentials"])
        self.assertNotIn("network", m.permissions)

    def test_add_then_show_then_delete_through_the_real_services(self):
        keys = ["a", *"site", "enter", *"me", "enter", "enter", *SECRET, "enter",     # store (password 1)
                "escape", "r",                                                       # list (password 2)
                "enter"]                                                             # show (password 3)
        h = self.run_app(keys, PW, PW, PW)
        self.assertIn(SECRET, h.text)                                        # shown only on the reveal screen
        self.assertEqual(h.data, {})                                         # the app's own storage never held it
        h = self.run_app(["r"], PW)
        self.assertIn("site", h.text)
        self.assertNotIn(SECRET, h.text)                                     # the list never shows it
        h = self.run_app(["r", "d", "y"], PW, PW)
        self.assertEqual(self.call("credentials.list", PW)["data"]["entries"], [])
        self.scan()

    def test_the_secret_is_masked_while_typing(self):
        h = self.run_app(["a", *"site", "enter", "enter", "enter", *"HIDDENPLANT"])
        self.assertNotIn("HIDDENPLANT", h.text)
        self.assertIn("*" * len("HIDDENPLANT"), h.text)

    def test_a_refused_password_shows_a_refusal_and_stores_nothing(self):
        h = self.run_app(["a", *"site", "enter", "enter", "enter", *"s3", "enter"], None)
        self.assertIn("Refused", h.text)
        self.assertFalse(self.paths.credentials_file.exists())


if __name__ == "__main__":
    unittest.main()
