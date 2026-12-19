"""Per-command permissions with encryption levels (kos/capability.py), and the proof gate that binds them."""

import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import capability, proof  # noqa: E402
from kos.capability import CapabilityError  # noqa: E402

GOOD = {"format": 1, "level": 3, "commands": {
    "save": [{"kind": "space", "name": "notes", "rights": ["read", "write"], "level": 3}],
    "open": [{"kind": "file", "name": "picked", "rights": ["read"], "level": 1}],
}}


def policy(d=None):
    return capability.parse(json.dumps(d or GOOD).encode())


def with_(change):
    d = json.loads(json.dumps(GOOD))
    change(d)
    return json.dumps(d).encode()


class TestPermissionFile(unittest.TestCase):
    def test_a_good_file_parses(self):
        p = policy()
        self.assertEqual(p.level, 3)
        self.assertEqual(set(p.commands), {"save", "open"})

    def test_hostile_files_are_refused(self):
        bad = {
            "write down": lambda d: d["commands"]["open"][0].update(rights=["write"]),
            "object above the app": lambda d: d["commands"]["open"][0].update(level=4),
            "wildcard name": lambda d: d["commands"]["open"][0].update(name="*"),
            "path as name": lambda d: d["commands"]["open"][0].update(name="../etc"),
            "decimal level": lambda d: d.update(level=2.5),
            "level too high": lambda d: d.update(level=8),
            "negative level": lambda d: d.update(level=-1),
            "boolean level": lambda d: d.update(level=True),
            "unknown right": lambda d: d["commands"]["open"][0].update(rights=["execute"]),
            "no rights": lambda d: d["commands"]["open"][0].update(rights=[]),
            "unknown kind": lambda d: d["commands"]["open"][0].update(kind="device"),
            "extra key": lambda d: d["commands"]["open"][0].update(extra=1),
            "listed twice": lambda d: d["commands"]["open"].append(dict(d["commands"]["open"][0])),
            "no commands": lambda d: d.update(commands={}),
            "bad command": lambda d: d["commands"].update({"Bad Name": []}),
            "extra top key": lambda d: d.update(admin=True),
            "wrong format": lambda d: d.update(format=2),
        }
        for why, change in bad.items():
            with self.subTest(why):
                with self.assertRaises(CapabilityError):
                    capability.parse(with_(change))
        for raw in (b"not json", b"[]", b"{}", b'{"format": 1, "level": NaN, "commands": {}}'):
            with self.assertRaises(CapabilityError):
                capability.parse(raw)


class TestRule(unittest.TestCase):
    def test_read_at_or_below_write_only_at_the_same_level(self):
        for app in range(8):
            for obj in range(8):
                self.assertEqual(capability.level_allows(app, obj, "read"), obj <= app)
                self.assertEqual(capability.level_allows(app, obj, "write"), obj == app)
        self.assertFalse(capability.level_allows(3, 3, "delete"))

    def test_both_the_level_and_the_list_must_allow(self):
        p = policy()
        self.assertTrue(capability.allowed(p, "save", "space", "notes", "write", 3))
        self.assertTrue(capability.allowed(p, "open", "file", "picked", "read", 1))
        self.assertFalse(capability.allowed(p, "open", "file", "picked", "read", 2))   # listed at 1, not 2
        self.assertFalse(capability.allowed(p, "save", "file", "picked", "read", 1))   # wrong command
        self.assertFalse(capability.allowed(p, "open", "file", "other", "read", 1))    # not listed
        self.assertFalse(capability.allowed(p, "open", "file", "picked", "write", 1))  # write down
        self.assertFalse(capability.allowed(p, "nothing", "space", "notes", "read", 3))
        for lvl in (-1, 8, "3", 3.0, None):
            self.assertFalse(capability.allowed(p, "save", "space", "notes", "read", lvl))


@unittest.skipUnless(__import__("kos.crypto", fromlist=["available"]).available(), "needs cryptography")
class TestLevelKeys(unittest.TestCase):
    def setUp(self):
        self.dek = os.urandom(32)

    def test_an_app_opens_its_level_and_below_and_nothing_above(self):
        high = capability.LevelRing(self.dek, 5)
        secret = high.seal(5, b"level five")
        self.assertEqual(high.open(5, secret), b"level five")
        for lvl in range(5):
            blob = capability.LevelRing(self.dek, lvl).seal(lvl, b"low %d" % lvl)
            self.assertEqual(high.open(lvl, blob), b"low %d" % lvl)            # reads down
        low = capability.LevelRing(self.dek, 2)
        with self.assertRaises(CapabilityError):
            low.open(5, secret)                                                  # never up

    def test_an_app_cannot_write_below_its_level(self):
        high = capability.LevelRing(self.dek, 5)
        with self.assertRaises(CapabilityError):
            high.seal(2, b"leak")
        # Even forging it by hand with the level-2 key it holds for reading fails the signature:
        from kos import crypto
        body = crypto._seal(high._open[2], b"kos-level:2", b"leak")
        forged = high._signer.sign(b"kos-level:2" + body) + body                 # signed at level 5
        with self.assertRaises(CapabilityError):
            capability.LevelRing(self.dek, 2).open(2, forged)

    def test_one_error_for_every_way_it_fails(self):
        ring = capability.LevelRing(self.dek, 3)
        blob = bytearray(ring.seal(3, b"x" * 40))
        flipped = bytearray(blob); flipped[-1] ^= 1
        sigflip = bytearray(blob); sigflip[0] ^= 1
        other = capability.LevelRing(os.urandom(32), 3).seal(3, b"x" * 40)
        msgs = set()
        for case in (bytes(flipped), bytes(sigflip), bytes(blob[:-5]), other, b"", bytes(blob[:10])):
            with self.assertRaises(CapabilityError) as e:
                ring.open(3, case)
            msgs.add(str(e.exception))
        with self.assertRaises(CapabilityError) as e:
            ring.open(2, bytes(blob))                                            # sealed at 3, opened as 2
        msgs.add(str(e.exception))
        self.assertEqual(msgs, {"refused"})

    def test_the_proof_constant_matches_the_code(self):
        from kos import proofs
        self.assertEqual(proofs._MAX_LEVEL, capability.MAX_LEVEL)


class TestProofGateBindsThePermissionFile(unittest.TestCase):
    CODE = {"app.py": b"def main():\n    return 0\n"}

    def test_a_valid_file_is_bound_into_the_proof(self):
        raw = json.dumps(GOOD).encode()
        made = json.loads(proof.make_proof({**self.CODE, "permissions.json": raw}, "python", "p"))
        self.assertEqual(len(made["permissions"]), 64)
        other = json.loads(proof.make_proof({**self.CODE, "permissions.json": raw + b" "}, "python", "p"))
        self.assertNotEqual(made["permissions"], other["permissions"])          # one byte changes the proof

    def test_an_invalid_file_cannot_be_proven(self):
        bad = with_(lambda d: d["commands"]["open"][0].update(rights=["write"]))
        with self.assertRaises(proof.ProofError) as e:
            proof.make_proof({**self.CODE, "permissions.json": bad}, "python", "p")
        self.assertIn("never down", str(e.exception))

    def test_an_app_without_the_file_proves_as_before(self):
        self.assertNotIn("permissions", json.loads(proof.make_proof(self.CODE, "python", "p")))


if __name__ == "__main__":
    unittest.main()


# --------------------------------------------------------------------- wired into shared folders ----
import tempfile  # noqa: E402

from kos.paths import Paths  # noqa: E402
from kos.permissions import Permissions  # noqa: E402
from kos.protocol import ProtocolError, validate_app_message  # noqa: E402
from kos.spaces import AppStorage, StorageError  # noqa: E402


def pol(level, commands):
    return capability.parse(json.dumps({"format": 1, "level": level, "commands": commands}).encode())


def entry(name, rights, level):
    return {"kind": "space", "name": name, "rights": rights, "level": level}


class TestSharedFoldersFollowLevelsAndCommands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.paths = Paths(Path(self.tmp.name))
        self.P = Permissions(self.paths)

    def store(self, name, perms, policy):
        return AppStorage(self.paths, name, perms, policy)

    def test_the_owner_creates_the_folder_at_its_own_level_and_works_only_through_listed_commands(self):
        owner = self.store("diary", ["owns:diary"], pol(3, {"write": [entry("diary", ["read", "write"], 3)],
                                                           "view": [entry("diary", ["read"], 3)]}))
        owner.vault("diary", "put", command="write").put("today", "secret")
        self.assertEqual(self.P.data_level("space:diary"), 3)
        self.assertEqual(owner.vault("diary", "get", command="view").get("today"), "secret")
        with self.assertRaises(StorageError):
            owner.vault("diary", "put", command="view")              # 'view' lists read only
        with self.assertRaises(StorageError):
            owner.vault("diary", "get", command="settings")          # not a listed command
        with self.assertRaises(StorageError):
            owner.vault("diary", "get")                              # no command named

    def test_a_lower_app_cannot_read_up_even_when_granted(self):
        self.store("diary", ["owns:diary"], pol(3, {"w": [entry("diary", ["write"], 3)]})) \
            .vault("diary", "put", command="w").put("k", "v")
        low = self.store("widget", ["uses:diary"], pol(1, {"show": [entry("diary", ["read"], 1)]}))
        self.P.grant("widget", "space:diary", "read")                # the old grant alone would let it in
        with self.assertRaises(StorageError) as e:
            low.vault("diary", "get", command="show")
        self.assertIn("level 3", str(e.exception))

    def test_a_higher_app_reads_down_but_cannot_write_down(self):
        self.store("notes", ["owns:notes"], pol(1, {"w": [entry("notes", ["write"], 1)]})) \
            .vault("notes", "put", command="w").put("k", "low")
        high = self.store("vault-app", ["uses:notes"], pol(4, {"read": [entry("notes", ["read"], 1)]}))
        self.P.grant("vault-app", "space:notes", "write")
        self.assertEqual(high.vault("notes", "get", command="read").get("k"), "low")
        with self.assertRaises(StorageError):
            high.vault("notes", "put", command="read")              # write down: refused whatever the grant says

    def test_an_app_without_a_policy_keeps_the_old_rules(self):
        owner = self.store("contacts-app", ["owns:contacts"], None)
        owner.vault("contacts", "put").put("r", "ann")
        self.assertEqual(self.P.data_level("space:contacts"), 0)

    def test_a_damaged_level_is_treated_as_the_top_level(self):
        self.store("diary", ["owns:diary"], pol(0, {"w": [entry("diary", ["write"], 0)]})) \
            .vault("diary", "put", command="w").put("k", "v")
        entries = json.loads(self.P.file.read_text())
        for e in entries:
            e["data_level"] = "0"
        self.P.file.write_text(json.dumps(entries))
        self.assertEqual(self.P.data_level("space:diary"), 7)


class TestProtocolCarriesTheCommand(unittest.TestCase):
    def test_a_plain_command_name_passes_and_hostile_ones_do_not(self):
        base = {"cmd": "vault", "op": "get", "id": 1, "key": "k", "space": "notes"}
        self.assertEqual(validate_app_message({**base, "command": "save"}, "tui")["command"], "save")
        for bad in ("Save", "a b", "../x", "", "x" * 40, 7, ["save"], "save\n"):
            with self.subTest(bad):
                with self.assertRaises(ProtocolError):
                    validate_app_message({**base, "command": bad}, "tui")
        self.assertNotIn("command", validate_app_message(base, "tui"))


class TestNamesCannotEndInANewline(unittest.TestCase):
    """'$' in a Python regex also matches before a final newline; JSON can carry one. Found 2026-12-19."""

    def test_every_name_the_protocol_takes_refuses_a_trailing_newline(self):
        cases = [
            {"cmd": "vault", "op": "get", "id": 1, "key": "k\n"},
            {"cmd": "vault", "op": "get", "id": 1, "key": "k", "space": "notes\n"},
            {"cmd": "vault", "op": "get", "id": 1, "key": "k", "command": "save\n"},
        ]
        for msg in cases:
            with self.subTest(msg):
                with self.assertRaises(ProtocolError):
                    validate_app_message(msg, "tui")

    def test_the_permission_file_and_the_storage_layer_refuse_it_too(self):
        with self.assertRaises(CapabilityError):
            capability.parse(with_(lambda d: d["commands"]["open"][0].update(name="picked\n")))
        with self.assertRaises(CapabilityError):
            capability.parse(json.dumps({"format": 1, "level": 0, "commands": {"save\n": []}}).encode())
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(StorageError):
                AppStorage(Paths(Path(td)), "a", ["owns:notes"]).vault("notes\n", "get")


class TestSdkNamesTheCommand(unittest.TestCase):
    def test_requests_inside_a_command_carry_its_name_and_outside_do_not(self):
        import socket
        from kos.sdk import App
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        app = App(a)
        seen = []
        f = b.makefile("rb")

        def round_trip(call):
            import threading
            t = threading.Thread(target=call)
            t.start()
            msg = json.loads(f.readline())
            seen.append(msg)
            b.sendall(json.dumps({"cmd": "vault", "id": msg["id"], "ok": True, "detail": "", "keys": []}).encode() + b"\n")
            t.join(5)

        with app.command("save"):
            round_trip(lambda: app.vault_keys(space="notes"))
            with app.command("export"):
                round_trip(lambda: app.vault_keys(space="notes"))
            round_trip(lambda: app.vault_keys(space="notes"))
        round_trip(lambda: app.vault_keys(space="notes"))
        self.assertEqual([m.get("command") for m in seen], ["save", "export", "save", None])
        for m in seen:
            validate_app_message(m, "tui")
