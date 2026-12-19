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
