"""suite/record.py: an app's screens and keys written down, the same every time, with nothing of the computer in them."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Record(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def record(self, app, *more, name="out"):
        out = Path(self.dir.name) / f"{name}.jsonl"
        r = subprocess.run([sys.executable, str(ROOT / "suite" / "record.py"), app, str(out), *more], capture_output=True, text=True,
                           timeout=120, env={**os.environ, "RECORD_CANARY": "canary-in-the-environment"})
        return r, out

    def test_sessions(self):
        r, out = self.record("calculator", "--sessions", "6")
        self.assertEqual(r.returncode, 0, r.stderr)
        sessions = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(sessions), 6)
        self.assertEqual(sessions[0]["start"][0], "Calculator")
        for s in sessions:
            for key, frame in s["steps"]:
                self.assertIsInstance(key, str)
                if frame != 0:                                    # 0: that key left the app
                    self.assertEqual(len(frame), 23)
                    self.assertTrue(all(len(row) <= 80 for row in frame))
        self.assertNotIn("canary-in-the-environment", out.read_text(encoding="utf-8"))

    def test_same_every_time(self):
        for app in ("calculator", "clock"):                       # the clock is held still
            a, b = self.record(app, "--sessions", "4", name="a")[1], self.record(app, "--sessions", "4", name="b")[1]
            self.assertEqual(a.read_bytes(), b.read_bytes(), app)

    def test_only_apps(self):
        for bad in ("no-such-app", "../kos", "calculator/../../kos"):
            r, out = self.record(bad)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("no KOS app", r.stderr)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
