"""Chemistry: the DNA-style hormone profile on each contact, kept private to the Contacts app."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kos.office import chemistry  # noqa: E402
from kos.office.catalog import BY_NAME, build  # noqa: E402
from kos.office.ui import FakeHost, run  # noqa: E402
from kos.paths import Paths  # noqa: E402
from kos.permissions import Permissions  # noqa: E402
from kos.spaces import AppStorage  # noqa: E402

ADD_ANN = ["a", "enter", *"Ann", "enter", "ctrl-s"]


class TestNickname(unittest.TestCase):
    def test_empty_has_no_nickname(self):
        self.assertEqual(chemistry.nickname({}), "")
        self.assertEqual(chemistry.nickname({"drive": 0}), "")

    def test_strongest_names_and_close_runner_up_adds_a_streak(self):
        self.assertEqual(chemistry.nickname({"drive": 9, "bond": 6}), "The Chaser, with a streak of Hugger")
        self.assertEqual(chemistry.nickname({"drive": 9, "bond": 2}), "The Chaser")

    def test_ties_go_to_the_earlier_trait(self):
        self.assertEqual(chemistry.nickname({"bond": 5, "drive": 5}), "The Chaser, with a streak of Hugger")

    def test_every_trait_is_whole_and_unique(self):
        keys = [t[0] for t in chemistry.TRAITS]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(chemistry.strand(7), "█" * 7 + "░" * 3)


class TestContactsChemistry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = Paths(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def host(self, name, keys=(), **kw):
        from suite.gen import manifest
        e = BY_NAME[name]
        return FakeHost(keys, storage=AppStorage(self.paths, name, manifest(e)["permissions"]), **kw), e

    def test_set_levels_from_the_contact_page(self):
        keys = ADD_ANN + ["enter", "c", "8", "down", "down", "6", "down", "down", "down", "down", "down", "t", "escape"]
        h, e = self.host("contact-manager", keys)
        run(h, build(h, e))
        saved = json.loads(h.data[chemistry.KEY])
        (cid, lv), = saved.items()
        self.assertEqual(lv, {"drive": 8, "bond": 6, "rush": 10})
        # the detail page shows the DNA badge with the caricature
        self.assertIn("Chemistry: The Thrill-seeker, with a streak of Chaser", h.text)
        self.assertIn("c chemistry", h.text)
        # the chemistry screen itself was drawn as a helix with friendly names and real ones
        screens = "\n".join("\n".join(f[1]) for f in h.frames)
        self.assertIn("Drive", screens); self.assertIn("dopamine", screens); self.assertIn("╳╳", screens)

    def test_arrows_and_clear(self):
        h, e = self.host("contact-manager", ADD_ANN + ["enter", "c", "right", "right", "right", "left", "down", "5", "x"])
        run(h, build(h, e))
        self.assertEqual(json.loads(h.data[chemistry.KEY]), {"1": {"drive": 1}})

    def test_chemistry_never_reaches_the_shared_contacts_folder(self):
        h, e = self.host("contact-manager", ADD_ANN + ["enter", "c", "9"])
        run(h, build(h, e))
        shared = self.paths.state.joinpath("spaces", "contacts")
        self.assertTrue(shared.joinpath("records").exists())
        for f in shared.rglob("*"):
            if f.is_file():
                self.assertNotIn("drive", f.read_text(errors="ignore"))
        self.assertNotIn("chemistry", [f.name for f in shared.iterdir()])
        # another app given read access to contacts still sees no chemistry
        Permissions(self.paths).grant("email-client", "space:contacts", "read")
        mh, _ = self.host("email-client")
        self.assertIsNone(mh.get(chemistry.KEY, space="contacts"))

    def test_deleting_a_contact_deletes_its_chemistry(self):
        h, e = self.host("contact-manager", ADD_ANN + ["enter", "c", "9", "escape", "escape", "d", "y"])
        run(h, build(h, e))
        self.assertEqual(json.loads(h.data[chemistry.KEY]), {})

    def test_other_record_apps_are_unchanged(self):
        from kos.office.specs import S
        self.assertIsNone(S["team"].profile)
        self.assertIsNone(S["team"].badge)


if __name__ == "__main__":
    unittest.main()
