"""The Debian hit list (kos/debapps.py) must name real KOS apps, with the scope their own list gives."""

import re
import sys
import unittest
from pathlib import Path

from kos import debapps

ROOT = Path(__file__).resolve().parent.parent


def known_scopes() -> dict:
    """app id -> scope, from the catalogue first, then the Store (the catalogue wins for an id in both)."""
    out = {}
    sys.path.insert(0, str(ROOT / "suite"))
    try:
        import store_data
    finally:
        sys.path.pop(0)
    for e in store_data.E:
        out[e["id"]] = "screen" if e["needs"] else "partial"
    for line in (ROOT / "docs/CATALOG_APP_LIST.md").read_text().splitlines():
        m = re.match(r"\|\s*\d+\s*\|[^|]*\|\s*`([a-z0-9-]+)`\s*\|\s*(full|partial|none)\s*\|", line)
        if m:
            out[m.group(1)] = {"none": "screen"}.get(m.group(2), m.group(2))
    return out


class TestHitList(unittest.TestCase):
    def test_every_app_is_real_with_its_real_scope(self):
        scopes = known_scopes()
        for app, (title, scope) in debapps.APPS.items():
            with self.subTest(app):
                self.assertIn(app, scopes, "not in the catalogue or the Store")
                self.assertEqual(scope, scopes[app])
                self.assertIn(scope, debapps.SCOPE_TEXT)
                self.assertTrue(title)

    def test_every_program_points_at_a_listed_app(self):
        for prog, app in debapps.PROGRAMS.items():
            self.assertIn(app, debapps.APPS, prog)
            self.assertEqual(prog, prog.lower(), prog)

    def test_lookup(self):
        self.assertEqual(debapps.lookup("org.gnome.Calculator"), "calculator")
        self.assertEqual(debapps.lookup("firefox-esr"), "browser")
        self.assertEqual(debapps.lookup("some-vendor-thing", "gimp"), "image-editor")
        self.assertIsNone(debapps.lookup("my-own-tool", "my-own-tool"))

    def test_read_desktop(self):
        self.assertEqual(debapps.read_desktop("[Desktop Entry]\nType=Application\nName=GIMP\nName[de]=X\n"
                                              "Exec=env GTK=1 /usr/bin/gimp-2.10 %U\n"),
                         {"name": "GIMP", "exe": "gimp-2.10"})
        self.assertIsNone(debapps.read_desktop("[Desktop Entry]\nName=Hidden\nNoDisplay=true\nExec=x\n"))
        self.assertIsNone(debapps.read_desktop("[Desktop Entry]\nType=Link\nName=Site\n"))
        self.assertIsNone(debapps.read_desktop("[Desktop Action new]\nName=Only an action\n"))
        self.assertIsNone(debapps.read_desktop("garbage \x00\xff"))


if __name__ == "__main__":
    unittest.main()
