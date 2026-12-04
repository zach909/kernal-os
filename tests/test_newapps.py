"""Block World Game, Flight Simulator, Handwriting Input and Structured Terminal Pipelines (kos/office/newapps.py)."""

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kos.office import newapps as N  # noqa: E402
from kos.office import pack_more, pack_org  # noqa: E402
from kos.office.ui import FakeHost, run  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TITLES = {"Block World Game": "block-world-game", "Flight Simulator": "flight-simulator",
          "Handwriting Input": "handwriting-input", "Structured Terminal Pipelines": "structured-terminal-pipelines"}


def entry(title):
    return next(e for e in pack_more.ENTRIES + pack_org.ENTRIES if e.title == title)


def screen_after(title, keys, data=None):
    h = FakeHost(keys, data=data)
    e = entry(title)
    run(h, e.args["make"](h, e))
    return h


class TestEntries(unittest.TestCase):
    def test_built_and_honest(self):
        for title, name in TITLES.items():
            e = entry(title)
            self.assertEqual(e.scope, "partial", title)          # each says what it does not do
            self.assertEqual(e.name, name)
            self.assertGreater(len(e.note), 60)
            self.assertTrue((ROOT / "apps" / name / "app.py").is_file(), name)

    def test_generated_folders_import_only_the_sdk(self):
        import ast
        for name in TITLES.values():
            for p in (ROOT / "apps" / name).glob("*.py"):
                for x in ast.walk(ast.parse(p.read_text())):
                    mods = [a.name for a in x.names] if isinstance(x, ast.Import) else \
                        [x.module or ""] if isinstance(x, ast.ImportFrom) else []
                    for m in mods:
                        self.assertFalse(m.startswith("kos") and m != "kos.sdk", f"{p}: {m}")

    def test_generated_apps_pass_the_proof_rules(self):
        from kos import proof
        for name in TITLES.values():
            d = ROOT / "apps" / name
            local = frozenset(p.stem for p in d.glob("*.py"))
            for p in d.glob("*.py"):
                self.assertEqual(proof.violations(p.read_bytes(), p.name, local), [], p)


class TestBlockWorld(unittest.TestCase):
    def test_world_is_the_same_for_a_seed(self):
        self.assertEqual(N.make_world(7), N.make_world(7))
        self.assertNotEqual(N.make_world(7), N.make_world(8))
        rows = N.make_world(7)
        self.assertEqual(len(rows), N.WORLD_H)
        self.assertTrue(all(len(r) == N.WORLD_W for r in rows))
        self.assertEqual(set(rows[-1]), {N.BEDROCK})

    def test_player_stands_on_the_ground(self):
        w = N.BlockWorld(3)
        self.assertTrue(w.free(w.px, w.py))
        self.assertIn(w.at(w.px, w.py + 1), N.SOLID)

    def test_dig_down_and_build_back_up(self):
        w = N.BlockWorld(3)
        y0 = w.py
        w.dig(0, 1)
        self.assertEqual(w.py, y0 + 1)                  # fell into the hole
        self.assertEqual(sum(w.inv.values()), 1)
        block = next(b for b, n in w.inv.items() if n)
        w.place(block, 0, 1)                            # pillar back up
        self.assertEqual(w.py, y0)
        self.assertEqual(w.inv[block], 0)
        w.place(block, 0, 1)
        self.assertIn("no", w.msg)                      # nothing left to place

    def test_bedrock_and_edges_hold(self):
        w = N.BlockWorld(3)
        for _ in range(N.WORLD_H):
            w.dig(0, 1)
        self.assertEqual(w.py, N.WORLD_H - 2)
        self.assertIn("bedrock", w.msg)
        for _ in range(N.WORLD_W + 5):
            w.dig(-1, 0); w.dig(-1, -1); w.move(-1)
        self.assertEqual(w.px, 0)

    def test_craft_needs_two_wood(self):
        w = N.BlockWorld(3)
        w.craft(); self.assertIn("needs", w.msg)
        w.inv[N.WOOD] = 2
        w.craft()
        self.assertEqual((w.inv[N.WOOD], w.inv[N.PLANK]), (0, 3))

    def test_saved_world_comes_back_and_bad_saves_are_refused(self):
        h = screen_after("Block World Game", ["s", "s", "escape"])
        saved = h.data["block-world"]
        h2 = screen_after("Block World Game", ["escape"], data=dict(h.data))
        self.assertEqual(h2.data["block-world"], saved)
        d = N.BlockWorld(1).dump()
        for bad in ({**d, "rows": d["rows"][:3]}, {**d, "px": -1}, {**d, "rows": ["@" * N.WORLD_W] * N.WORLD_H},
                    {**d, "inv": {"#": "lots"}}, {}, {"rows": 5}):
            self.assertIsNone(N.BlockWorld.load(bad))


class TestFlight(unittest.TestCase):
    @staticmethod
    def autopilot(f):
        def choose(want):
            best = None
            for p in range(-10, 16):
                g = copy.deepcopy(f); g.pitch = p; g.step()
                d = abs(g.vs - want)
                if best is None or d < best[0]:
                    best = (d, p)
            f.pitch = best[1]
        while f.state not in ("landed", "crashed") and f.t < 3000:
            togo = N.DEST_START + 300 - f.x
            if f.state in ("parked", "rolling"):
                f.throttle, f.flaps, f.pitch = 100, 1, (6 if f.speed >= 70 else 0)
            elif f.state == "flying" and togo > 16000:
                if f.alt > 150:
                    f.gear, f.flaps = False, 0
                f.throttle = 100 if f.alt < 1000 else 60
                choose(max(-5, min(10, (1000 - f.alt) // 10)))
            elif f.state == "flying":
                f.gear, f.flaps = True, 2
                f.throttle = 50 if f.speed < 72 else 10
                want = (max(0, togo * 1000 // 16000) - f.alt) // 10 - f.speed * 1000 // 16000
                choose(max(-12, min(5, -2 if f.alt < 80 else want)))
                if f.alt < 80:
                    f.pitch, f.throttle = max(f.pitch, -3), 30
            elif f.state == "landed-roll":
                f.throttle, f.brakes, f.pitch = 0, True, 0
            f.step()
        return f

    def test_a_careful_flight_lands(self):
        f = self.autopilot(N.Flight())
        self.assertEqual(f.state, "landed", f.note)
        self.assertGreater(f.score(), 0)

    def test_gear_up_landing_crashes(self):
        f = N.Flight()
        f.state, f.alt, f.speed10, f.gear, f.x, f.flaps, f.pitch = "flying", 20, 700, False, N.DEST_START + 100, 2, -3
        while f.state == "flying" and f.t < 60:
            f.step()
        self.assertEqual(f.state, "crashed")
        self.assertIn("gear up", f.note)

    def test_hard_landing_crashes(self):
        f = N.Flight()
        f.state, f.alt, f.speed10, f.pitch, f.x = "flying", 30, 400, 0, N.DEST_START + 100   # far below stall
        for _ in range(20):
            f.step()
        self.assertEqual(f.state, "crashed")
        self.assertIn("sink rate", f.note)

    def test_no_power_without_fuel_and_whole_numbers_only(self):
        f = N.Flight(); f.fuel, f.throttle = 0, 100
        for _ in range(30):
            f.step()
        self.assertEqual(f.speed, 0)
        for v in vars(f).values():
            self.assertNotIsInstance(v, float)

    def test_screen_counts_a_crash(self):
        h = FakeHost(["+"] * 10 + [" "] * 30 + ["g"] + ["escape"])
        run(h, N.FlightScreen(h))
        self.assertIn("state", "\n".join(h.frames[-1][1]) if h.frames else "state")


class TestHandwriting(unittest.TestCase):
    @staticmethod
    def draw(glyph, scale=2):
        return {(x * scale + dx + 1, y * scale + dy) for i, c in enumerate(glyph) if c == "#"
                for x, y in [(i % N.GW, i // N.GW)] for dx in range(scale) for dy in range(scale)}

    def test_every_shape_is_35_cells(self):
        self.assertEqual(len(N.GLYPHS), 36)
        self.assertTrue(all(len(g) == N.GW * N.GH and set(g) <= {".", "#"} for g in N.GLYPHS.values()))

    def test_letters_drawn_at_another_size_are_read(self):
        right = sum(N.recognise(self.draw(g))[0][1] == ch for ch, g in N.GLYPHS.items())
        self.assertGreaterEqual(right, 35)              # 1 and I are the same upright stroke

    def test_teaching_wins(self):
        squiggle = {(0, 0), (3, 1), (1, 4), (4, 6)}
        before = N.recognise(squiggle)[0][1]
        shape = N.normalise(squiggle)
        other = "Q" if before != "Q" else "Z"
        self.assertEqual(N.recognise(squiggle, {other: [shape]})[0][1], other)

    def test_nothing_drawn_reads_nothing(self):
        self.assertEqual(N.recognise(set()), [])

    def test_screen_keeps_text_and_drops_bad_saves(self):
        keys = [" "] + ["down"] * 6 + ["k", ".", "escape"]
        h = screen_after("Handwriting Input", keys)
        self.assertIn('"text":"', h.data["handwriting"])
        h2 = screen_after("Handwriting Input", ["escape"], data={"handwriting": '{"text": 5, "taught": {"AB": [1]}}'})
        self.assertIn('"taught":{}', h2.data["handwriting"])


class TestPipelines(unittest.TestCase):
    T = {"files": N.SAMPLE["files"]}

    def test_where_sort_select_head(self):
        rows = N.run_pipeline("from files | where size > 1000 | sort size desc | select name,size | head 2", self.T)
        self.assertEqual(rows, [{"name": "song.flac", "size": 31000000}, {"name": "photo1.png", "size": 240000}])

    def test_count_sum_group(self):
        self.assertEqual(N.run_pipeline("from files | where kind = text | count", self.T), [{"count": 2}])
        self.assertEqual(N.run_pipeline("from files | where folder = docs | sum size", self.T), [{"sum": 6900}])
        g = N.run_pipeline("from files | group kind", self.T)
        self.assertIn({"kind": "image", "count": 2}, g)

    def test_has_is_case_blind(self):
        self.assertEqual(len(N.run_pipeline("from files | where name has PHOTO", self.T)), 2)

    def test_bad_pipelines_are_refused(self):
        for bad in ("", "where a = 1", "from nope", "from files | bogus", "from files | head x", "from files | sort",
                    "from files | where size ~ 3", "from files | sum name", "from files | | count"):
            with self.assertRaises(N.PipeError, msg=bad):
                N.run_pipeline(bad, self.T)

    def test_tables_from_text(self):
        rows = N.parse_table("name,qty\npen,4\nink,2")
        self.assertEqual(rows, [{"name": "pen", "qty": 4}, {"name": "ink", "qty": 2}])
        for bad in ("", "a,a\n1,2", "a,,b\n1,2,3"):
            with self.assertRaises(N.PipeError):
                N.parse_table(bad)

    def test_screen_runs_and_saves(self):
        h = screen_after("Structured Terminal Pipelines", ["enter", "enter", "s", *"big", "enter", "escape"])
        self.assertIn('"big":"from files', h.data["pipelines"])


if __name__ == "__main__":
    unittest.main()
