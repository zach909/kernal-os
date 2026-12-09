"""Four catalogue apps that used to be screens only: Block World Game, Flight Simulator, Handwriting
Input and Structured Terminal Pipelines.

Each is turn-based (KOS apps get no timer), uses whole numbers only, keeps its data in the app's own vault
and touches nothing outside it. `suite/split.py` copies what each one needs into its own `apps/NAME`
folder; the entries live in pack_more.py (games, input) and pack_org.py (pipelines)."""

from __future__ import annotations

import random

from .ui import Message, Prompt, Screen, Store

# ============================================================ Block World Game ====
# A side view of a world made of blocks. Walk, jump, dig and build, one key per move. Gravity is applied after
# every move, so nothing ever needs a clock.
AIR, GRASS, DIRT, STONE, ORE, WOOD, LEAF, PLANK, BEDROCK = " ", '"', ".", "#", "*", "|", "%", "=", "X"
SOLID = {GRASS, DIRT, STONE, ORE, WOOD, PLANK, BEDROCK}
DIGGABLE = {GRASS, DIRT, STONE, ORE, WOOD, LEAF, PLANK}
DROPS = {GRASS: DIRT, LEAF: None}              # what a dug block gives you (default: itself)
PLACEABLE = [DIRT, STONE, WOOD, PLANK]
BLOCK_NAMES = {DIRT: "dirt", STONE: "stone", WOOD: "wood", PLANK: "planks", ORE: "ore"}
WORLD_W, WORLD_H = 96, 20
MAX_FALL = WORLD_H


def make_world(seed: int) -> list:
    """Rows of characters, row 0 at the top. Rolling hills, stone below, ore pockets, trees, bedrock floor."""
    rng = random.Random(seed)
    rows = [[AIR] * WORLD_W for _ in range(WORLD_H)]
    ground, heights = WORLD_H // 2, []
    for x in range(WORLD_W):
        ground = max(5, min(WORLD_H - 5, ground + rng.choice((-1, 0, 0, 0, 1))))
        heights.append(ground)
        for y in range(ground, WORLD_H):
            depth = y - ground
            rows[y][x] = GRASS if depth == 0 else DIRT if depth < 3 else STONE
            if depth >= 4 and rng.randrange(14) == 0:
                rows[y][x] = ORE
        rows[WORLD_H - 1][x] = BEDROCK
    x = 4
    while x < WORLD_W - 4:
        if rng.randrange(5) == 0:
            top = heights[x]
            for y in range(top - 3, top):
                rows[y][x] = WOOD
            for dx in (-1, 0, 1):
                for y in (top - 5, top - 4):
                    if rows[y][x + dx] == AIR:
                        rows[y][x + dx] = LEAF
            x += 4
        x += 1
    return ["".join(r) for r in rows]


class BlockWorld:
    def __init__(self, seed: int = 1, rows=None, px=None, py=None, inv=None):
        self.seed = seed
        self.rows = [list(r) for r in (rows or make_world(seed))]
        if px is None:
            px = WORLD_W // 2
            py = next(y for y in range(WORLD_H) if self.rows[y][px] in SOLID) - 1
        self.px, self.py = px, py
        self.inv = dict(inv or {})
        self.msg = ""

    def at(self, x, y):
        if not (0 <= x < WORLD_W) or y >= WORLD_H:
            return BEDROCK
        if y < 0:
            return AIR
        return self.rows[y][x]

    def free(self, x, y):
        return self.at(x, y) not in SOLID

    def fall(self):
        n = 0
        while self.free(self.px, self.py + 1) and n < MAX_FALL:
            self.py += 1; n += 1
        if n >= 4:
            self.msg = f"fell {n} blocks"

    def move(self, dx):
        x = self.px + dx
        if self.free(x, self.py) and self.free(x, self.py - 1):
            self.px = x
        elif self.free(x, self.py - 1) and self.free(x, self.py - 2) and self.free(self.px, self.py - 1):
            self.px, self.py = x, self.py - 1          # step up one block
        else:
            self.msg = "blocked"
        self.fall()

    def jump(self):
        if self.free(self.px, self.py + 1):
            self.msg = "you can only jump from the ground"; return
        up = 0
        while up < 2 and self.free(self.px, self.py - 1) and self.free(self.px, self.py - 2):
            self.py -= 1; up += 1
        self.msg = "jumped" if up else "no room to jump"

    def dig(self, dx, dy):
        x, y = self.px + dx, self.py + dy
        b = self.at(x, y)
        if b == BEDROCK:
            self.msg = "bedrock cannot be dug"; return
        if b not in DIGGABLE:
            self.msg = "nothing to dig there"; return
        self.rows[y][x] = AIR
        got = DROPS.get(b, b)
        if got:
            self.inv[got] = self.inv.get(got, 0) + 1
            self.msg = f"got 1 {BLOCK_NAMES.get(got, got)}"
        else:
            self.msg = "the leaves crumble"
        self.fall()

    def place(self, block, dx, dy):
        if self.inv.get(block, 0) <= 0:
            self.msg = f"no {BLOCK_NAMES.get(block, block)} left"; return
        if (dx, dy) == (0, 1):                          # under your own feet: hop up and build a pillar
            if self.py < 2 or not self.free(self.px, self.py - 1):
                self.msg = "no headroom to build up"; return
            x, y = self.px, self.py
            self.py -= 1
        else:
            x, y = self.px + dx, self.py + dy
            if not (0 <= x < WORLD_W and 0 <= y < WORLD_H - 1) or self.at(x, y) != AIR:
                self.msg = "something is already there"; return
        self.rows[y][x] = block
        self.inv[block] -= 1
        self.msg = f"placed {BLOCK_NAMES.get(block, block)}"
        self.fall()

    def craft(self):
        """Two wood make three planks."""
        if self.inv.get(WOOD, 0) < 2:
            self.msg = "crafting planks needs 2 wood"; return
        self.inv[WOOD] -= 2
        self.inv[PLANK] = self.inv.get(PLANK, 0) + 3
        self.msg = "crafted 3 planks"

    def view(self, w, h):
        left = max(0, min(WORLD_W - w, self.px - w // 2))
        top = max(0, min(WORLD_H - h, self.py - h // 2))
        out = []
        for y in range(top, min(WORLD_H, top + h)):
            row = self.rows[y][left:left + w]
            if y == self.py and left <= self.px < left + w:
                row = row[:self.px - left] + ["@"] + row[self.px - left + 1:]
            out.append("".join(row))
        return out

    def dump(self):
        return {"seed": self.seed, "rows": ["".join(r) for r in self.rows], "px": self.px, "py": self.py, "inv": self.inv}

    @classmethod
    def load(cls, d):
        try:
            rows = d["rows"]
            if len(rows) != WORLD_H or any(len(r) != WORLD_W for r in rows):
                return None
            allowed = {AIR, GRASS, DIRT, STONE, ORE, WOOD, LEAF, PLANK, BEDROCK}
            if any(c not in allowed for r in rows for c in r):
                return None
            px, py = int(d["px"]), int(d["py"])
            if not (0 <= px < WORLD_W and 0 <= py < WORLD_H):
                return None
            inv = {k: int(v) for k, v in dict(d.get("inv", {})).items() if k in BLOCK_NAMES and 0 <= int(v) < 100000}
            return cls(int(d.get("seed", 1)), rows, px, py, inv)
        except (KeyError, TypeError, ValueError):
            return None


class BlockWorldScreen(Screen):
    title = "Block World"
    help = "arrows walk/jump   a/d/s/w dig   z/x/c place   1-4 pick block   p craft   n new   Esc save+leave"
    KEY = "block-world"

    def __init__(self, host, seed=None):
        self.store = Store(host)
        saved = self.store.load(self.KEY)
        self.world = BlockWorld.load(saved) if isinstance(saved, dict) else None
        if self.world is None:
            self.world = BlockWorld(seed if seed is not None else random.randrange(1, 1000000))
        self.pick = 0

    def save(self):
        self.store.save(self.KEY, self.world.dump())

    def render(self, w, h):
        wd = self.world
        inv = "  ".join(f"{i + 1}:{BLOCK_NAMES[b]} {wd.inv.get(b, 0)}" + ("<" if i == self.pick else "")
                        for i, b in enumerate(PLACEABLE))
        body = wd.view(max(10, w - 4), max(5, h - 5))
        return [f"  {inv}   ore {wd.inv.get(ORE, 0)}", ""] + ["  " + r for r in body] + ["", "  " + wd.msg]

    def key(self, k):
        wd = self.world
        wd.msg = ""
        block = PLACEABLE[self.pick]
        if k == "escape":
            self.save(); return ("pop", None)
        if k == "left": wd.move(-1)
        elif k == "right": wd.move(1)
        elif k == "up": wd.jump()
        elif k == "down": wd.fall()
        elif k == "a": wd.dig(-1, 0)
        elif k == "d": wd.dig(1, 0)
        elif k == "s": wd.dig(0, 1)
        elif k == "w": wd.dig(0, -1)
        elif k == "z": wd.place(block, -1, 0)
        elif k == "x": wd.place(block, 1, 0)
        elif k == "c": wd.place(block, 0, 1)
        elif k == "p": wd.craft()
        elif k in ("1", "2", "3", "4"): self.pick = int(k) - 1
        elif k == "n":
            self.world = BlockWorld(random.randrange(1, 1000000)); self.world.msg = "a new world"
        else:
            return None
        self.save()
        return None


def make_block_world(host, e=None):
    return BlockWorldScreen(host)


# ============================================================ Flight Simulator ====
# One key press is one second of flight. Units are whole numbers: metres, metres per second, kilograms of fuel.
RUNWAY_START, RUNWAY_LEN = 0, 3000              # the runway you leave from
DEST_START = 60000                              # the runway you land on starts 60 km away
STALL = 55                                      # m/s; slower than this (+10 with no flaps) the wing gives up
FLIGHT_KEY = "flight-sim"


class Flight:
    def __init__(self):
        self.x, self.alt, self.speed10, self.vs = 0, 0, 0, 0
        self.throttle, self.pitch, self.flaps, self.gear = 0, 0, 1, True
        self.fuel, self.t, self.brakes = 4000, 0, False
        self.state, self.note = "parked", "throttle up (+) to roll, pull up (up) past 70 m/s to lift off"

    @property
    def speed(self):
        return self.speed10 // 10

    def stall_speed(self):
        return STALL + (0 if self.flaps else 10)

    def on_runway(self):
        return RUNWAY_START <= self.x <= RUNWAY_START + RUNWAY_LEN or DEST_START <= self.x <= DEST_START + RUNWAY_LEN

    def step(self):
        """One second. Integer physics: thrust minus drag changes speed; pitch and lift change height."""
        if self.state in ("landed", "crashed"):
            return
        self.t += 1
        power = self.throttle if self.fuel > 0 else 0
        self.fuel = max(0, self.fuel - (power + 19) // 20)
        # all in tenths of a metre per second, per second
        thrust = power * 3 // 10                                    # full power: +3 m/s each second
        drag = self.speed * self.speed // 450 + self.flaps * 2 + (2 if self.gear else 0)
        if self.alt == 0 and self.brakes:
            drag += 8
        climb_cost = self.pitch * 2 if self.alt > 0 else 0         # climbing trades speed for height
        self.speed10 = max(0, self.speed10 + thrust - drag - climb_cost)
        stall = self.stall_speed()
        if self.alt == 0 and self.speed < 70 and self.state != "flying":
            self.vs = 0                                             # still rolling
        elif self.speed < stall:
            self.vs = max(-40, self.vs - 3)                         # stalled: the nose drops and you sink
            self.note = "STALL - push the nose down and add power"
        else:
            lift = (self.speed - stall) * (self.pitch + 2) // 12 + self.flaps
            self.vs = max(-30, min(25, lift - 2))
        self.x += self.speed
        self.alt += self.vs
        if self.alt > 0 and self.state != "flying":
            self.state, self.note = "flying", "airborne: raise the gear (g) and flaps (f), climb, then fly to the far runway"
        if self.alt <= 0:
            self.alt = 0
            if self.state == "flying":
                self.touchdown()
            if self.state == "landed-roll" and self.speed == 0:
                self.state = "landed"
                self.note = "stopped. Well flown." if DEST_START <= self.x <= DEST_START + RUNWAY_LEN else "stopped."
            elif self.state == "parked" and self.speed > 0:
                self.state = "rolling"
            if self.state in ("rolling", "landed-roll") and not self.on_runway():
                self.state, self.note = "crashed", "ran off the end of the runway"
        if self.alt > 9000:
            self.alt, self.vs = 9000, 0

    def touchdown(self):
        sink = -self.vs
        problems = []
        if sink > 4: problems.append(f"sink rate {sink} m/s (4 or less)")
        if self.speed > 85: problems.append(f"speed {self.speed} m/s (85 or less)")
        if not self.gear: problems.append("gear up")
        if self.pitch < -4: problems.append(f"nose down {self.pitch} (-4 or more)")
        if not self.on_runway(): problems.append("not on a runway")
        if problems:
            self.state, self.note = "crashed", "crashed: " + ", ".join(problems)
        else:
            self.state, self.vs = "landed-roll", 0
            self.note = "touchdown! brakes (b) and idle (-) to stop on the runway"

    def score(self):
        """A landing at the destination: higher is better; fuel left and a soft landing count."""
        if self.state != "landed" or not (DEST_START <= self.x <= DEST_START + RUNWAY_LEN):
            return 0
        return 1000 + self.fuel - self.t // 10


class FlightScreen(Screen):
    title = "Flight Simulator"
    help = "Space 1 s   t 10 s   +/- throttle   up/down pitch   f flaps   g gear   b brakes   r restart   Esc leave"

    def __init__(self, host):
        self.store = Store(host)
        self.f = Flight()

    def profile(self, w):
        """A side view: you, the ground and both runways, scaled to fit."""
        span = DEST_START + RUNWAY_LEN + 2000
        cells = max(10, w)
        ground = ["_"] * cells
        for start in (RUNWAY_START, DEST_START):
            for c in range(start * cells // span, min(cells, (start + RUNWAY_LEN) * cells // span + 1)):
                ground[c] = "="
        sky = [" "] * cells
        col = min(cells - 1, max(0, self.f.x * cells // span))
        rows = []
        level = min(4, self.f.alt // 300)
        for r in range(4, 0, -1):
            line = sky[:]
            if level == r:
                line[col] = ">"
            rows.append("".join(line))
        g = ground[:]
        if level == 0:
            g[col] = ">"
        rows.append("".join(g))
        return rows

    def render(self, w, h):
        f = self.f
        best = self.store.load(FLIGHT_KEY, {}) or {}
        to_go = DEST_START - f.x
        return [
            "",
            f"  time {f.t:>4} s    state {f.state}",
            f"  altitude {f.alt:>5} m   climb {f.vs:>4} m/s   speed {f.speed:>3} m/s (stall {f.stall_speed()})",
            f"  throttle {f.throttle:>3}%   pitch {f.pitch:>3}   flaps {f.flaps}   gear {'down' if f.gear else 'up'}"
            f"   brakes {'on' if f.brakes else 'off'}   fuel {f.fuel} kg",
            f"  destination runway {'behind you' if to_go < 0 else str(to_go) + ' m ahead'}",
            "",
        ] + ["  " + r for r in self.profile(max(20, w - 6))] + [
            "",
            "  " + f.note,
            "",
            f"  best landing score {best.get('best', 0)}   landings {best.get('landings', 0)}   crashes {best.get('crashes', 0)}",
        ]

    def finish(self):
        f = self.f
        d = self.store.load(FLIGHT_KEY, {}) or {}
        if not isinstance(d, dict):
            d = {}
        if f.state == "crashed":
            d["crashes"] = d.get("crashes", 0) + 1
        elif f.state == "landed" and f.score():
            d["landings"] = d.get("landings", 0) + 1
            d["best"] = max(d.get("best", 0), f.score())
        self.store.save(FLIGHT_KEY, d)

    def advance(self, n):
        f = self.f
        for _ in range(n):
            before = f.state
            f.step()
            if f.state != before and f.state in ("landed", "crashed"):
                self.finish(); break

    def key(self, k):
        f = self.f
        if k == "escape": return ("pop", None)
        if k == "r": self.f = Flight(); return None
        if f.state in ("landed", "crashed"): return None
        if k in ("+", "="): f.throttle = min(100, f.throttle + 10)
        elif k in ("-", "_"): f.throttle = max(0, f.throttle - 10)
        elif k == "up": f.pitch = min(15, f.pitch + 1)
        elif k == "down": f.pitch = max(-10, f.pitch - 1)
        elif k == "f": f.flaps = (f.flaps + 1) % 3
        elif k == "g":
            if f.alt == 0 and f.gear:
                f.note = "the gear cannot come up on the ground"
            else:
                f.gear = not f.gear
        elif k == "b": f.brakes = not f.brakes
        elif k == " ": self.advance(1)
        elif k == "t": self.advance(10)
        return None


def make_flight(host, e=None):
    return FlightScreen(host)


# ============================================================ Handwriting Input ====
# Draw a character on a grid with the keys, and it is read by comparing the drawing with 5x7 letter shapes
# (and any samples you taught it). The text you write is kept in the app.
GLYPHS = {
    "0": ".###.#...##..###.#.###..##...#.###.", "1": "..#...##....#....#....#....#...###.",
    "2": ".###.#...#....#...#...#...#...#####", "3": "####.....#....#.###.....#....#####.",
    "4": "...#...##..#.#.#..#.#####...#....#.", "5": "######....####.....#....##...#.###.",
    "6": "..##..#...#....####.#...##...#.###.", "7": "#####....#...#...#...#....#....#...",
    "8": ".###.#...##...#.###.#...##...#.###.", "9": ".###.#...##...#.####....#...#..##..",
    "A": ".###.#...##...#######...##...##...#", "B": "####.#...##...#####.#...##...#####.",
    "C": ".###.#...##....#....#....#...#.###.", "D": "###..#..#.#...##...##...##..#.###..",
    "E": "######....#....####.#....#....#####", "F": "######....#....####.#....#....#....",
    "G": ".###.#...##....#.####...##...#.####", "H": "#...##...##...#######...##...##...#",
    "I": ".###...#....#....#....#....#...###.", "J": "..###...#....#....#....#.#..#..##..",
    "K": "#...##..#.#.#..##...#.#..#..#.#...#", "L": "#....#....#....#....#....#....#####",
    "M": "#...###.###.#.##...##...##...##...#", "N": "#...###..##.#.##..###...##...##...#",
    "O": ".###.#...##...##...##...##...#.###.", "P": "####.#...##...#####.#....#....#....",
    "Q": ".###.#...##...##...##.#.##..#..##.#", "R": "####.#...##...#####.#.#..#..#.#...#",
    "S": ".####.....#.....###.....#....#####.", "T": "#####..#....#....#....#....#....#..",
    "U": "#...##...##...##...##...##...#.###.", "V": "#...##...##...##...##...#.#.#...#..",
    "W": "#...##...##...##.#.##.#.##.#.#.#.#.", "X": "#...##...#.#.#...#...#.#.#...##...#",
    "Y": "#...##...#.#.#...#....#....#....#..", "Z": "#####....#...#...#...#...#....#####",
}
GW, GH = 5, 7
GRID = 15                                        # the drawing grid is GRID x GRID cells
HW_KEY = "handwriting"


def normalise(cells: set) -> str:
    """Crop the drawing to its bounding box and scale it onto 5x7, nearest cell. '' if nothing is drawn."""
    if not cells:
        return ""
    xs = [x for x, _ in cells]; ys = [y for _, y in cells]
    x0, y0, x1, y1 = min(xs), min(ys), max(xs), max(ys)
    w, h = x1 - x0 + 1, y1 - y0 + 1
    out = []
    for gy in range(GH):
        for gx in range(GW):
            # every drawing cell that lands in this glyph cell turns it on
            sx0, sx1 = x0 + gx * w // GW, x0 + ((gx + 1) * w - 1) // GW
            sy0, sy1 = y0 + gy * h // GH, y0 + ((gy + 1) * h - 1) // GH
            on = any((x, y) in cells for x in range(sx0, max(sx0, sx1) + 1) for y in range(sy0, max(sy0, sy1) + 1))
            out.append("#" if on else ".")
    if w * 3 < h:                                # a thin upright stroke is a 1 or an I: keep it centred
        out = []
        for gy in range(GH):
            sy0, sy1 = y0 + gy * h // GH, y0 + ((gy + 1) * h - 1) // GH
            on = any((x, y) in cells for x in range(x0, x1 + 1) for y in range(sy0, max(sy0, sy1) + 1))
            out += [".", ".", "#" if on else ".", ".", "."]
    return "".join(out)


def similarity(a: str, b: str) -> int:
    """Cells that agree, with a near miss (a lit cell next to a lit cell) counting half: out of 2 * 35."""
    score = 0
    for i, (p, q) in enumerate(zip(a, b)):
        if p == q:
            score += 2
        elif p == "#":
            x, y = i % GW, i // GW
            near = any(0 <= x + dx < GW and 0 <= y + dy < GH and b[(y + dy) * GW + x + dx] == "#"
                       for dx in (-1, 0, 1) for dy in (-1, 0, 1))
            score += 1 if near else 0
    return score


def recognise(cells: set, taught=None) -> list:
    """[(score, char)] best first. Your own samples are compared too, so teaching a shape improves it."""
    shape = normalise(cells)
    if not shape:
        return []
    cands = [(similarity(shape, g), ch) for ch, g in GLYPHS.items()]
    for ch, samples in (taught or {}).items():
        for s in samples:
            if isinstance(s, str) and len(s) == GW * GH:
                cands.append((similarity(shape, s) + 1, ch))   # a taught sample wins a tie
    best = {}
    for sc, ch in cands:
        best[ch] = max(best.get(ch, 0), sc)
    return sorted(((sc, ch) for ch, sc in best.items()), key=lambda t: (-t[0], t[1]))


class HandwritingScreen(Screen):
    title = "Handwriting Input"
    help = ("arrows move   Space pen up/down   Enter read it   k keep   e erase   . space   "
            "Backspace delete   T teach   Esc leave")

    def __init__(self, host):
        self.store = Store(host)
        d = self.store.load(HW_KEY, {}) or {}
        self.text = str(d.get("text", ""))[:2000] if isinstance(d, dict) else ""
        taught = d.get("taught", {}) if isinstance(d, dict) else {}
        self.taught = {k: [s for s in v if isinstance(s, str)][:20] for k, v in taught.items()
                       if isinstance(k, str) and len(k) == 1 and isinstance(v, list)} if isinstance(taught, dict) else {}
        self.cells, self.cx, self.cy, self.pen = set(), GRID // 2, GRID // 2, False
        self.guesses, self.msg = [], ""

    def save(self):
        self.store.save(HW_KEY, {"text": self.text, "taught": self.taught})

    def render(self, w, h):
        out = ["", "  " + ("pen DOWN - moving draws" if self.pen else "pen up - Space puts it down"), ""]
        for y in range(GRID):
            row = ""
            for x in range(GRID):
                c = "#" if (x, y) in self.cells else "."
                row += f"[{c}]" if (x, y) == (self.cx, self.cy) else f" {c} "
            out.append("  " + row)
        g = "   ".join(f"{ch} ({sc * 100 // (2 * GW * GH)}%)" for sc, ch in self.guesses[:3])
        out += ["", "  reads as: " + (g or "-"), "  text: " + self.text[-60:] + "_", "", "  " + self.msg]
        return out

    def keep(self, ch):
        self.text = (self.text + ch)[-2000:]
        self.cells, self.guesses = set(), []
        self.save()

    def key(self, k):
        self.msg = ""
        if k == "escape":
            self.save(); return ("pop", None)
        moves = {"left": (-1, 0), "right": (1, 0), "up": (0, -1), "down": (0, 1)}
        if k in moves:
            dx, dy = moves[k]
            self.cx = max(0, min(GRID - 1, self.cx + dx)); self.cy = max(0, min(GRID - 1, self.cy + dy))
            if self.pen:
                self.cells.add((self.cx, self.cy))
        elif k == " ":
            self.pen = not self.pen
            if self.pen:
                self.cells.add((self.cx, self.cy))
        elif k == "enter":
            self.guesses = recognise(self.cells, self.taught)
            self.msg = "nothing drawn" if not self.guesses else "k keeps the first guess, or type the right character"
        elif k == "k":
            if not self.guesses:
                self.guesses = recognise(self.cells, self.taught)
            if self.guesses:
                self.keep(self.guesses[0][1])
        elif k == "e":
            self.cells, self.guesses = set(), []
        elif k == ".":
            self.keep(" ")
        elif k == "backspace":
            self.text = self.text[:-1]; self.save()
        elif k == "T":
            if not self.cells:
                self.msg = "draw the character first, then press T"; return None
            shape = normalise(self.cells)

            def taught(ch):
                ch = ch.strip().upper()[:1]
                if not ch or ch not in GLYPHS:
                    return ("push", Message("Teach", ["Only 0-9 and A-Z can be taught."]))
                self.taught.setdefault(ch, []).append(shape)
                self.taught[ch] = self.taught[ch][-20:]
                self.keep(ch)
                return None
            return ("push", Prompt("Teach", "Which character did you draw? (0-9 or A-Z)", "", taught))
        elif len(k) == 1 and k.upper() in GLYPHS and self.guesses:
            self.keep(k.upper())                  # the reading was wrong: you typed the right one
        return None


def make_handwriting(host, e=None):
    return HandwritingScreen(host)


# ============================================================ Structured Terminal Pipelines ====
# Tables of records, and pipelines of stages joined by |. Each stage takes rows and gives rows, never text.
PIPE_KEY = "pipelines"
MAX_ROWS, MAX_COLS, MAX_TABLES = 5000, 30, 50
SAMPLE = {"files": [
    {"name": "notes.txt", "kind": "text", "size": 1200, "folder": "docs"},
    {"name": "budget.csv", "kind": "table", "size": 5400, "folder": "docs"},
    {"name": "photo1.png", "kind": "image", "size": 240000, "folder": "pictures"},
    {"name": "photo2.png", "kind": "image", "size": 198000, "folder": "pictures"},
    {"name": "song.flac", "kind": "audio", "size": 31000000, "folder": "music"},
    {"name": "todo.md", "kind": "text", "size": 300, "folder": "docs"},
]}
STAGES = "from TABLE | where COL =|!=|>|<|>=|<=|has VALUE | sort COL [desc] | select A,B | head N | count | sum COL | group COL"


class PipeError(ValueError):
    pass


def _num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().lstrip("-").isdigit():
        return int(v.strip())
    return None


def _cmp(a, op, b):
    na, nb = _num(a), _num(b)
    if na is not None and nb is not None:
        a, b = na, nb
    else:
        a, b = str(a), str(b)
    if op == "has":
        return str(b).lower() in str(a).lower()
    return {"=": a == b, "!=": a != b, ">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b}[op]


def parse_table(text: str) -> list:
    """Comma-separated text, first line the column names. Whole numbers become numbers."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise PipeError("the table is empty")
    cols = [c.strip() for c in lines[0].split(",")]
    if len(cols) > MAX_COLS or len(set(cols)) != len(cols) or any(not c for c in cols):
        raise PipeError("the first line must be distinct column names, separated by commas")
    rows = []
    for ln in lines[1:MAX_ROWS + 1]:
        vals = [v.strip() for v in ln.split(",")]
        rows.append({c: (_num(v) if _num(v) is not None else v) for c, v in zip(cols, vals + [""] * len(cols))})
    return rows


def run_pipeline(text: str, tables: dict) -> list:
    """Rows out of a pipeline like `from files | where size > 1000 | sort size desc | select name,size`."""
    stages = [s.strip() for s in text.split("|")]
    if not stages or not stages[0]:
        raise PipeError("start with: from TABLE")
    rows = None
    for st in stages:
        words = st.split()
        if not words:
            raise PipeError("an empty stage between two |")
        op, rest = words[0].lower(), words[1:]
        if op == "from":
            if len(rest) != 1 or rest[0] not in tables:
                raise PipeError(f"no table {' '.join(rest)!r}; tables: {', '.join(sorted(tables)) or 'none'}")
            rows = [dict(r) for r in tables[rest[0]]]
            continue
        if rows is None:
            raise PipeError("the first stage must be: from TABLE")
        if op == "where":
            if len(rest) < 3 or rest[1] not in ("=", "!=", ">", "<", ">=", "<=", "has"):
                raise PipeError("where COL OP VALUE   (OP: = != > < >= <= has)")
            col, cop, val = rest[0], rest[1], " ".join(rest[2:])
            rows = [r for r in rows if col in r and _cmp(r[col], cop, val)]
        elif op == "sort":
            if not rest or len(rest) > 2 or (len(rest) == 2 and rest[1].lower() != "desc"):
                raise PipeError("sort COL [desc]")
            col = rest[0]
            nums = all(_num(r.get(col)) is not None for r in rows)
            rows = sorted(rows, key=(lambda r: _num(r.get(col))) if nums else (lambda r: str(r.get(col, ""))),
                          reverse=len(rest) == 2)
        elif op == "select":
            cols = [c.strip() for c in " ".join(rest).split(",") if c.strip()]
            if not cols:
                raise PipeError("select COL,COL,...")
            rows = [{c: r.get(c, "") for c in cols} for r in rows]
        elif op == "head":
            if len(rest) != 1 or _num(rest[0]) is None or _num(rest[0]) < 0:
                raise PipeError("head N")
            rows = rows[:_num(rest[0])]
        elif op == "count":
            rows = [{"count": len(rows)}]
        elif op == "sum":
            if len(rest) != 1:
                raise PipeError("sum COL")
            vals = [_num(r.get(rest[0])) for r in rows]
            if any(v is None for v in vals):
                raise PipeError(f"sum needs whole numbers in {rest[0]!r}")
            rows = [{"sum": sum(vals)}]
        elif op == "group":
            if len(rest) != 1:
                raise PipeError("group COL")
            counts = {}
            for r in rows:
                k = str(r.get(rest[0], ""))
                counts[k] = counts.get(k, 0) + 1
            rows = [{rest[0]: k, "count": n} for k, n in sorted(counts.items())]
        else:
            raise PipeError(f"unknown stage {op!r}. Stages: {STAGES}")
    return rows


def show_rows(rows: list, width: int = 76) -> list:
    if not rows:
        return ["(no rows)"]
    cols = []
    for r in rows:
        for c in r:
            if c not in cols:
                cols.append(c)
    widths = {c: min(24, max(len(c), *(len(str(r.get(c, ""))) for r in rows))) for c in cols}
    line = "  ".join(c.ljust(widths[c]) for c in cols)
    out = [line[:width], "-" * min(width, len(line))]
    for r in rows:
        out.append("  ".join(str(r.get(c, ""))[:widths[c]].ljust(widths[c]) for c in cols)[:width])
    return out


class PipelineScreen(Screen):
    title = "Structured Terminal Pipelines"
    help = "Enter type a pipeline   t add a table   l list tables   s save pipeline   o open saved   up/down scroll   Esc leave"

    def __init__(self, host):
        self.store = Store(host)
        d = self.store.load(PIPE_KEY, {}) or {}
        if not isinstance(d, dict):
            d = {}
        tables = d.get("tables") if isinstance(d.get("tables"), dict) else dict(SAMPLE)
        self.tables = {k: [r for r in v if isinstance(r, dict)][:MAX_ROWS] for k, v in tables.items()
                       if isinstance(k, str) and isinstance(v, list)}
        saved = d.get("saved") if isinstance(d.get("saved"), dict) else {}
        self.saved = {k: v for k, v in saved.items() if isinstance(k, str) and isinstance(v, str)}
        self.last, self.out, self.top = "from files | where kind = image | select name,size", [], 0
        self.out = ["Type a pipeline (Enter). Example:", "  " + self.last, "", "Stages: " + STAGES]

    def save(self):
        self.store.save(PIPE_KEY, {"tables": self.tables, "saved": self.saved})

    def run(self, text):
        self.last, self.top = text, 0
        try:
            rows = run_pipeline(text, self.tables)
            self.out = [f"> {text}", f"{len(rows)} row(s)", ""] + show_rows(rows)
        except PipeError as e:
            self.out = [f"> {text}", "", f"error: {e}"]
        return None

    def render(self, w, h):
        body = self.out[self.top:self.top + max(1, h - 2)]
        return [""] + ["  " + ln[:max(10, w - 4)] for ln in body]

    def key(self, k):
        if k == "escape": return ("pop", None)
        if k == "enter":
            return ("push", Prompt("Pipeline", "Pipeline (stages joined by |):", self.last, lambda t: self.run(t)))
        if k == "down": self.top = min(max(0, len(self.out) - 1), self.top + 1)
        elif k == "up": self.top = max(0, self.top - 1)
        elif k == "l":
            self.top = 0
            self.out = ["tables:"] + [f"  {n:20} {len(r):>5} rows   columns: {', '.join(list(r[0])[:8]) if r else '-'}"
                                      for n, r in sorted(self.tables.items())] + \
                       ["", "saved pipelines:"] + [f"  {n}: {p}" for n, p in sorted(self.saved.items())]
        elif k == "t":
            def got_name(name):
                name = name.strip()
                if not name or not name.replace("-", "").replace("_", "").isalnum() or len(name) > 30:
                    return ("push", Message("Table", ["A table name is letters, digits, - and _ (up to 30)."]))
                if name not in self.tables and len(self.tables) >= MAX_TABLES:
                    return ("push", Message("Table", [f"At most {MAX_TABLES} tables."]))

                def got_rows(text):
                    try:
                        self.tables[name] = parse_table(text.replace(";", "\n"))
                    except PipeError as e:
                        return ("push", Message("Table", [str(e)]))
                    self.save()
                    self.out = [f"table {name}: {len(self.tables[name])} rows"]
                    return None
                return ("push", Prompt("Table", "Rows as CSV, lines separated by ;  e.g. name,qty;pen,4;ink,2", "", got_rows))
            return ("push", Prompt("Table", "Table name:", "", got_name))
        elif k == "s":
            def got(name):
                name = name.strip()[:30]
                if name:
                    self.saved[name] = self.last; self.save(); self.out = [f"saved {name!r}: {self.last}"]
                return None
            return ("push", Prompt("Save", "Name for this pipeline:", "", got))
        elif k == "o":
            def opened(name):
                p = self.saved.get(name.strip())
                return self.run(p) if p else ("push", Message("Open", [f"No saved pipeline {name.strip()!r}."]))
            return ("push", Prompt("Open", "Saved pipeline name:", "", opened, suggest=lambda s: [n for n in self.saved if n.startswith(s)]))
        return None


def make_pipelines(host, e=None):
    return PipelineScreen(host)
