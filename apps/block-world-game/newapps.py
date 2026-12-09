from __future__ import annotations
import random
from ui import Message, Screen, Store
AIR, GRASS, DIRT, STONE, ORE, WOOD, LEAF, PLANK, BEDROCK = (' ', '"', '.', '#', '*', '|', '%', '=', 'X')
SOLID = {GRASS, DIRT, STONE, ORE, WOOD, PLANK, BEDROCK}
DIGGABLE = {GRASS, DIRT, STONE, ORE, WOOD, LEAF, PLANK}
DROPS = {GRASS: DIRT, LEAF: None}
PLACEABLE = [DIRT, STONE, WOOD, PLANK]
BLOCK_NAMES = {DIRT: 'dirt', STONE: 'stone', WOOD: 'wood', PLANK: 'planks', ORE: 'ore'}
WORLD_W, WORLD_H = (96, 20)
MAX_FALL = WORLD_H

def make_world(seed: int) -> list:
    """Rows of characters, row 0 at the top. Rolling hills, stone below, ore pockets, trees, bedrock floor."""
    rng = random.Random(seed)
    rows = [[AIR] * WORLD_W for _ in range(WORLD_H)]
    ground, heights = (WORLD_H // 2, [])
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
    return [''.join(r) for r in rows]

class BlockWorld:

    def __init__(self, seed: int=1, rows=None, px=None, py=None, inv=None):
        self.seed = seed
        self.rows = [list(r) for r in rows or make_world(seed)]
        if px is None:
            px = WORLD_W // 2
            py = next((y for y in range(WORLD_H) if self.rows[y][px] in SOLID)) - 1
        self.px, self.py = (px, py)
        self.inv = dict(inv or {})
        self.msg = ''

    def at(self, x, y):
        if not 0 <= x < WORLD_W or y >= WORLD_H:
            return BEDROCK
        if y < 0:
            return AIR
        return self.rows[y][x]

    def free(self, x, y):
        return self.at(x, y) not in SOLID

    def fall(self):
        n = 0
        while self.free(self.px, self.py + 1) and n < MAX_FALL:
            self.py += 1
            n += 1
        if n >= 4:
            self.msg = f'fell {n} blocks'

    def move(self, dx):
        x = self.px + dx
        if self.free(x, self.py) and self.free(x, self.py - 1):
            self.px = x
        elif self.free(x, self.py - 1) and self.free(x, self.py - 2) and self.free(self.px, self.py - 1):
            self.px, self.py = (x, self.py - 1)
        else:
            self.msg = 'blocked'
        self.fall()

    def jump(self):
        if self.free(self.px, self.py + 1):
            self.msg = 'you can only jump from the ground'
            return
        up = 0
        while up < 2 and self.free(self.px, self.py - 1) and self.free(self.px, self.py - 2):
            self.py -= 1
            up += 1
        self.msg = 'jumped' if up else 'no room to jump'

    def dig(self, dx, dy):
        x, y = (self.px + dx, self.py + dy)
        b = self.at(x, y)
        if b == BEDROCK:
            self.msg = 'bedrock cannot be dug'
            return
        if b not in DIGGABLE:
            self.msg = 'nothing to dig there'
            return
        self.rows[y][x] = AIR
        got = DROPS.get(b, b)
        if got:
            self.inv[got] = self.inv.get(got, 0) + 1
            self.msg = f'got 1 {BLOCK_NAMES.get(got, got)}'
        else:
            self.msg = 'the leaves crumble'
        self.fall()

    def place(self, block, dx, dy):
        if self.inv.get(block, 0) <= 0:
            self.msg = f'no {BLOCK_NAMES.get(block, block)} left'
            return
        if (dx, dy) == (0, 1):
            if self.py < 2 or not self.free(self.px, self.py - 1):
                self.msg = 'no headroom to build up'
                return
            x, y = (self.px, self.py)
            self.py -= 1
        else:
            x, y = (self.px + dx, self.py + dy)
            if not (0 <= x < WORLD_W and 0 <= y < WORLD_H - 1) or self.at(x, y) != AIR:
                self.msg = 'something is already there'
                return
        self.rows[y][x] = block
        self.inv[block] -= 1
        self.msg = f'placed {BLOCK_NAMES.get(block, block)}'
        self.fall()

    def craft(self):
        """Two wood make three planks."""
        if self.inv.get(WOOD, 0) < 2:
            self.msg = 'crafting planks needs 2 wood'
            return
        self.inv[WOOD] -= 2
        self.inv[PLANK] = self.inv.get(PLANK, 0) + 3
        self.msg = 'crafted 3 planks'

    def view(self, w, h):
        left = max(0, min(WORLD_W - w, self.px - w // 2))
        top = max(0, min(WORLD_H - h, self.py - h // 2))
        out = []
        for y in range(top, min(WORLD_H, top + h)):
            row = self.rows[y][left:left + w]
            if y == self.py and left <= self.px < left + w:
                row = row[:self.px - left] + ['@'] + row[self.px - left + 1:]
            out.append(''.join(row))
        return out

    def dump(self):
        return {'seed': self.seed, 'rows': [''.join(r) for r in self.rows], 'px': self.px, 'py': self.py, 'inv': self.inv}

    @classmethod
    def load(cls, d):
        try:
            rows = d['rows']
            if len(rows) != WORLD_H or any((len(r) != WORLD_W for r in rows)):
                return None
            allowed = {AIR, GRASS, DIRT, STONE, ORE, WOOD, LEAF, PLANK, BEDROCK}
            if any((c not in allowed for r in rows for c in r)):
                return None
            px, py = (int(d['px']), int(d['py']))
            if not (0 <= px < WORLD_W and 0 <= py < WORLD_H):
                return None
            inv = {k: int(v) for k, v in dict(d.get('inv', {})).items() if k in BLOCK_NAMES and 0 <= int(v) < 100000}
            return cls(int(d.get('seed', 1)), rows, px, py, inv)
        except (KeyError, TypeError, ValueError):
            return None

class BlockWorldScreen(Screen):
    title = 'Block World'
    help = 'arrows walk/jump   a/d/s/w dig   z/x/c place   1-4 pick block   p craft   n new   Esc save+leave'
    KEY = 'block-world'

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
        inv = '  '.join((f'{i + 1}:{BLOCK_NAMES[b]} {wd.inv.get(b, 0)}' + ('<' if i == self.pick else '') for i, b in enumerate(PLACEABLE)))
        body = wd.view(max(10, w - 4), max(5, h - 5))
        return [f'  {inv}   ore {wd.inv.get(ORE, 0)}', ''] + ['  ' + r for r in body] + ['', '  ' + wd.msg]

    def key(self, k):
        wd = self.world
        wd.msg = ''
        block = PLACEABLE[self.pick]
        if k == 'escape':
            self.save()
            return ('pop', None)
        if k == 'left':
            wd.move(-1)
        elif k == 'right':
            wd.move(1)
        elif k == 'up':
            wd.jump()
        elif k == 'down':
            wd.fall()
        elif k == 'a':
            wd.dig(-1, 0)
        elif k == 'd':
            wd.dig(1, 0)
        elif k == 's':
            wd.dig(0, 1)
        elif k == 'w':
            wd.dig(0, -1)
        elif k == 'z':
            wd.place(block, -1, 0)
        elif k == 'x':
            wd.place(block, 1, 0)
        elif k == 'c':
            wd.place(block, 0, 1)
        elif k == 'p':
            wd.craft()
        elif k in ('1', '2', '3', '4'):
            self.pick = int(k) - 1
        elif k == 'n':
            self.world = BlockWorld(random.randrange(1, 1000000))
            self.world.msg = 'a new world'
        else:
            return None
        self.save()
        return None

def make_block_world(host, e=None):
    return BlockWorldScreen(host)
