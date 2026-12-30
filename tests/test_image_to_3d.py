"""Image to 3D (apps/image-to-3d) and the picture services (kos/picfile.py).
Run with: python3 -m unittest tests.test_image_to_3d

What is checked: pictures are opened as every viewer opens them and damaged ones are refused; the outline, the light,
the depth, the kind of symmetry and the back are right for shapes whose true form is known, because the test draws them
itself; the mesh is closed; the OS hands over pictures only, asks once for each file and never more than that file; and
the real app runs in the real sandbox. What is not: real photographs. No test here has one."""

import base64
import importlib.util
import json
import math
import os
import random
import socket
import struct
import sys
import unittest
import zlib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "apps" / "image-to-3d"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(APP))
import mesh  # noqa: E402
import outline  # noqa: E402
import perspective  # noqa: E402
import pictures  # noqa: E402
import solid  # noqa: E402
sys.path.remove(str(APP))

from kos import picfile, protocol  # noqa: E402
from kos.kapp import pack  # noqa: E402
from kos.proof import ProofError  # noqa: E402,F401
from kos.sdk import App  # noqa: E402
from kos.services import MAX_REPLY, ServiceHost  # noqa: E402
import test_system_apps  # noqa: E402
from test_system_apps import PW, Os  # noqa: E402

# 48 x 32: red top left, blue top right, green below. SIDEWAYS is the same, held on its side (Exif 6).
BASELINE = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAoHBwgHBgoICAgLCgoLDhgQDg0NDh0VFhEYIx8lJCIfIiEmKzcvJik0KSEiMEExNDk7Pj4+JS5ESUM8"
    "SDc9Pjv/2wBDAQoLCw4NDhwQEBw7KCIoOzs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozv/wAARCAAgADAD"
    "ASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKB"
    "kaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZ"
    "mqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQF"
    "BgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5"
    "OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX"
    "2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDDooorwz9JCsqtWsqvrOG/+Xv/AG7+p8hxP/y6/wC3v0CiiivrD5A66iiivyY8QKKK"
    "KACiiigD/9k=")
PROGRESSIVE = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAoHBwgHBgoICAgLCgoLDhgQDg0NDh0VFhEYIx8lJCIfIiEmKzcvJik0KSEiMEExNDk7Pj4+JS5ESUM8"
    "SDc9Pjv/2wBDAQoLCw4NDhwQEBw7KCIoOzs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozv/wgARCAAgADAD"
    "AREAAhEBAxEB/8QAFgABAQEAAAAAAAAAAAAAAAAAAAQF/8QAFgEBAQEAAAAAAAAAAAAAAAAAAAYE/9oADAMBAAIQAxAAAAGHDSASVkgBXJ14ElZI"
    "Aa8liAAAAAH/xAAUEAEAAAAAAAAAAAAAAAAAAABA/9oACAEBAAEFAkf/xAAUEQEAAAAAAAAAAAAAAAAAAABA/9oACAEDAQE/AUf/xAAUEQEAAAAA"
    "AAAAAAAAAAAAAABA/9oACAECAQE/AUf/xAAUEAEAAAAAAAAAAAAAAAAAAABA/9oACAEBAAY/Akf/xAAUEAEAAAAAAAAAAAAAAAAAAABA/9oACAEB"
    "AAE/IUf/2gAMAwEAAgADAAAAECTbSTbdtttttv/EABQRAQAAAAAAAAAAAAAAAAAAAED/2gAIAQMBAT8QR//EABQRAQAAAAAAAAAAAAAAAAAAAED/"
    "2gAIAQIBAT8QR//EABQQAQAAAAAAAAAAAAAAAAAAAED/2gAIAQEAAT8QR//Z")
SIDEWAYS = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/4QAiRXhpZgAATU0AKgAAAAgAAQESAAMAAAABAAYAAAAAAAD/2wBDAAoHBwgHBgoICAgLCgoLDhgQDg0NDh0V"
    "FhEYIx8lJCIfIiEmKzcvJik0KSEiMEExNDk7Pj4+JS5ESUM8SDc9Pjv/2wBDAQoLCw4NDhwQEBw7KCIoOzs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7"
    "Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozv/wAARCAAgADADASIAAhEBAxEB/8QAFgABAQEAAAAAAAAAAAAAAAAAAAUG/8QAFBABAAAAAAAAAAAA"
    "AAAAAAAAAP/EABcBAAMBAAAAAAAAAAAAAAAAAAAFBgf/xAAYEQEAAwEAAAAAAAAAAAAAAAAABkOCwf/aAAwDAQACEQMRAD8AhgEbSRKVUpWRu3PU"
    "hJ6tcAFYkGuAZMSAAAAA/9k=")


def png(w, h, pixel, channels=3, kind=0):
    """A PNG file. ``kind``: the line filter to use, 0 to 4, or 5 for a different one on each line."""
    raw, prev = b"", bytes(w * channels)
    for y in range(h):
        line = bytes(int(max(0, min(255, v))) for x in range(w) for v in pixel(x, y))
        f = y % 5 if kind == 5 else kind
        out = bytearray()
        for i, v in enumerate(line):
            a = line[i - channels] if i >= channels else 0
            b, c = prev[i], prev[i - channels] if i >= channels else 0
            p = a + b - c
            near = min((a, b, c), key=lambda q: abs(p - q))
            out.append((v - (0, a, b, (a + b) // 2, near)[f]) & 255)
        raw, prev = raw + bytes([f]) + bytes(out), line

    def chunk(name, body):
        return struct.pack(">I", len(body)) + name + body + struct.pack(">I", zlib.crc32(name + body))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, {1: 0, 2: 4, 3: 2, 4: 6}[channels], 0, 0, 0)) \
        + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


LAMP = (-0.5, -0.6, 0.62)       # to the left, up, towards you
_n = math.sqrt(sum(v * v for v in LAMP))
LAMP = tuple(v / _n for v in LAMP)


def scene(surface, paint=lambda x, y: (200, 60, 50), side=96, noise=2.0, shadow=True):
    """A picture of ``surface(x, y)`` (its height and which way it faces, or None) in front of a wall that gets lighter
    to the right, with noise and the shadow the thing throws on the wall."""
    rnd = random.Random(1)
    rgb = []
    for y in range(side):
        for x in range(side):
            s = surface(x + 0.5, y + 0.5)
            if s:
                n = s[1]
                k = 0.3 + 0.7 * max(0.0, sum(a * b for a, b in zip(n, LAMP)))
                c = tuple(v * k for v in paint(x, y))
            else:
                k = 0.95 + 0.1 * x / side
                if shadow and surface(x + 0.5 - 14, y + 0.5 - 16):
                    k *= 0.4
                c = (150 * k, 170 * k, 185 * k)
            rgb.append(tuple(max(0, min(255, v + rnd.gauss(0, noise))) for v in c))
    return pictures.Picture(side, side, rgb)


def ball(cx=42, cy=42, r=28):
    def f(x, y):
        dx, dy = x - cx, y - cy
        q = r * r - dx * dx - dy * dy
        return (math.sqrt(q), (dx / r, dy / r, math.sqrt(q) / r)) if q > 0 else None
    return f


def tube(near):
    """A round tube along a line; ``near(x, y)`` gives (offset x, offset y) from the line's nearest point, and the radius."""
    def f(x, y):
        dx, dy, r = near(x, y)
        q = r * r - dx * dx - dy * dy
        return (math.sqrt(q), (dx / r, dy / r, math.sqrt(q) / r)) if q > 0 else None
    return f


def ring(x, y, cx=42, cy=42, big=24, r=8):
    d = math.hypot(x - cx, y - cy) or 1e-9
    k = big / d
    return (x - cx) * (1 - k), (y - cy) * (1 - k), r


def letter_s(x, y):
    """Two arcs that make an S."""
    best = None
    for cx, cy, lo, hi in ((42, 28, 0, 270), (42, 56, -180, 90)):
        a = math.degrees(math.atan2(-(y - cy), x - cx))
        mid, half = (lo + hi) / 2, (hi - lo) / 2
        a = mid + max(-half, min(half, (a - mid + 180) % 360 - 180))
        px, py = cx + 14 * math.cos(math.radians(a)), cy - 14 * math.sin(math.radians(a))
        d = (math.hypot(x - px, y - py), x - px, y - py)
        best = min(best or d, d)
    return best[1], best[2], 6


def vase(x, y):
    if not 10 < y < 78:
        return None
    r, slope = 17 + 8 * math.sin(y / 9), 8 / 9 * math.cos(y / 9)
    dx = x - 40
    if abs(dx) >= r:
        return None
    z = math.sqrt(r * r - dx * dx)
    n = math.sqrt(1 + slope * slope)
    return z, (dx / r / n, -slope / n, z / r / n)


def box(x, y, middle=(42, 42), size=22):
    """A cube seen from above and one side: (height, normal) from its three visible sides."""
    a, b = math.radians(35), math.radians(30)
    ways = []
    for v in ((1, 0, 0), (0, -1, 0), (0, 0, 1)):
        vx, vy, vz = v
        vx, vz = vx * math.cos(a) + vz * math.sin(a), vz * math.cos(a) - vx * math.sin(a)
        vy, vz = vy * math.cos(b) - vz * math.sin(b) * -1, vz * math.cos(b) + vy * math.sin(b) * -1
        ways.append((vx, vy, vz))
    best = None
    for k, n in enumerate(ways):
        n = n if n[2] > 0 else tuple(-v for v in n)
        px, py = x - middle[0], y - middle[1]
        z = (size - n[0] * px - n[1] * py) / n[2]
        inside = all(abs(px * w[0] + py * w[1] + z * w[2]) <= size + 1e-6 for j, w in enumerate(ways) if j != k)
        if inside and (best is None or z > best[0]):
            best = (z, n)
    return best


def can(tilt=20, r=22, long=48, roll=0):
    """A cylinder seen from above by ``tilt`` degrees."""
    st, ct = math.sin(math.radians(tilt)), math.cos(math.radians(tilt))
    sr, cr = math.sin(math.radians(roll)), math.cos(math.radians(roll))

    def f(x, y):
        dx, dy = x - 42, y - 42
        up, v = dx * sr - dy * cr, dx * cr + dy * sr
        if abs(v) >= r:
            return None
        c = math.sqrt(r * r - v * v)
        a = (up + c * st) / ct
        if -long / 2 <= a <= long / 2:              # the round side
            n = (v / r * cr - c / r * st * sr, v / r * sr + c / r * st * cr, c / r * ct)
            return a * st + c * ct, n
        c = (long / 2 * ct - up) / st               # the round end
        if a > 0 and c * c + v * v < r * r:
            return long / 2 * st + c * ct, (ct * sr, -ct * cr, st)
        return None
    return f


def labelled(p):
    """The same picture with an orange label over the lower right."""
    rgb = list(p.rgb)
    for y in range(58, 70):
        for x in range(42, 94):
            rgb[y * 96 + x] = (30, 30, 30) if 62 <= y < 66 and x % 5 < 2 else (240, 180, 80)
    return pictures.Picture(96, 96, rgb)


def truth(surface, s):
    """How well the heights found go with the true ones: 1 is perfectly."""
    a, b = [], []
    for p in range(s.w * s.h):
        t = surface(p % s.w + 0.5, p // s.w + 0.5)
        if s.mask[p] and t:
            a.append(s.front[p])
            b.append(t[0])
    ma, mb = sum(a) / len(a), sum(b) / len(b)
    return sum((x - ma) * (y - mb) for x, y in zip(a, b)) / math.sqrt(
        sum((x - ma) ** 2 for x in a) * sum((y - mb) ** 2 for y in b))


def fits(surface, s):
    real = [surface(p % s.w + 0.5, p // s.w + 0.5) is not None for p in range(s.w * s.h)]
    return sum(1 for a, b in zip(real, s.mask) if a and b) / sum(1 for a, b in zip(real, s.mask) if a or b)


class TestPictures(unittest.TestCase):
    def near(self, got, want, slack=14):
        self.assertTrue(all(abs(a - b) <= slack for a, b in zip(got, want)), (got, want))

    def corners(self, p):
        w, h = p.width, p.height
        return [p.rgb[y * w + x] for x, y in ((w // 8, h // 8), (w - 1 - w // 8, h // 8), (w // 2, h - 1 - h // 8))]

    def test_jpeg_plain_progressive_and_sideways(self):
        red, blue, green = (220, 40, 30), (30, 60, 200), (40, 180, 60)
        for data in (BASELINE, PROGRESSIVE):
            for side in (96, 48, 12, 6):
                p = pictures.open_picture(data, side)
                self.assertEqual((p.width, p.height), (min(48, side), min(32, round(32 * side / 48))))
                for got, want in zip(self.corners(p), (red, blue, green)):
                    self.near(got, want)
        p = pictures.open_picture(SIDEWAYS, 96)                 # turned a quarter to the right: green is now on the left
        self.assertEqual((p.width, p.height), (32, 48))
        self.near(p.rgb[24 * 32 + 3], green)
        self.near(p.rgb[5 * 32 + 27], red)
        self.near(p.rgb[43 * 32 + 27], blue)

    def test_png_with_every_filter_and_see_through(self):
        for kind in range(6):
            p = pictures.open_picture(png(20, 15, lambda x, y: (x * 12, y * 16, (x * y) % 256), kind=kind), 96)
            self.assertEqual(p.rgb[7 * 20 + 13], (156, 112, 91), kind)
        p = pictures.open_picture(png(10, 10, lambda x, y: (9, 9, 9, 255 if x > 4 else 0), channels=4), 96)
        self.assertEqual((p.alpha[2], p.alpha[7]), (0, 255))

    def test_ppm_and_bmp(self):
        p = pictures.open_picture(b"P6 # a comment\n2 1\n255\n" + bytes([1, 2, 3, 4, 5, 6]), 96)
        self.assertEqual(p.rgb, [(1, 2, 3), (4, 5, 6)])
        self.assertEqual(pictures.open_picture(b"P3 1 1 255 7 8 9", 96).rgb, [(7, 8, 9)])
        head = b"BM" + struct.pack("<IHHI", 0, 0, 0, 54) + struct.pack("<IiiHHIIiiII", 40, 1, 2, 1, 24, 0, 0, 0, 0, 0, 0)
        p = pictures.open_picture(head + bytes([3, 2, 1, 0, 6, 5, 4, 0]), 96)
        self.assertEqual(p.rgb, [(4, 5, 6), (1, 2, 3)])         # a BMP's first line is the lowest one

    def test_what_is_not_a_picture_says_so(self):
        for data, word in ((b"", "not a picture"), (b"hello", "not a picture"), (b"GIF89a", "GIF"),
                           (b"\0\0\0\x18ftypheic", "HEIC"), (b"RIFF\0\0\0\0WEBP", "WEBP"),
                           (b"\x89PNG\r\n\x1a\n", "damaged"), (BASELINE[:80], "damaged"),
                           (b"P6 30000 30000 255\n", "too big")):
            with self.assertRaisesRegex(pictures.PictureError, word):
                pictures.open_picture(data, 96)

    def test_damaged_files_never_do_anything_but_refuse_or_open(self):
        rnd = random.Random(7)
        good = [BASELINE, PROGRESSIVE, SIDEWAYS, png(24, 16, lambda x, y: (x, y, 9), kind=5)]
        for i in range(400):
            data = bytearray(good[i % 4])
            for _ in range(rnd.randint(1, 5)):
                data[rnd.randrange(len(data))] = rnd.randrange(256)
            if i % 3 == 0:
                del data[rnd.randrange(len(data)):]
            try:
                p = pictures.open_picture(bytes(data), 32)
                self.assertEqual(len(p.rgb), p.width * p.height)
            except pictures.PictureError:
                pass


class TestShape(unittest.TestCase):
    """Things whose true shape is known."""

    @classmethod
    def setUpClass(cls):
        cls.shapes = {"ball": ball(), "vase": vase, "ring": tube(ring), "s": tube(letter_s), "box": box}
        cls.solids = {k: solid.build(scene(f)) for k, f in cls.shapes.items()}

    def test_the_outline_is_found_and_the_shadow_is_not_part_of_it(self):
        for k, s in self.solids.items():
            self.assertGreater(fits(self.shapes[k], s), 0.9, k)

    def test_the_window_grows_and_the_band_only_closes(self):
        for k, s in self.solids.items():
            o = s.outline
            self.assertEqual(o.windows[0][:2], o.windows[0][2:], "it starts as a point")
            for a, b in zip(o.windows, o.windows[1:]):
                self.assertTrue(b[0] <= a[0] and b[1] <= a[1] and b[2] >= a[2] and b[3] >= a[3], k)
            sizes = [sum(b) for b in o.bands]
            self.assertLessEqual(sizes[-1], sizes[0], k)
            for a in (o.box,):
                self.assertTrue(all(a[0] <= p % s.w <= a[2] and a[1] <= p // s.w <= a[3] for p in range(s.w * s.h) if o.bands[-1][p]))

    def test_a_dent_is_closed_by_a_large_ball_and_opened_by_a_small_one(self):
        w = 60
        cells = bytearray(10 <= x < 50 and 10 <= y < 50 and not (27 <= x < 33 and y < 40) for y in range(w) for x in range(w))
        bands = outline.press(cells, w, w, (10, 10, 49, 49))
        dent = 20 * w + 30
        self.assertTrue(bands[0][dent])
        self.assertFalse(bands[-1][dent])
        self.assertEqual(bytes(bool(c) for c in bands[-1]), bytes(bool(c) for c in cells))

    def test_the_light_is_found(self):
        for k in ("ball", "vase", "ring", "s"):
            way = self.solids[k].light.way
            off = math.degrees(math.acos(min(1, sum(a * b for a, b in zip(way, LAMP)))))
            self.assertLess(off, 16, k)

    def test_the_depth_is_right(self):
        for k, least in (("ball", 0.97), ("vase", 0.95), ("ring", 0.9), ("s", 0.85), ("box", 0.95)):
            self.assertGreater(truth(self.shapes[k], self.solids[k]), least, k)

    def test_a_ball_is_as_deep_as_it_is_wide(self):
        self.assertAlmostEqual(max(self.solids["ball"].front), 28, delta=2.5)

    def test_symmetry(self):
        kinds = {k: s.symmetry.kind for k, s in self.solids.items()}
        self.assertEqual(kinds, {"ball": "round", "vase": "round", "ring": "mirrored", "s": "twisted", "box": "twisted"})
        self.assertIsNotNone(self.solids["box"].corner)
        self.assertTrue(all(self.solids[k].corner is None for k in ("ball", "vase", "ring", "s")))

    def test_the_back_of_a_twisted_thing_is_its_front_turned_half_round(self):
        s = self.solids["s"]
        off = []
        for p in range(s.w * s.h):
            x, y = s.symmetry.twin(p % s.w, p // s.w)
            q = int(y + 0.5) * s.w + int(x + 0.5)
            if s.mask[p] and s.mask[q]:
                off.append(abs(s.back[p] + s.front[q]))
        self.assertLess(sum(off) / len(off), 1.0)

    def test_a_box_has_three_flat_sides_at_right_angles(self):
        ways = self.solids["box"].corner.ways
        for i in range(3):
            self.assertAlmostEqual(sum(a * b for a, b in zip(ways[i], ways[(i + 1) % 3])), 0, places=9)

    def test_paint_is_not_shape(self):
        """The same ball with a white band: the band changes the brightness a lot and the depth hardly at all."""
        plain = self.solids["ball"]
        s = solid.build(scene(ball(), lambda x, y: (235, 235, 235) if 34 <= y < 44 else (200, 60, 50)))
        both = [p for p in range(s.w * s.h) if s.mask[p] and plain.mask[p]]
        self.assertLess(sum(abs(s.front[p] - plain.front[p]) for p in both) / len(both), 2.0)
        white, red = s.color[39 * 96 + 42], s.color[60 * 96 + 42]
        self.assertGreater(min(white), 190)
        self.assertGreater(red[0], 2 * red[1])

    def test_the_colour_has_the_light_taken_out(self):
        s = self.solids["ball"]
        dark, light = s.color[56 * 96 + 54], s.color[30 * 96 + 32]
        self.assertLess(max(abs(a - b) for a, b in zip(dark, light)), 60)
        seen = s.picture.rgb
        self.assertGreater(seen[30 * 96 + 32][0] - seen[56 * 96 + 54][0], 80)

    def test_a_click_takes_the_thing_that_is_there(self):
        two = ball(24, 48, 16), ball(74, 48, 12)
        p = scene(lambda x, y: two[0](x, y) or two[1](x, y), shadow=False)
        for f, seed in zip(two, (48 * 96 + 24, 48 * 96 + 74)):
            self.assertGreater(fits(f, solid.build(p, seed)), 0.9)

    def test_nothing_there_is_a_refusal_not_a_guess(self):
        for f in (lambda x, y: None,):
            with self.assertRaises(ValueError):
                solid.build(scene(f))

    def test_every_kind_can_be_asked_for(self):
        p = scene(tube(letter_s))
        for kind in solid.KINDS:
            s = solid.build(p, None, kind)
            self.assertEqual(s.symmetry.kind, kind)
            closed(self, mesh.make(s))


class TestPerspective(unittest.TestCase):
    def test_three_lines_that_run_to_one_point_give_that_point(self):
        want = (150.0, 20.0)
        lines = []
        for x, y in ((10, 10), (12, 45), (15, 80)):
            k = 0.3
            lines.append(perspective.Line(x, y, x + k * (want[0] - x), y + k * (want[1] - y)))
        found = perspective.directions(lines, 96, 96)
        self.assertEqual(len(found), 1)
        self.assertAlmostEqual(found[0].place[0], want[0], delta=1)
        self.assertAlmostEqual(found[0].place[1], want[1], delta=1)
        self.assertEqual(perspective.directions(lines[:2], 96, 96), [], "two lines always meet somewhere: that proves nothing")

    def test_a_round_thing_gives_no_perspective_point_and_no_corner(self):
        # a very short piece of a circle can pass for a line; three of them must still not agree on a point
        for shadow in (False, True):
            s = solid.build(scene(ball(), shadow=shadow))
            self.assertEqual(s.own_directions, [])
            self.assertIsNone(s.corner)

    def test_no_corner_where_no_box_could_be(self):
        # three edges within half a turn: nothing with right angles looks like that from its near corner
        a = [(math.cos(math.radians(d)), math.sin(math.radians(d))) for d in (0, 40, 80)]
        self.assertIsNone(perspective._square(a))


def closed(test, m):
    """Every edge has exactly one face on each side, turning the other way."""
    edges = Counter((a, b) for f in m.faces for a, b in zip(f, f[1:] + f[:1]))
    for (a, b), n in edges.items():
        test.assertEqual((n, edges.get((b, a))), (1, 1))
    return len(m.points) - len(edges) // 2 + len(m.faces)


class TestAllTheWayRound(unittest.TestCase):
    def test_a_can_seen_from_above_is_a_cylinder(self):
        for tilt, roll in ((12, 0), (20, 0), (35, 0), (20, 30), (20, 90), (20, 180)):
            f = can(tilt, roll=roll)
            s = solid.build(scene(f, shadow=False))
            self.assertEqual(s.symmetry.kind, solid.ROUND)
            self.assertIsNotNone(s.cylinder, (tilt, roll))
            self.assertAlmostEqual(math.degrees(math.asin(s.cylinder.tilt)), tilt, delta=5)
            self.assertAlmostEqual(s.cylinder.radius, 22, delta=1)
            self.assertAlmostEqual(s.cylinder.reach, 24, delta=2.5)
            self.assertGreater(s.cylinder.up[0] * math.sin(math.radians(roll)) - s.cylinder.up[1] * math.cos(math.radians(roll)), 0.98)
            self.assertGreater(truth(f, s), 0.98)
            for step in (1, 2, 3, 4, 6):
                m = mesh.make(s, step)
                self.assertEqual(closed(self, m), 2)
            self.assertAlmostEqual(mesh.volume(mesh.make(s)) / (math.pi * 22 ** 2 * 48), 1, delta=0.15)

    def test_a_label_in_front_does_not_hide_that_it_is_symmetrical(self):
        f = can(20)
        s = solid.build(labelled(scene(f, shadow=False)))
        self.assertIsNotNone(s.label)
        self.assertGreater(fits(f, s), 0.95)
        self.assertIsNotNone(s.cylinder)
        for c in mesh.make(s).colors:               # nothing of the orange is left on it
            self.assertGreater(c[0], 1.8 * c[1])

    def test_what_belongs_to_the_thing_is_not_taken_for_a_label(self):
        def handle(x, y):
            return can(20)(x, y) or ring(x, y, 66, 42, 12, 4) and tube(lambda a, b: ring(a, b, 66, 42, 12, 4))(x, y)
        s = solid.build(scene(handle, shadow=False))
        self.assertIsNone(s.label)
        for f in (ball(), box, tube(letter_s), tube(ring), vase):
            s = solid.build(scene(f))
            self.assertIsNone(s.label)
            self.assertIsNone(s.cylinder)

    def test_stripes_of_light_are_not_a_colour_but_print_is(self):
        def grey(x, y):
            v = 90 + 130 * (math.sin((x - 20) / 4) > 0.3)
            return v, v, v
        p = scene(can(), grey, shadow=False)        # polished metal in front of white paper
        white = [c if can()(i % 96 + 0.5, i // 96 + 0.5) else (250, 250, 250) for i, c in enumerate(p.rgb)]
        bare = solid.build(pictures.Picture(96, 96, white))
        self.assertIsNotNone(bare.cylinder)
        self.assertEqual(len(set(mesh.make(bare).colors)), 1)
        printed = solid.build(scene(can(), lambda x, y: (240, 220, 90) if 38 < y < 50 else (190, 60, 50), shadow=False))
        self.assertGreater(len(set(mesh.make(printed).colors)), 2)

    def test_an_s_from_the_side_looks_like_a_line_and_gets_its_other_half(self):
        def stick(x, y):
            return x - 42, y - max(17, min(67, y)), 5
        s = solid.build(scene(tube(stick), shadow=False), None, solid.SIDE)
        self.assertTrue(s.side.full)
        for step in (1, 2, 3, 6):
            m = mesh.make(s, step)
            self.assertEqual(closed(self, m), 2)
        m = mesh.make(s)
        points = {tuple(round(v, 3) + 0.0 for v in p) for p in m.points}
        for x, y, z in list(points)[::7]:           # turned half way round the line across, it is the same again
            self.assertTrue(any(abs(a - x) < 0.01 and abs(b + y) < 0.01 and abs(c + z) < 0.01 for a, b, c in points))
        front = sum(p is not None for p in mesh.draw(m, 0, 0, 96, 96))
        beside = sum(p is not None for p in mesh.draw(m, 90, 0, 96, 96))
        self.assertGreater(beside, 1.8 * front)
        thick = solid.build(scene(can(), shadow=False), None, solid.SIDE)
        self.assertFalse(thick.side.full)
        self.assertEqual(closed(self, mesh.make(thick)), 2)

    def test_the_back_grows_where_the_negative_spaces_touch(self):
        s = solid.build(scene(ball()))
        room = solid.grown(s.mask, 96, 96, s.outline.away)
        self.assertAlmostEqual(max(room), 28, delta=1.5)
        s = solid.build(scene(tube(ring)))
        self.assertAlmostEqual(max(solid.grown(s.mask, 96, 96, s.outline.away)), 8, delta=1.5)


class TestTheSun(unittest.TestCase):
    def test_the_thrown_shadow_measures_where_the_sun_is(self):
        for f in (ball(), box, tube(letter_s), vase):
            s = solid.build(scene(f))
            self.assertIsNotNone(s.sun)             # the shadow lies 14 to the right and 16 down
            self.assertGreater(math.cos(s.sun - math.atan2(-16, -14)), math.cos(math.radians(8)))
        self.assertIsNone(solid.build(scene(ball(), shadow=False)).sun)

    def test_a_side_is_the_same_colour_in_another_shade(self):
        s = solid.build(scene(box))
        tone = {p: solid.lighting.brightness(s.picture.rgb[p]) for p in range(96 * 96) if s.outline.away[p] > 2}
        cells = [p for p in range(96 * 96) if s.mask[p]]
        band = solid._hull([(p % 96 + a, p // 96 + b) for p in cells for a in (0, 1) for b in (0, 1)])
        c, good = perspective.by_shade(band, tone, 96)
        self.assertGreater(good, 0.9)
        self.assertLess(math.hypot(c.x - s.corner.x, c.y - s.corner.y), 3)
        flat = perspective.by_shade(band, dict.fromkeys(tone, 100.0), 96)
        self.assertLess(flat[1], 0.1)

    def test_the_light_on_a_box_follows_from_its_sides(self):
        s = solid.build(scene(box, shadow=False))
        self.assertGreater(sum(a * b for a, b in zip(s.light.way, LAMP)), 0.85)


class TestMesh(unittest.TestCase):
    def test_the_skin_is_closed_and_a_hole_goes_through(self):
        for f, euler in ((ball(), 2), (tube(ring), 0), (box, 2), (tube(letter_s), 2)):
            s = solid.build(scene(f))
            for step in (1, 2, 3):
                m = mesh.make(s, step)
                got = closed(self, m)
                if step == 1:
                    self.assertEqual(got, euler)
                self.assertGreater(mesh.volume(m), 0)

    def test_a_line_one_cell_wide_still_has_an_inside(self):
        s = solid.Solid()
        s.w = s.h = 9
        s.corner = s.camera = None
        s.mask = bytearray(4 == x and 1 <= y <= 7 for y in range(9) for x in range(9))
        s.front, s.back = [0.5 * m for m in s.mask], [-0.5 * m for m in s.mask]
        s.color = s.back_color = [(9, 9, 9)] * 81
        m = mesh.make(s)
        inner = mesh.volume(m)
        self.assertGreater(inner, 0)

    def test_the_balls_volume(self):
        m = mesh.make(solid.build(scene(ball())))
        self.assertAlmostEqual(mesh.volume(m) / (4 / 3 * math.pi * 28 ** 3), 1, delta=0.2)

    def test_seen_from_the_front_it_is_the_picture_again(self):
        s = solid.build(scene(tube(letter_s)))
        m = mesh.make(s)
        got = mesh.draw(m, 0, 0, 96, 96)
        self.assertGreater(sum(p is not None for p in got), 300)
        for p in got:
            self.assertTrue(p is None or all(type(v) is int and 0 <= v <= 255 for v in p))
        thin = mesh.draw(m, 90, 0, 96, 96)
        self.assertLess(sum(p is not None for p in thin), sum(p is not None for p in got))

    def test_the_file_reads_back(self):
        m = mesh.make(solid.build(scene(ball())), 2)
        text = mesh.obj(m)
        self.assertEqual(sum(line.startswith("v ") for line in text.split("\n")), len(m.points))
        faces = [line for line in text.split("\n") if line.startswith("f ")]
        self.assertEqual(len(faces), len(m.faces))
        self.assertEqual({int(v) for f in faces for v in f.split()[1:]} - set(range(1, len(m.points) + 1)), set())


def either(*surfaces):
    """Several surfaces in one: where they overlap, the one nearest to you."""
    def f(x, y):
        return max((v for v in (one(x, y) for one in surfaces) if v), key=lambda v: v[0], default=None)
    return f


def bar(ax, ay, bx, by, r):
    """A round bar from (ax, ay) to (bx, by), with round ends."""
    def near(x, y):
        k = ((x - ax) * (bx - ax) + (y - ay) * (by - ay)) / ((bx - ax) ** 2 + (by - ay) ** 2)
        k = max(0.0, min(1.0, k))
        return x - ax - k * (bx - ax), y - ay - k * (by - ay), r
    return tube(near)


def upright(cx, top, bottom, r):
    """A cylinder seen level from the side: straight ends, no top to be seen."""
    def f(x, y):
        q = r * r - (x - cx) ** 2
        return (math.sqrt(q), ((x - cx) / r, 0.0, math.sqrt(q) / r)) if q > 0 and top < y < bottom else None
    return f


def half_ring(x, y):
    if x < 50:
        return 99, 99, 4
    return ring(x, y, 50, 42, 15, 4)


def mug():
    return either(upright(34, 16, 68, 18), tube(half_ring))


def lying(x, y):
    q = 64 - (y - 24) ** 2                          # the head of a hammer: a cylinder on its side
    return (math.sqrt(q), (0.0, (y - 24) / 8, math.sqrt(q) / 8)) if q > 0 and 18 < x < 66 else None


class TestParts(unittest.TestCase):
    def app(self, picture):
        spec = importlib.util.spec_from_file_location("image_to_3d_app", ROOT / "apps" / "image-to-3d" / "app.py")
        program = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(program)

        class Os:
            mode, width, height, ops, wrote = "graphical", 640, 400, None, None

            def present(self, c):
                self.ops = protocol.validate_app_message({"cmd": "frame", "ops": c.ops}, "graphical")["ops"]

            def request_write(self, path, text):
                self.wrote = text
        s = program.Screen(Os())
        s.picture, s.path = picture, "thing.png"
        s.make()
        return s

    def test_a_mug_is_a_body_and_a_handle(self):
        s = solid.build(scene(mug()))
        self.assertEqual(len(s.parts), 2)
        body, handle = s.parts
        self.assertGreater(sum(body.mask), 3 * sum(handle.mask))
        # with the handle off, the body can be what it is: the same all the way round, about its upright axis
        self.assertEqual(body.symmetry.kind, solid.ROUND)
        self.assertGreater(abs(body.symmetry.axis[1]), 0.98)
        self.assertAlmostEqual(max(body.front), 18, delta=2.5)
        self.assertLess(max(handle.front), 7)
        self.assertGreater(min(p % s.w for p in range(s.w * s.h) if handle.mask[p]), 45)

    def test_one_piece_stays_one_piece(self):
        for name, surface in (("ball", ball()), ("ring", tube(ring)), ("S", tube(letter_s)), ("vase", vase), ("box", box),
                              ("can", can())):
            with self.subTest(name):
                self.assertEqual(len(solid.build(scene(surface)).parts), 0)

    def test_two_balls_are_cut_at_the_waist(self):
        s = solid.build(scene(either(ball(42, 56, 21), ball(42, 24, 14))))
        self.assertEqual(len(s.parts), 2)
        for one, r in zip(s.parts, (21, 14)):
            self.assertAlmostEqual(max(one.front), r, delta=3)

    def test_a_figure_has_a_head_a_body_arms_and_legs(self):
        s = solid.build(scene(either(ball(42, 14, 8), bar(42, 32, 42, 46, 10), bar(36, 26, 17, 42, 3.6), bar(48, 26, 67, 42, 3.6),
                                     bar(37, 50, 33, 78, 4.2), bar(47, 50, 51, 78, 4.2))))
        self.assertEqual(len(s.parts), 6)

    def test_the_parts_together_cover_the_thing_and_overlap(self):
        s = solid.build(scene(mug()))
        every = [sum(one.mask[p] for one in s.parts) for p in range(s.w * s.h)]
        thing = sum(s.mask)
        self.assertGreater(sum(1 for p, n in enumerate(every) if n and s.mask[p]), 0.98 * thing)
        self.assertEqual(sum(1 for p, n in enumerate(every) if n and not s.mask[p]), 0)
        self.assertGreater(sum(n > 1 for n in every), 5)

    def test_light_says_which_way_a_bar_lies(self):
        """The head of a hammer and a coin seen from the side have the same outline."""
        head = solid.build(scene(either(lying, upright(42, 30, 80, 4)))).parts[0]
        self.assertGreater(abs(head.symmetry.axis[0]), 0.98)
        self.assertAlmostEqual(max(head.front), 8, delta=2)

        def coin(x, y):
            q = 24 * 24 - (x - 42) ** 2
            return (math.sqrt(q), ((x - 42) / 24, 0.0, math.sqrt(q) / 24)) if q > 0 and 16 < y < 32 else None
        top = solid.build(scene(either(coin, upright(42, 30, 80, 4)))).parts[0]
        self.assertGreater(abs(top.symmetry.axis[1]), 0.98)
        self.assertAlmostEqual(max(top.front), 24, delta=4)

    def test_each_part_is_closed_and_in_its_place(self):
        s = solid.build(scene(mug()))
        for step in (1, 2, 3):
            pieces = [mesh.make(one, step) for one in s.parts]
            for m in pieces:
                closed(self, m)
            together, apart = mesh.join(pieces), mesh.join(pieces, 0.6)
            closed(self, together)
            self.assertAlmostEqual(mesh.volume(together), sum(mesh.volume(m) for m in pieces), delta=1)
            start = together.groups[1][0]

            def gap(m):
                return min(p[0] for p in m.points[start:]) - max(p[0] for p in m.points[:start])
            self.assertLess(gap(together), 0)       # the handle reaches into the body
            self.assertGreater(gap(apart), 3)
            wide = max(p[0] for p in together.points) - min(p[0] for p in together.points)
            cells = [p % s.w for p in range(s.w * s.h) if s.mask[p]]
            self.assertAlmostEqual(wide, max(cells) - min(cells) + 1, delta=1.5 * step)

    def test_the_file_has_an_object_for_each_part(self):
        s = solid.build(scene(mug()))
        text = mesh.obj(mesh.join([mesh.make(one, 2) for one in s.parts]))
        self.assertEqual([line for line in text.splitlines() if line.startswith("o ")], ["o thing-1", "o thing-2"])
        points = sum(line.startswith("v ") for line in text.splitlines())
        used = [int(n) for line in text.splitlines() if line.startswith("f ") for n in line.split()[1:]]
        self.assertEqual((min(used), max(used)), (1, points))

    def test_the_app_shows_them_together_apart_and_alone(self):
        s = self.app(scene(mug()))
        self.assertIn("2 parts", s.note)
        seen = []
        for _ in range(5):
            s.draw()
            seen.append((dict(s.keys())["p"], s.app.ops))
            self.assertTrue(s.key("p"))
        self.assertEqual([label for label, _ in seen],
                         ["Parts: together", "Parts: apart", "Parts: 1", "Parts: 2", "Parts: one piece"])
        for (_, a), (_, b) in zip(seen, seen[1:]):
            self.assertNotEqual(a, b)
        s.draw()
        self.assertEqual(s.app.ops, seen[0][1])     # round again to the first
        s.key("p"), s.key("p"), s.key("p")
        s.save("handle.obj")
        self.assertEqual(s.app.wrote.count("\no "), 1)
        s.key("p"), s.key("p")
        s.save("mug.obj")
        self.assertEqual(s.app.wrote.count("\no "), 2)

    def test_the_app_has_no_such_key_for_one_piece(self):
        s = self.app(scene(ball()))
        self.assertNotIn("p", dict(s.keys()))
        self.assertFalse(s.key("p"))


class TestBend(unittest.TestCase):
    def test_space_bends_outward_and_only_near_the_mouse(self):
        b = mesh.Bend(50, 50, 0, 30)
        self.assertEqual(b(50, 50, 0), (50, 50, 0))
        self.assertEqual(b(81, 50, 0), (81, 50, 0))
        last = 50
        for x in range(51, 82):                     # nothing is folded over
            now = b(x, 50, 0)[0]
            self.assertGreaterEqual(now, x)
            self.assertGreater(now, last)
            last = now

    def test_the_solid_bends_and_is_whole_again_when_the_mouse_is_gone(self):
        m = mesh.make(solid.build(scene(ball())))
        before = list(m.points)
        still = mesh.draw(m, 0, 0, 80, 80)
        bent = mesh.draw(m, 0, 0, 80, 80, bend=mesh.Bend(70, 40, 16, 34))
        self.assertNotEqual(still, bent)
        self.assertEqual(still, mesh.draw(m, 0, 0, 80, 80, bend=mesh.Bend(500, 500, 0, 30)))
        self.assertEqual(before, m.points)          # what is saved is not bent
        self.assertEqual([p for i, p in enumerate(bent) if i % 80 < 30], [p for i, p in enumerate(still) if i % 80 < 30])

    def test_the_app_draws_the_bend_where_the_mouse_is(self):
        spec = importlib.util.spec_from_file_location("image_to_3d_app", ROOT / "apps" / "image-to-3d" / "app.py")
        program = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(program)

        class Screen:
            mode, width, height, ops = "graphical", 640, 400, None

            def present(self, c):
                self.ops = protocol.validate_app_message({"cmd": "frame", "ops": c.ops}, "graphical")["ops"]
        a = Screen()
        s = program.Screen(a)
        s.picture = scene(ball())
        s.make()
        s.draw()
        still = a.ops
        self.assertFalse(s.mouse({"cmd": "pointer", "x": 20, "y": 100}))        # not over the solid
        self.assertTrue(s.mouse({"cmd": "pointer", "x": 430, "y": 200}))
        s.draw()
        self.assertGreater(sum(o[0] == "line" for o in a.ops), sum(o[0] == "line" for o in still) + 50)
        self.assertTrue(s.mouse({"cmd": "pointer", "x": 20, "y": 100}))         # it leaves: straight again
        s.draw()
        self.assertEqual(a.ops, still)
        self.assertTrue(s.key("m"))
        self.assertFalse(s.mouse({"cmd": "pointer", "x": 430, "y": 200}))

    def test_the_sdk_says_when_another_event_waits(self):
        a, b = socket.socketpair()
        with a, b:
            app = App(b)
            self.assertFalse(app.more())
            a.sendall(b'{"cmd":"pointer","x":1,"y":1}\n{"cmd":"pointer","x":2,"y":2}\n')
            events = app.events()
            self.assertTrue(app.more())
            self.assertEqual(next(events)["x"], 1)
            self.assertTrue(app.more())             # already read from the socket, not yet given out
            self.assertEqual(next(events)["x"], 2)
            self.assertFalse(app.more())


class TestService(Os):
    def host(self, *answers, groups=("picture",)):
        self.the_host = ServiceHost(self.paths, "image-to-3d", frozenset(groups))
        self.auth = self.authority(*answers)

    def call(self, name="picture.open", **args):
        return self.the_host.call({"cmd": "service", "id": 1, "name": name, "args": args}, self.auth)

    def file(self, name, data):
        p = Path(os.path.realpath(self.root)) / name
        p.write_bytes(data)
        return str(p)

    def test_a_big_picture_comes_whole_for_one_password_even_if_the_file_changes(self):
        data = BASELINE + random.Random(3).randbytes(600_000)
        path = self.file("photo.jpg", data)
        self.host(PW)
        got, at, n = b"", 0, 0
        while at < len(data):
            r = self.call(path=path, at=at)
            self.assertTrue(r["ok"], r["detail"])
            self.assertLess(len(json.dumps(r)), MAX_REPLY)
            got, at, n = got + base64.b64decode(r["data"]["data"]), r["data"]["end"], n + 1
            Path(path).write_bytes(b"something else")
        self.assertEqual((got, n), (data, 3))
        self.assertEqual(len(self.prompter.asked), 1)
        self.assertIn(path, str(self.prompter.asked[0]))
        self.assertFalse(self.call(path=path, at=5)["ok"], "once handed over it is gone")

    def test_only_the_file_that_was_named(self):
        one, two = self.file("a.png", png(4, 4, lambda x, y: (1, 2, 3)) + bytes(300_000)), self.file("b.png", b"\x89PNG\r\n\x1a\n")
        self.host(PW)
        self.assertFalse(self.call(path=one, at=9)["ok"], "no part without the first")
        self.assertTrue(self.call(path=one)["ok"])
        r = self.call(path=two, at=9)
        self.assertEqual((r["ok"], r["data"]), (False, {}))

    def test_nothing_that_is_not_a_picture(self):
        os.symlink(self.file("secret.txt", b"my password"), Path(self.root) / "x.png")
        for path, word in ((self.file("k.png", b"-----BEGIN PRIVATE KEY-----"), "not a picture"),
                           (self.file("n.bmp", b"BMy own notes, thirty letters long"), "not a picture"),
                           (self.file("p.ppm", b"P6x"), "not a picture"),
                           (str(self.root), "folder"), ("/dev/zero", "device"), ("relative.png", "whole path"),
                           (str(Path(self.root) / "x.png"), "not a picture")):
            self.host(PW)
            r = self.call(path=path)
            self.assertFalse(r["ok"], path)
            self.assertIn(word, r["detail"])
            self.assertEqual(r["data"], {})
        self.assertIn("secret.txt", str(self.prompter.asked[0]), "the prompt says where a link leads")

    def test_no_password_no_picture_and_no_permission_no_prompt(self):
        path = self.file("a.png", b"\x89PNG\r\n\x1a\n")
        self.host("wrong", "wrong", "wrong")
        self.assertFalse(self.call(path=path)["ok"])
        self.assertFalse(self.call(path=path, at=1)["ok"])
        self.host(PW, groups=("files",))
        self.assertFalse(self.call(path=path)["ok"])
        self.assertEqual(self.prompter.asked, [])

    def test_too_big(self):
        p = Path(self.root) / "big.png"
        with p.open("wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n")
            f.truncate(picfile.MOST + 1)
        self.host(PW)
        self.assertIn("bigger than", self.call(path=str(p))["detail"])

    def test_the_folder_list_names_pictures_and_folders_only(self):
        for n in ("b.PNG", "a.jpg", "notes.txt", ".hidden.png"):
            self.file(n, b"x")
        (Path(self.root) / "zoo").mkdir()
        self.host(PW)
        names = [(e["name"], e["dir"]) for e in self.call("picture.list", path=str(self.root))["data"]["entries"]]
        self.assertEqual([n for n in names if not n[1]], [("a.jpg", False), ("b.PNG", False)])
        self.assertIn(("zoo", True), names)
        self.assertNotIn("notes.txt", str(names))


class TestTheApp(Os):
    def test_it_packs_and_asks_for_two_things(self):
        self.assertEqual(sorted(pack(APP, self.root / "a.kapp").permissions), ["admin", "service:picture"])

    def run_app(self, mode, surface, picture, until, more=()):
        """The real app in the real sandbox: open ``picture``, type the password in the OS's prompt, wait for ``until``."""
        import socket
        import threading
        import time
        from kos import cli, loader
        from kos.auth import Authority, Throttle
        from kos.devices import ScriptedDevices
        from kos.kapp import KApp
        from kos.protocol import Channel
        from kos.sandbox import SandboxPolicy
        from kos.session import Session
        from kos.store import AppStore
        made = self.root / "image-to-3d.kapp"
        pack(APP, made)
        store = AppStore(self.paths)
        store.install(made, self.authority(PW))
        with self.authority(PW).authorize("app.run", "image-to-3d") as g:
            app = store.load_verified("image-to-3d", g)
        a, b = socket.socketpair()
        proc = loader.launch(loader.plan(app, b.fileno(), mode, None, ""), SandboxPolicy(), None)
        b.close()
        devices = ScriptedDevices()
        session = Session(name="image-to-3d", mode=mode, channel=Channel(a), proc=proc, surface=surface, devices=devices,
                          authority=Authority(self.paths, None, Throttle(self.paths, base=0)),
                          services=cli._services_for(self.paths, "image-to-3d", KApp.from_file(made).manifest.permissions),
                          preboot=("mouse", "keyboard"))
        keys = ["o", "backspace", "backspace", *picture, "enter"]
        devices.push(*[{"type": "key", "key": k} for k in keys])
        done = []

        def watch():
            typed, end = False, time.monotonic() + 40
            while time.monotonic() < end and not done:
                if surface.modal is not None and not typed:
                    typed = True
                    devices.push(*[{"type": "key", "key": c} for c in PW], {"type": "key", "key": "enter"})
                if until(session):
                    devices.push(*more)
                    time.sleep(1 if more else 0)
                    done.append(True)
                time.sleep(0.03)
            devices.push({"type": "interrupt"})
        t = threading.Thread(target=watch, daemon=True)
        t.start()
        session.run()
        t.join(2)
        self.assertTrue(done, "the app did not get there: " + str(session.page)[:300])
        return session.page

    def picture(self):
        p = scene(ball())
        path = Path(os.path.realpath(self.root)) / "ball.png"
        path.write_bytes(png(96, 96, lambda x, y: p.rgb[y * 96 + x]))
        return str(path)

    def test_the_whole_way_in_the_sandbox_with_drawing(self):
        from kos.display import HeadlessBackend
        from kos.windows3d import StandingSurface
        page = self.run_app("graphical", StandingSurface(HeadlessBackend(640, 400)), self.picture(),
                            lambda s: "the same all the way round" in str(s.page),
                            [{"type": "key", "key": "right"}, {"type": "key", "key": "+"}])
        text = " ".join(op[3] for op in page["ops"] if op[0] == "text")
        self.assertIn("Thickness: 125 percent", text)
        self.assertGreater(len(page["ops"]), 500)

    def test_the_whole_way_in_the_sandbox_as_text(self):
        import tempfile
        from kos.tui import TUISurface
        out = tempfile.TemporaryFile()
        self.addCleanup(out.close)
        page = self.run_app("tui", TUISurface(out.fileno(), 100, 30, "image-to-3d"), self.picture(),
                            lambda s: "the same all the way round" in str(s.page))
        self.assertGreater(sum(c in "=+*#%@" for line in page["lines"] for c in line), 100)


del test_system_apps            # its own tests run from its own file

if __name__ == "__main__":
    unittest.main()
