"""Open a picture: PNG, JPEG, BMP and PPM/PGM bytes -> a small grid of colours.

The OS hands the app the file's bytes and nothing else; every byte is untrusted and is read here, inside the
app's sandbox. The answer is a :class:`Picture` no bigger than asked for (areas are averaged, so thin lines and
noise do not turn into dots), turned the right way up when the camera wrote down which way it was held.

A big JPEG is not decoded in full and then shrunk: its 8 x 8 blocks are decoded straight at 1/8, 1/4 or 1/2 size,
the smallest that still holds more detail than the grid keeps. Standard library only.
"""

import math
import struct
import zlib

MAX_SIDE = 20_000
MAX_PIXELS = 50_000_000


class PictureError(ValueError):
    """The bytes are not a picture this app can open; the text says why."""


class Picture:
    """``rgb``: one (r, g, b) per cell, row by row, 0..255 (not whole). ``alpha``: 0..255 per cell, or None."""

    def __init__(self, width, height, rgb, alpha=None):
        self.width, self.height, self.rgb, self.alpha = width, height, rgb, alpha


def looks_like(data):
    for magic, kind in ((b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"), (b"BM", "bmp"), (b"P6", "ppm"), (b"P5", "ppm"),
                        (b"P3", "ppm"), (b"P2", "ppm"), (b"GIF8", "gif")):
        if data.startswith(magic):
            return kind
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[4:8] == b"ftyp":
        return "heic"
    return ""


def open_picture(data, side):
    """Decode ``data`` to a Picture whose longest side is at most ``side``."""
    kind = looks_like(data)
    try:
        if kind == "png":
            return _png(data, side)
        if kind == "jpeg":
            return _jpeg(data, side)
        if kind == "bmp":
            return _bmp(data, side)
        if kind == "ppm":
            return _ppm(data, side)
    except PictureError:
        raise
    except (IndexError, KeyError, TypeError, StopIteration, struct.error, zlib.error, ValueError, ZeroDivisionError,
            OverflowError):
        raise PictureError("the picture is damaged or cut short") from None
    if kind:
        raise PictureError(f"{kind.upper()} pictures are not supported: save it as PNG or JPEG first")
    raise PictureError("that is not a picture (PNG, JPEG, BMP or PPM)")


def _check(w, h):
    if not (1 <= w <= MAX_SIDE and 1 <= h <= MAX_SIDE) or w * h > MAX_PIXELS:
        raise PictureError(f"the picture is too big ({w} x {h})" if w > 0 and h > 0 else "the picture has no size")


def shrink(w, h, side, pixel, has_alpha=False):
    """Average ``pixel(x, y)`` (a tuple of 3 or 4 numbers) over areas, to at most ``side`` cells. At most 4 x 4 samples
    are taken in each cell, spread evenly: enough to stop noise, and a big picture stays quick."""
    big = max(w, h)
    nw, nh = (w, h) if big <= side else (max(1, round(w * side / big)), max(1, round(h * side / big)))

    def spots(n, new):
        out = []
        for i in range(new):
            lo, hi = i * n // new, max(i * n // new + 1, (i + 1) * n // new)
            k = min(4, hi - lo)
            out.append([lo + (2 * j + 1) * (hi - lo) // (2 * k) for j in range(k)])
        return out
    xs, ys = spots(w, nw), spots(h, nh)
    rgb, alpha = [], [] if has_alpha else None
    for yy in ys:
        for xx in xs:
            r = g = b = a = weight = 0
            for y in yy:
                for x in xx:
                    p = pixel(x, y)
                    k = p[3] if has_alpha else 1
                    r, g, b, a, weight = r + p[0] * k, g + p[1] * k, b + p[2] * k, a + k, weight + k
            rgb.append((r / weight, g / weight, b / weight) if weight else (0.0, 0.0, 0.0))
            if has_alpha:
                alpha.append(a / (len(xx) * len(yy)))
    return Picture(nw, nh, rgb, alpha)


# ---- PNG ----------------------------------------------------------------------------------------------------

def _unfilter(raw, at, rows, stride, step):
    """Undo the PNG line filters. Returns (lines, where the next pass starts)."""
    out, prev = [], bytes(stride)
    for _ in range(rows):
        kind, line = raw[at], bytearray(raw[at + 1:at + 1 + stride])
        if len(line) != stride:
            raise PictureError("the picture is damaged or cut short")
        at += stride + 1
        if kind == 1:
            for i in range(step, stride):
                line[i] = (line[i] + line[i - step]) & 255
        elif kind == 2:
            line = bytearray([(a + b) & 255 for a, b in zip(line, prev)])
        elif kind == 3:
            for i in range(stride):
                left = line[i - step] if i >= step else 0
                line[i] = (line[i] + (left + prev[i]) // 2) & 255
        elif kind == 4:
            for i in range(min(step, stride)):
                line[i] = (line[i] + prev[i]) & 255
            for i in range(step, stride):
                a, b, c = line[i - step], prev[i], prev[i - step]
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - c - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        elif kind:
            raise PictureError("the picture is damaged")
        prev = line
        out.append(line)
    return out, at


def _png(data, side):
    at, idat, head, palette, clear = 8, [], None, None, b""
    while at + 8 <= len(data):
        n, kind = struct.unpack(">I4s", data[at:at + 8])
        body = data[at + 8:at + 8 + n]
        at += n + 12
        if kind == b"IHDR":
            head = struct.unpack(">IIBBBBB", body)
        elif kind == b"PLTE":
            palette = [tuple(body[i:i + 3]) for i in range(0, len(body) - 2, 3)]
        elif kind == b"tRNS":
            clear = body
        elif kind == b"IDAT":
            idat.append(body)
        elif kind == b"IEND":
            break
    if not head:
        raise PictureError("the picture is damaged")
    w, h, depth, color, _, _, laced = head
    _check(w, h)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color]
    if depth not in (1, 2, 4, 8, 16) or (depth < 8 and channels > 1):
        raise PictureError("the picture is damaged")
    bits = depth * channels
    step = max(1, bits // 8)
    passes = [(0, 0, 1, 1)] if not laced else [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4),
                                               (1, 0, 2, 2), (0, 1, 1, 2)]
    sizes = [((w - x + dx - 1) // dx, (h - y + dy - 1) // dy) for x, y, dx, dy in passes]
    want = sum(((pw * bits + 7) // 8 + 1) * ph for pw, ph in sizes if pw and ph)
    if want > 4 * MAX_PIXELS:
        raise PictureError(f"the picture is too big ({w} x {h})")
    raw = zlib.decompressobj().decompress(b"".join(idat), want + 1)
    if len(raw) < want:
        raise PictureError("the picture is damaged or cut short")
    parts, pos = [], 0
    for pw, ph in sizes:
        lines, pos = _unfilter(raw, pos, ph, (pw * bits + 7) // 8, step) if pw and ph else ([], pos)
        parts.append(lines)
    # one transparent colour, for pictures without an alpha channel
    key = struct.unpack(f">{channels}H", clear[:2 * channels]) if clear and color in (0, 2) else None
    wide = depth // 8 if depth >= 8 else 0
    top = (1 << depth) - 1
    alpha = color in (4, 6) or bool(clear)

    def value(line, x):                             # the raw channels of one pixel
        if wide == 1:
            return line[x * channels:x * channels + channels]
        if wide == 2:
            i = x * step
            return [line[i + 2 * c] << 8 | line[i + 2 * c + 1] for c in range(channels)]
        return (line[x * depth >> 3] >> (8 - depth - (x * depth & 7)) & top,)

    def pixel(x, y):
        if laced:
            for (x0, y0, dx, dy), lines in zip(passes, parts):
                if x >= x0 and y >= y0 and (x - x0) % dx == 0 and (y - y0) % dy == 0:
                    v = value(lines[(y - y0) // dy], (x - x0) // dx)
                    break
        else:
            v = value(parts[0][y], x)
        if color == 3:
            return (*palette[v[0]], clear[v[0]] if v[0] < len(clear) else 255)
        seen = 0 if key and tuple(v) == key else 255
        if depth != 8:
            v = [c * 255 / top for c in v]
        if color == 0:
            return v[0], v[0], v[0], seen
        if color == 2:
            return v[0], v[1], v[2], seen
        return (v[0], v[0], v[0], v[1]) if color == 4 else v
    return shrink(w, h, side, pixel, alpha)


# ---- BMP and PPM --------------------------------------------------------------------------------------------

def _bmp(data, side):
    start, head = struct.unpack("<I", data[10:14])[0], struct.unpack("<I", data[14:18])[0]
    if head < 40:
        raise PictureError("this old kind of BMP is not supported")
    w, h, _, bits, packed = struct.unpack("<iiHHI", data[18:34])
    flip, h = h > 0, abs(h)
    _check(w, h)
    if bits not in (8, 24, 32) or packed not in ((0, 3) if bits == 32 else (0,)):
        raise PictureError("this kind of BMP is not supported (only 8, 24 and 32 bits, not packed)")
    stride, n = (w * bits + 31) // 32 * 4, bits // 8
    if len(data) < start + stride * h:
        raise PictureError("the picture is damaged or cut short")

    def pixel(x, y):
        i = start + stride * (h - 1 - y if flip else y) + x * n
        if n == 1:
            i = 14 + head + 4 * data[i]
        return data[i + 2], data[i + 1], data[i]
    return shrink(w, h, side, pixel)


def _ppm(data, side):
    words, at = [], 2
    while len(words) < 3:                           # width, height, the largest value; '#' starts a comment
        while data[at:at + 1].isspace() or data[at:at + 1] == b"#":
            at = data.index(b"\n", at) if data[at:at + 1] == b"#" else at + 1
        end = at
        while data[end:end + 1].isdigit():
            end += 1
        words.append(int(data[at:end]))
        at = end
    w, h, top = words
    _check(w, h)
    if not 1 <= top <= 255:
        raise PictureError("this kind of PPM is not supported (more than 8 bits)")
    n = 3 if data[1:2] in b"36" else 1
    body = data[at + 1:] if data[1:2] in b"56" else bytes(min(255, int(v)) for v in data[at:].split())
    if len(body) < w * h * n:
        raise PictureError("the picture is damaged or cut short")
    k = 255 / top

    def pixel(x, y):
        i = (y * w + x) * n
        return (body[i] * k, body[i + 1] * k, body[i + 2] * k) if n == 3 else (body[i] * k,) * 3
    return shrink(w, h, side, pixel)


# ---- JPEG ---------------------------------------------------------------------------------------------------

ZIGZAG = (0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
          35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63)


def _huffman(counts, symbols):
    """A table by the next 16 bits: (how many bits the code has, what it means)."""
    table, code_at = [(0, 0)] * 65536, 0
    k = 0
    for length in range(1, 17):
        for _ in range(counts[length - 1]):
            span = 1 << (16 - length)
            if code_at + span > 65536:
                raise PictureError("the picture is damaged")
            table[code_at:code_at + span] = [(length, symbols[k])] * span
            code_at += span
            k += 1
    return table


class _Bits:
    """The bits of one stretch between restart markers. Past the end it reads zeros, as decoders do."""

    def __init__(self, data):
        self.data, self.at, self.acc, self.n = data, 0, 0, 0
        self.left = len(data) + 64                  # how far past the end a cut picture may read

    def fill(self):
        chunk = self.data[self.at:self.at + 8]
        self.at += 8
        if self.at > self.left:
            raise PictureError("the picture is damaged or cut short")
        self.acc = (self.acc & ((1 << self.n) - 1)) << 64 | int.from_bytes(chunk.ljust(8, b"\0"), "big")
        self.n += 64

    def code(self, table):
        if self.n < 16:
            self.fill()
        size, symbol = table[self.acc >> (self.n - 16) & 0xFFFF]
        if not size:
            raise PictureError("the picture is damaged")
        self.n -= size
        return symbol

    def take(self, k):
        if not k:
            return 0
        if self.n < k:
            self.fill()
        self.n -= k
        return self.acc >> self.n & ((1 << k) - 1)

    def signed(self, k):
        v = self.take(k)
        return v if not k or v >> (k - 1) else v - (1 << k) + 1


class _Part:                                        # one colour component
    def __init__(self, ident, h, v, table):
        self.ident, self.h, self.v, self.table = ident, h, v, table
        self.blocks, self.wide, self.high, self.last = [], 0, 0, 0


def _orientation(body):
    """The way the camera was held (1..8), from an Exif block."""
    if body[:6] != b"Exif\0\0":
        return 1
    tiff = body[6:]
    end = "<" if tiff[:2] == b"II" else ">"
    at = struct.unpack(end + "I", tiff[4:8])[0]
    for i in range(struct.unpack(end + "H", tiff[at:at + 2])[0]):
        tag, _, _, value = struct.unpack(end + "HHIH", tiff[at + 2 + 12 * i:at + 12 + 12 * i])
        if tag == 0x112:
            return value if 1 <= value <= 8 else 1
    return 1


def _turn(p, how):
    """Turn a picture upright: ``how`` is the Exif orientation."""
    if how == 1:
        return p
    w, h = p.width, p.height
    nw, nh = (h, w) if how >= 5 else (w, h)
    back = {2: lambda x, y: (w - 1 - x, y), 3: lambda x, y: (w - 1 - x, h - 1 - y), 4: lambda x, y: (x, h - 1 - y),
            5: lambda x, y: (y, x), 6: lambda x, y: (y, h - 1 - x), 7: lambda x, y: (w - 1 - y, h - 1 - x),
            8: lambda x, y: (w - 1 - y, x)}[how]
    rgb = []
    for y in range(nh):
        for x in range(nw):
            sx, sy = back(x, y)
            rgb.append(p.rgb[sy * w + sx])
    return Picture(nw, nh, rgb)


def _jpeg(data, side):
    at, quant, dc, ac, parts, restart = 2, {}, {}, {}, None, 0
    how, adobe, w, h, progressive, size, seen = 1, -1, 0, 0, False, 8, False
    while at + 4 <= len(data):
        if data[at] != 0xFF:
            at += 1
            continue
        mark = data[at + 1]
        if mark == 0xFF or mark == 0 or 0xD0 <= mark <= 0xD8 or mark == 1:
            at += 1 if mark == 0xFF else 2
            continue
        if mark == 0xD9:
            break
        n = data[at + 2] << 8 | data[at + 3]
        body = data[at + 4:at + 2 + n]
        at += 2 + n
        if mark == 0xDB:
            i = 0
            while i < len(body):
                wide, ident = body[i] >> 4, body[i] & 15
                step = 2 if wide else 1
                quant[ident] = [int.from_bytes(body[i + 1 + k * step:i + 1 + (k + 1) * step], "big") for k in range(64)]
                i += 1 + 64 * step
        elif mark == 0xC4:
            i = 0
            while i < len(body):
                counts = body[i + 1:i + 17]
                total = sum(counts)
                (ac if body[i] >> 4 else dc)[body[i] & 15] = _huffman(counts, body[i + 17:i + 17 + total])
                i += 17 + total
        elif mark == 0xE1:
            try:
                how = _orientation(body)
            except (IndexError, struct.error):
                how = 1
        elif mark == 0xEE and body[:5] == b"Adobe":
            adobe = body[11]
        elif mark == 0xDD:
            restart = body[0] << 8 | body[1]
        elif mark in (0xC0, 0xC1, 0xC2):
            if parts:
                raise PictureError("the picture is damaged")
            progressive = mark == 0xC2
            deep, h, w, count = struct.unpack(">BHHB", body[:6])
            _check(w, h)
            if deep != 8 or count not in (1, 3):
                raise PictureError("this kind of JPEG is not supported (12 bits or CMYK)")
            parts = [_Part(body[6 + 3 * i], body[7 + 3 * i] >> 4, body[7 + 3 * i] & 15, body[8 + 3 * i]) for i in range(count)]
            if any(not 1 <= p.h <= 4 or not 1 <= p.v <= 4 for p in parts):
                raise PictureError("the picture is damaged")
            if count == 1:
                parts[0].h = parts[0].v = 1
            hm, vm = max(p.h for p in parts), max(p.v for p in parts)
            across, down = -(-w // (8 * hm)), -(-h // (8 * vm))
            # the smallest of 1, 2, 4 or 8 pixels a block that still holds twice the detail that is kept
            size = next((s for s in (1, 2, 4) if max(w, h) * s >= 16 * side), 8)
            for p in parts:
                p.wide, p.high = across * p.h, down * p.v
                p.seen_w, p.seen_h = -(-w * p.h // (8 * hm)), -(-h * p.v // (8 * vm))
                p.blocks = [None] * (p.wide * p.high)
        elif 0xC3 <= mark <= 0xCF and mark != 0xC8 and mark != 0xCC:
            raise PictureError("this kind of JPEG is not supported (lossless or arithmetic)")
        elif mark == 0xDA:
            if not parts:
                raise PictureError("the picture is damaged")
            end = at
            while True:                             # the scan ends at the next marker that is not a restart
                end = data.find(b"\xff", end)
                if end < 0 or end + 1 >= len(data):
                    end = len(data)
                    break
                if data[end + 1] and not 0xD0 <= data[end + 1] <= 0xD7:
                    break
                end += 2
            picked = []
            for i in range(body[0]):
                p = next(p for p in parts if p.ident == body[1 + 2 * i])
                picked.append((p, dc.get(body[2 + 2 * i] >> 4), ac.get(body[2 + 2 * i] & 15)))
            k = 1 + 2 * body[0]
            lo, hi, high, low = body[k], body[k + 1], body[k + 2] >> 4, body[k + 2] & 15
            if hi > 63 or lo > hi:
                raise PictureError("the picture is damaged")
            if not (progressive and lo and size == 1):      # at 1/8 size only the blocks' averages are used
                _scan(data[at:end], picked, restart, (across, down), progressive, lo, hi, high, low, size)
            seen = True
            at = end
    if not seen:
        raise PictureError("the picture is damaged or cut short")
    planes = [(_plane(p, quant[p.table], size), p.wide * size, p.h, p.v) for p in parts]
    sw, sh = -(-w * size // 8), -(-h * size // 8)
    if len(planes) == 1:
        lum, line = planes[0][0], planes[0][1]

        def pixel(x, y):
            v = min(255.0, max(0.0, lum[y * line + x]))
            return v, v, v
    else:
        (y0, l0, h0, v0), (y1, l1, h1, v1), (y2, l2, h2, v2) = planes

        def pixel(x, y):
            a = y0[y * v0 // vm * l0 + x * h0 // hm]
            b = y1[y * v1 // vm * l1 + x * h1 // hm]
            c = y2[y * v2 // vm * l2 + x * h2 // hm]
            if adobe == 0:                          # stored as red, green, blue
                rgb = a, b, c
            else:
                b, c = b - 128, c - 128
                rgb = a + 1.402 * c, a - 0.344136 * b - 0.714136 * c, a + 1.772 * b
            return tuple([min(255.0, max(0.0, v)) for v in rgb])
    return _turn(shrink(sw, sh, side, pixel), how)


def _scan(raw, picked, restart, mcus, progressive, lo, hi, high, low, size):
    """Read one scan's coefficients into the components' blocks (kept in zigzag order)."""
    stretches, start, i = [], 0, 0
    while restart:                                  # cut at the restart markers
        i = raw.find(b"\xff", i)
        if i < 0 or i + 1 >= len(raw):
            break
        if raw[i + 1]:
            stretches.append(raw[start:i])
            start = i + 2
        i += 2
    stretches.append(raw[start:])
    alone = len(picked) == 1
    if alone:                                       # one component: its own blocks, without the padding ones
        p = picked[0][0]
        order = [[(0, y * p.wide + x)] for y in range(p.seen_h) for x in range(p.seen_w)]
    else:
        order = []
        for my in range(mcus[1]):
            for mx in range(mcus[0]):
                order.append([(k, (my * p.v + v) * p.wide + mx * p.h + u)
                              for k, (p, _, _) in enumerate(picked) for v in range(p.v) for u in range(p.h)])
    # how far along the zigzag the small sizes look; a progressive picture is refined later, so it keeps everything
    keep = 1 if size == 1 else 64 if progressive else {2: 5, 4: 25, 8: 64}[size]
    per = restart or len(order)
    for s, first in enumerate(range(0, len(order), per)):
        if s >= len(stretches):
            break                                   # cut short: what is missing stays grey
        bits, run = _Bits(stretches[s].replace(b"\xff\0", b"\xff")), 0
        last = [0] * len(picked)
        try:
            for unit in order[first:first + per]:
                for k, where in unit:
                    p, dct, act = picked[k]
                    block = p.blocks[where]
                    if block is None:
                        block = p.blocks[where] = [0] * keep
                    if not progressive:
                        last[k] += bits.signed(bits.code(dct))
                        block[0] = last[k]
                        _run(bits, act, block, keep)
                    elif not lo:
                        if high:
                            block[0] |= bits.take(1) << low
                        else:
                            last[k] += bits.signed(bits.code(dct))
                            block[0] = last[k] << low
                    elif high:
                        run = _refine(bits, act, block, lo, hi, low, run)
                    else:
                        run = _first(bits, act, block, lo, hi, low, run, keep)
        except PictureError:
            if s == 0 and first == 0 and all(b is None for b in picked[0][0].blocks[1:]):
                raise
            # a damaged stretch: keep what was read, as every viewer does


def _run(bits, table, block, keep):
    i = 1
    code, signed = bits.code, bits.signed
    while i < 64:
        rs = code(table)
        n = rs & 15
        if not n:
            if rs != 0xF0:
                return
            i += 16
            continue
        i += rs >> 4
        v = signed(n)
        if i < keep:
            block[i] = v
        i += 1


def _first(bits, table, block, lo, hi, low, run, keep):
    if run:
        return run - 1
    i = lo
    while i <= hi:
        rs = bits.code(table)
        r, n = rs >> 4, rs & 15
        if not n:
            if r < 15:
                return (1 << r) - 1 + bits.take(r)
            i += 16
            continue
        i += r
        v = bits.signed(n) << low
        if i < keep:
            block[i] = v
        i += 1
    return 0


def _refine(bits, table, block, lo, hi, low, run):
    """The second look at coefficients: every one already known gets one more bit."""
    one, i = 1 << low, lo

    def more(v):
        return v if not bits.take(1) or v & one else v + one if v > 0 else v - one
    if not run:
        while i <= hi:
            rs = bits.code(table)
            r, n, new = rs >> 4, rs & 15, 0
            if n:
                new = one if bits.take(1) else -one
            elif r < 15:
                run = (1 << r) + bits.take(r)
                break
            while i <= hi:
                if block[i]:
                    block[i] = more(block[i])
                elif not r:
                    if new:
                        block[i] = new
                    i += 1
                    break
                else:
                    r -= 1
                i += 1
    if run:
        while i <= hi:
            if block[i]:
                block[i] = more(block[i])
            i += 1
        run -= 1
    return run


def _plane(part, quant, size):
    """A component's blocks as brightness values, ``size`` x ``size`` for each."""
    line = part.wide * size
    out = [128.0] * (line * part.high * size)
    if size == 1:
        q = quant[0] / 8
        return [128.0 + b[0] * q if b else 128.0 for b in part.blocks]
    # the small sizes use the lowest frequencies alone, scaled so the average stays the same
    wave = [[math.cos((2 * x + 1) * u * math.pi / (2 * size)) * math.sqrt((2 if u else 1) / size) for x in range(size)]
            for u in range(size)]
    used = [(k, z >> 3, z & 7, quant[k] * size / 8) for k, z in enumerate(ZIGZAG) if z >> 3 < size and z & 7 < size]
    span = range(size)
    for i, b in enumerate(part.blocks):
        if not b:
            continue
        top, left = i // part.wide * size, i % part.wide * size
        if not any(b[1:]):
            v = 128.0 + b[0] * quant[0] / 8
            for y in span:
                out[(top + y) * line + left:(top + y) * line + left + size] = [v] * size
            continue
        rows = {}
        for k, v, u, q in used:
            if b[k]:
                c = b[k] * q
                r = rows.get(v)
                if r is None:
                    r = rows[v] = [0.0] * size
                wu = wave[u]
                for x in span:
                    r[x] += c * wu[x]
        for y in span:
            line_at = (top + y) * line + left
            total = [128.0] * size
            for v, r in rows.items():
                m = wave[v][y]
                for x in span:
                    total[x] += m * r[x]
            out[line_at:line_at + size] = total
    return out
