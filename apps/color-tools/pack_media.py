from __future__ import annotations
import qnum
import colorsys
import re
from packkit import shared_add
from records import Data, RecordList
from specs import R
from ui import Editor, Menu, Message, Prompt, Screen, SpaceHost, TextView
MAXVAULT = 390000
_NAMES = 'aliceblue f0f8ff antiquewhite faebd7 aqua 00ffff aquamarine 7fffd4 azure f0ffff beige f5f5dc black 000000 blue 0000ff blueviolet 8a2be2 brown a52a2a burlywood deb887 cadetblue 5f9ea0 chartreuse 7fff00 chocolate d2691e coral ff7f50 cornflowerblue 6495ed crimson dc143c darkblue 00008b darkcyan 008b8b darkgoldenrod b8860b darkgray a9a9a9 darkgreen 006400 darkkhaki bdb76b darkmagenta 8b008b darkolivegreen 556b2f darkorange ff8c00 darkorchid 9932cc darkred 8b0000 darksalmon e9967a darkseagreen 8fbc8f darkslateblue 483d8b darkslategray 2f4f4f darkturquoise 00ced1 darkviolet 9400d3 deeppink ff1493 deepskyblue 00bfff dimgray 696969 dodgerblue 1e90ff firebrick b22222 forestgreen 228b22 fuchsia ff00ff gainsboro dcdcdc gold ffd700 goldenrod daa520 gray 808080 green 008000 greenyellow adff2f hotpink ff69b4 indianred cd5c5c indigo 4b0082 ivory fffff0 khaki f0e68c lavender e6e6fa lawngreen 7cfc00 lightblue add8e6 lightcoral f08080 lightgray d3d3d3 lightgreen 90ee90 lightpink ffb6c1 lightsalmon ffa07a lightseagreen 20b2aa lightskyblue 87cefa lightyellow ffffe0 lime 00ff00 limegreen 32cd32 linen faf0e6 maroon 800000 mediumblue 0000cd mediumpurple 9370db mediumseagreen 3cb371 midnightblue 191970 mintcream f5fffa navy 000080 olive 808000 olivedrab 6b8e23 orange ffa500 orangered ff4500 orchid da70d6 palegreen 98fb98 peru cd853f pink ffc0cb plum dda0dd purple 800080 rebeccapurple 663399 red ff0000 royalblue 4169e1 salmon fa8072 sandybrown f4a460 seagreen 2e8b57 sienna a0522d silver c0c0c0 skyblue 87ceeb slateblue 6a5acd slategray 708090 snow fffafa springgreen 00ff7f steelblue 4682b4 tan d2b48c teal 008080 thistle d8bfd8 tomato ff6347 turquoise 40e0d0 violet ee82ee wheat f5deb3 white ffffff whitesmoke f5f5f5 yellow ffff00 yellowgreen 9acd32'.split()
NAMED = {_NAMES[i]: tuple((int(_NAMES[i + 1][j:j + 2], 16) for j in (0, 2, 4))) for i in range(0, len(_NAMES), 2)}
MATRICES = {'protanopia': ((qnum.Q(76143, 500000), qnum.Q(1052583, 1000000), -qnum.Q(51217, 250000)), (qnum.Q(114503, 1000000), qnum.Q(786281, 1000000), qnum.Q(6201, 62500)), (-qnum.Q(1941, 500000), -qnum.Q(12029, 250000), qnum.Q(525999, 500000))), 'deuteranopia': ((qnum.Q(183661, 500000), qnum.Q(430323, 500000), -qnum.Q(3562, 15625)), (qnum.Q(56017, 200000), qnum.Q(672501, 1000000), qnum.Q(47413, 1000000)), (-qnum.Q(591, 50000), qnum.Q(2147, 50000), qnum.Q(968881, 1000000))), 'tritanopia': ((qnum.Q(156941, 125000), -qnum.Q(76749, 1000000), -qnum.Q(178779, 1000000)), (-qnum.Q(78411, 1000000), qnum.Q(930809, 1000000), qnum.Q(73801, 500000)), (qnum.Q(4733, 1000000), qnum.Q(691367, 1000000), qnum.Q(3039, 10000)))}

def _r(v: qnum.Q) -> int:
    return max(0, min(255, int(v + qnum.Q(1, 2))))

def hexc(c) -> str:
    return qnum.percent('#%02x%02x%02x', tuple(c))

def parse_color(s: str) -> tuple:
    """hex (#rgb/#rrggbb), rgb(), hsl(), hsv(), 'r,g,b' or a CSS name -> (r,g,b). Raises ValueError."""
    s = s.strip().lower()
    if len(s) > 100:
        raise ValueError('too long')
    if s in NAMED:
        return NAMED[s]
    m = re.fullmatch('#?([0-9a-f]{3}|[0-9a-f]{6})', s)
    if m:
        h = m.group(1)
        if len(h) == 3:
            h = ''.join((c * 2 for c in h))
        return tuple((int(h[i:i + 2], 16) for i in (0, 2, 4)))
    m = re.fullmatch('(?:(rgb|hsl|hsv)\\s*\\(([^)]*)\\)|([\\d.,\\s]+))', s)
    if not m:
        raise ValueError(f'cannot read colour {s!r}')
    kind = m.group(1) or 'rgb'
    try:
        nums = [qnum.Q(t) for t in re.split('[\\s,]+', (m.group(2) or m.group(3)).replace('%', ' ').replace('deg', ' ').strip()) if t]
    except ValueError:
        raise ValueError(f'cannot read colour {s!r}') from None
    if len(nums) != 3 or not all((qnum.isfinite(n) for n in nums)):
        raise ValueError('a colour needs three numbers')
    a, b, c = nums
    if kind == 'rgb':
        if not all((0 <= n <= 255 for n in nums)):
            raise ValueError('rgb values are 0..255')
        return (_r(a), _r(b), _r(c))
    if not (0 <= b <= 100 and 0 <= c <= 100):
        raise ValueError('saturation/lightness/value are 0..100')
    h = qnum.qdiv(a % 360, 360)
    r = colorsys.hls_to_rgb(h, qnum.qdiv(c, 100), qnum.qdiv(b, 100)) if kind == 'hsl' else colorsys.hsv_to_rgb(h, qnum.qdiv(b, 100), qnum.qdiv(c, 100))
    return tuple((_r(v * 255) for v in r))

def to_hsl(c):
    h, l, s = colorsys.rgb_to_hls(*(qnum.qdiv(v, 255) for v in c))
    return (round(h * 360, 1) % 360, round(s * 100, 1), round(l * 100, 1))

def to_hsv(c):
    h, s, v = colorsys.rgb_to_hsv(*(qnum.qdiv(x, 255) for x in c))
    return (round(h * 360, 1) % 360, round(s * 100, 1), round(v * 100, 1))

def to_cmyk(c):
    r, g, b = (qnum.qdiv(v, 255) for v in c)
    k = 1 - max(r, g, b)
    if k >= 1:
        return (qnum.Q(0, 1), qnum.Q(0, 1), qnum.Q(0, 1), qnum.Q(100, 1))
    return tuple((round(100 * v, 1) for v in (qnum.qdiv(1 - r - k, 1 - k), qnum.qdiv(1 - g - k, 1 - k), qnum.qdiv(1 - b - k, 1 - k), k)))

def nearest_name(c):
    """-> (name, hex, distance) among the built-in table (plain RGB distance, not perceptual)."""
    name = min(sorted(NAMED), key=lambda n: sum(((NAMED[n][i] - c[i]) ** 2 for i in range(3))))
    return (name, hexc(NAMED[name]), round(qnum.sqrt(sum(((NAMED[name][i] - c[i]) ** 2 for i in range(3)))), 1))

def _lin(v: int) -> qnum.Q:
    v = qnum.qdiv(v, 255)
    return qnum.qdiv(v, qnum.Q(323, 25)) if v <= qnum.Q(809, 20000) else qnum.power(qnum.qdiv(v + qnum.Q(11, 200), qnum.Q(211, 200)), qnum.Q(12, 5))

def _unlin(v: qnum.Q) -> int:
    v = max(qnum.Q(0, 1), min(qnum.Q(1, 1), v))
    return _r(255 * (qnum.Q(323, 25) * v if v <= qnum.Q(7827, 2500000) else qnum.Q(211, 200) * qnum.power(v, qnum.qdiv(1, qnum.Q(12, 5))) - qnum.Q(11, 200)))

def luminance(c) -> qnum.Q:
    return qnum.Q(1063, 5000) * _lin(c[0]) + qnum.Q(447, 625) * _lin(c[1]) + qnum.Q(361, 5000) * _lin(c[2])

def contrast(a, b) -> qnum.Q:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return qnum.qdiv(hi + qnum.Q(1, 20), lo + qnum.Q(1, 20))

def verdicts(ratio: qnum.Q) -> dict:
    return {'AA normal text (4.5)': ratio >= qnum.Q(9, 2), 'AA large text (3)': ratio >= 3, 'AAA normal text (7)': ratio >= 7, 'AAA large text (4.5)': ratio >= qnum.Q(9, 2)}

def rotate(c, deg: qnum.Q):
    h, s, l = to_hsl(c)
    return tuple((_r(v * 255) for v in colorsys.hls_to_rgb(qnum.qdiv((h + deg) % 360, 360), qnum.qdiv(l, 100), qnum.qdiv(s, 100))))

def palettes(c) -> dict:
    return {'complementary': [c, rotate(c, 180)], 'triad': [c, rotate(c, 120), rotate(c, 240)], 'analogous': [rotate(c, -30), c, rotate(c, 30)]}

def simulate(c, kind: str):
    """Colour-blindness simulation of one colour. Approximate: a model, not a medical test."""
    if kind == 'achromatopsia':
        y = _unlin(luminance(c))
        return (y, y, y)
    m, lin = (MATRICES[kind], [_lin(v) for v in c])
    return tuple((_unlin(sum((m[i][j] * lin[j] for j in range(3)))) for i in range(3)))

def gradient(a, b, n: int) -> list:
    n = max(2, min(64, n))
    return [tuple((_r(a[i] + qnum.qdiv((b[i] - a[i]) * k, n - 1)) for i in range(3))) for k in range(n)]

def describe(c) -> list:
    nm = nearest_name(c)
    return [f'hex    {hexc(c)}', f'rgb    {c[0]}, {c[1]}, {c[2]}', qnum.percent('hsl    %g, %g%%, %g%%', to_hsl(c)), qnum.percent('hsv    %g, %g%%, %g%%', to_hsv(c)), qnum.percent('cmyk   %g%%, %g%%, %g%%, %g%%', to_cmyk(c)), f'nearest name: {nm[0]} {nm[1]} (distance {nm[2]})']

def _tokens(s: str) -> list:
    return re.findall('[a-z]+\\([^)]*\\)|[^\\s|]+', s.lower()) if '|' not in s else [t.strip() for t in s.lower().split('|')]

def run_tool(name: str, text: str) -> list:
    """The text of one Color Tools command -> result lines. Raises ValueError."""
    t = _tokens(text[:300])
    if name == 'convert':
        return describe(parse_color(' '.join(t)))
    if name == 'contrast':
        if len(t) != 2:
            raise ValueError('give two colours: foreground background')
        r = contrast(parse_color(t[0]), parse_color(t[1]))
        return [f'contrast ratio {r:.2f}:1'] + [f"{k}: {('pass' if v else 'FAIL')}" for k, v in verdicts(r).items()]
    if name == 'palette':
        return [f'{k}: ' + '  '.join((hexc(c) for c in v)) for k, v in palettes(parse_color(' '.join(t))).items()]
    if name == 'blind':
        c = parse_color(' '.join(t))
        return [f'original {hexc(c)}'] + [f'{k}: {hexc(simulate(c, k))}' for k in (*MATRICES, 'achromatopsia')]
    if name == 'gradient':
        if len(t) != 3 or not t[2].isdigit():
            raise ValueError('give: colour1 colour2 steps')
        return [hexc(c) for c in gradient(parse_color(t[0]), parse_color(t[1]), int(t[2]))]
    raise ValueError('unknown tool')
PALETTES = R('palettes', 'Palettes', 'palette', 'name*; colors*')

class SavePalette(TextView):

    def __init__(self, host, title, lines, cols):
        super().__init__(title, lines)
        self.host, self.cols = (host, cols)

    def key(self, k):
        if k == 'enter':
            ok = shared_add(self.host, 'palettes', {'name': f'palette {self.cols[:7]}', 'colors': self.cols})
            self.lines = self.lines[:-1] + ['saved' if ok else 'could not save (palettes folder refused)']
            return None
        return super().key(k)

def make_colors(host, entry) -> Screen:

    def tool(name, label, ask):

        def done(text):
            try:
                lines = run_tool(name, text)
            except ValueError as e:
                return ('push', Message('Colour Tools', [str(e)]))
            host.put('last-result', '\n'.join(lines)[:MAXVAULT])
            if name == 'palette':
                cols = ','.join(re.findall('#[0-9a-f]{6}', lines[0]))
                lines = lines + ['', 'Press Enter to save the complementary palette to Saved palettes.']
                return ('push', SavePalette(host, label, lines, cols))
            return ('push', TextView(label, lines))
        return ('push', Prompt(label, ask, on_done=done))
    about = ['Works on colour values you type. It cannot measure colours on your screen or', 'pick them from the display or a camera: KOS apps have no screen access.', 'Names: a built-in table of common CSS colours. Colour-blindness: approximate.']
    ent = [('Convert a colour (hex / rgb / hsl / hsv / name)', lambda: tool('convert', 'Convert', 'Colour, e.g. #336699, rgb(10,20,30), hsl(210,50%,40%), tomato:')), ('Contrast ratio (WCAG)', lambda: tool('contrast', 'Contrast', 'Foreground and background, e.g. #777 #fff:')), ('Palette: complementary, triad, analogous', lambda: tool('palette', 'Palette', 'Base colour:')), ('Colour-blindness simulation', lambda: tool('blind', 'Colour blindness', 'Colour:')), ('Gradient steps', lambda: tool('gradient', 'Gradient', 'Start end steps, e.g. #000 #fff 5:')), ('Saved palettes (shared folder)', lambda: ('push', RecordList(Data(SpaceHost(host, 'palettes'), PALETTES)))), ('About and limits', lambda: ('push', TextView('About', about)))]
    return Menu('Color Tools', ent, ['Type a colour, get every notation, contrast, palettes and more.'])
