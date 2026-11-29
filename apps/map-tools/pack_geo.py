from __future__ import annotations
import qnum
import re
from kos.sdk import Canvas
from packkit import shared_items
from ui import Confirm, Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextView
RADIUS_KM = qnum.Q(7963761, 1250)
KM_PER_MI = qnum.Q(25146, 15625)
KM_PER_NMI = qnum.Q(463, 250)
MAX_TEXT = 100000
MAX_POINTS = 500
MAX_NODES = 5000

class GeoError(ValueError):
    """A user-facing complaint about input."""

def _clean(s) -> str:
    if not isinstance(s, str) or not s.strip():
        raise GeoError('type a coordinate')
    if len(s) > 200:
        raise GeoError('too long')
    if any((ord(c) < 32 or ord(c) == 127 for c in s)):
        raise GeoError('control characters are not allowed')
    for ch in '°º˚′’\'″”"':
        s = s.replace(ch, ' ')
    return s.replace('−', '-')

def _one(tok: str) -> tuple:
    """One half of a coordinate -> (signed degrees, hemisphere letter or '')."""
    t = tok.upper()
    letters = [c for c in t if c.isalpha()]
    if len(letters) > 1 or (letters and letters[0] not in 'NSEW'):
        raise GeoError(f"cannot read '{tok.strip()[:20]}'")
    ts = t.strip()
    if letters and (not (ts[0].isalpha() or ts[-1].isalpha())):
        raise GeoError(f"cannot read '{tok.strip()[:20]}'")
    body = ''.join((c for c in t if not c.isalpha())).strip()
    if body.count('-') > 1 or ('-' in body and (not body.startswith('-'))) or body.count('+') > 1 or ('+' in body and (not body.startswith('+'))):
        raise GeoError('misplaced sign')
    neg = body.startswith('-')
    nums = re.findall('\\d+(?:\\.\\d+)?|\\.\\d+', body)
    if not nums or len(nums) > 3 or re.sub('[\\d.\\s+-]', '', body):
        raise GeoError(f"cannot read '{tok.strip()[:20]}'")
    if len(nums) > 1 and (not all((n.isdigit() for n in nums[:-1]))):
        raise GeoError('only the last of degrees/minutes/seconds may have decimals')
    parts = [qnum.Q(n) for n in nums]
    if any((p >= 60 for p in parts[1:])):
        raise GeoError('minutes and seconds must be below 60')
    v = parts[0] + (qnum.qdiv(parts[1], 60) if len(parts) > 1 else 0) + (qnum.qdiv(parts[2], 3600) if len(parts) > 2 else 0)
    letter = letters[0] if letters else ''
    if letter and neg:
        raise GeoError('use either a minus sign or N/S/E/W, not both')
    return (-v if neg or letter in ('S', 'W') else v, letter)

def parse_coord(s) -> tuple:
    """'40.7128, -74.0060' | '40.7128N 74.0060W' | '40 42 46.1 N, 74 0 21.6 W' | 'N 40 42 46 W 74 0 21'
    -> (lat, lon) in decimal degrees. Raises GeoError."""
    t = _clean(s).replace(';', ',')
    if ',' in t:
        parts = t.split(',')
    else:
        idx = [i for i, c in enumerate(t.upper()) if c in 'NSEW']
        if len(idx) == 2:
            first_digit = next((i for i, c in enumerate(t) if c.isdigit() or c == '.'), len(t))
            cut = idx[1] if idx[0] < first_digit else idx[0] + 1
            parts = [t[:cut], t[cut:]]
        elif not idx and len(t.split()) == 2:
            parts = t.split()
        else:
            raise GeoError('separate latitude and longitude with a comma')
    if len(parts) != 2:
        raise GeoError('need exactly two numbers: latitude, longitude')
    (a, la), (b, lb) = (_one(parts[0]), _one(parts[1]))
    if la in ('E', 'W') or lb in ('N', 'S'):
        a, la, b, lb = (b, lb, a, la)
    if la not in ('', 'N', 'S') or lb not in ('', 'E', 'W'):
        raise GeoError('one value must be latitude (N/S), the other longitude (E/W)')
    if abs(a) > 90:
        raise GeoError('latitude must be between -90 and 90')
    if abs(b) > 180:
        raise GeoError('longitude must be between -180 and 180')
    return (a, b)

def fmt_dd(p) -> str:
    return f'{p[0]:.6f}, {p[1]:.6f}'

def fmt_hem(p) -> str:
    return f"{abs(p[0]):.6f} {('N' if p[0] >= 0 else 'S')}, {abs(p[1]):.6f} {('E' if p[1] >= 0 else 'W')}"

def _dms(v: qnum.Q, pos: str, neg: str) -> str:
    h = round(abs(v) * 360000)
    return f"""{h // 360000}° {h // 6000 % 60}' {qnum.qdiv(h % 6000, 100):.2f}" {(pos if v >= 0 else neg)}"""

def fmt_dms(p) -> str:
    return _dms(p[0], 'N', 'S') + ', ' + _dms(p[1], 'E', 'W')

def haversine(a, b) -> qnum.Q:
    """Great-circle distance in km."""
    p1, p2 = (qnum.radians(a[0]), qnum.radians(b[0]))
    h = qnum.sin(qnum.qdiv(p2 - p1, 2)) ** 2 + qnum.cos(p1) * qnum.cos(p2) * qnum.sin(qnum.qdiv(qnum.radians(b[1] - a[1]), 2)) ** 2
    return 2 * RADIUS_KM * qnum.asin(min(qnum.Q(1, 1), qnum.sqrt(h)))

def bearing(a, b) -> qnum.Q:
    """Initial bearing from a to b, degrees clockwise from north [0, 360)."""
    p1, p2, dl = (qnum.radians(a[0]), qnum.radians(b[0]), qnum.radians(b[1] - a[1]))
    y = qnum.sin(dl) * qnum.cos(p2)
    x = qnum.cos(p1) * qnum.sin(p2) - qnum.sin(p1) * qnum.cos(p2) * qnum.cos(dl)
    return (qnum.degrees(qnum.atan2(y, x)) + 360) % 360

def midpoint(a, b) -> tuple:
    p1, p2, l1, dl = (qnum.radians(a[0]), qnum.radians(b[0]), qnum.radians(a[1]), qnum.radians(b[1] - a[1]))
    bx, by = (qnum.cos(p2) * qnum.cos(dl), qnum.cos(p2) * qnum.sin(dl))
    pm = qnum.atan2(qnum.sin(p1) + qnum.sin(p2), qnum.hypot(qnum.cos(p1) + bx, by))
    lm = l1 + qnum.atan2(by, qnum.cos(p1) + bx)
    return (qnum.degrees(pm), (qnum.degrees(lm) + 540) % 360 - 180)

def destination(a, brg: qnum.Q, km: qnum.Q) -> tuple:
    p1, l1, th, d = (qnum.radians(a[0]), qnum.radians(a[1]), qnum.radians(brg), qnum.qdiv(km, RADIUS_KM))
    p2 = qnum.asin(max(-qnum.Q(1, 1), min(qnum.Q(1, 1), qnum.sin(p1) * qnum.cos(d) + qnum.cos(p1) * qnum.sin(d) * qnum.cos(th))))
    l2 = l1 + qnum.atan2(qnum.sin(th) * qnum.sin(d) * qnum.cos(p1), qnum.cos(d) - qnum.sin(p1) * qnum.sin(p2))
    return (qnum.degrees(p2), (qnum.degrees(l2) + 540) % 360 - 180)

def compass(deg: qnum.Q) -> str:
    names = 'N NNE NE ENE E ESE SE SSE S SSW SW WSW W WNW NW NNW'.split()
    return names[int(qnum.qdiv(deg % 360, qnum.Q(45, 2)) + qnum.Q(1, 2)) % 16]

def bbox(pts) -> tuple:
    """(south, west, north, east). Does not handle boxes that cross the 180th meridian."""
    return (min((p[0] for p in pts)), min((p[1] for p in pts)), max((p[0] for p in pts)), max((p[1] for p in pts)))

def _vec(p) -> tuple:
    la, lo = (qnum.radians(p[0]), qnum.radians(p[1]))
    return (qnum.cos(la) * qnum.cos(lo), qnum.cos(la) * qnum.sin(lo), qnum.sin(la))

def _dot(u, v):
    return u[0] * v[0] + u[1] * v[1] + u[2] * v[2]

def _cross(u, v):
    return (u[1] * v[2] - u[2] * v[1], u[2] * v[0] - u[0] * v[2], u[0] * v[1] - u[1] * v[0])

def sphere_area_km2(pts) -> qnum.Q:
    """Area of a polygon whose edges are great-circle arcs: fan of spherical triangles
    (Van Oosterom-Strackee signed excess). The smaller of the two regions the ring bounds."""
    pts = list(pts)
    if len(pts) > 1 and pts[0] == pts[-1]:
        pts.pop()
    if len(pts) < 3:
        return qnum.Q(0, 1)
    v = [_vec(p) for p in pts]
    tot = qnum.Q(0, 1)
    for b, c in zip(v[1:], v[2:]):
        tot += 2 * qnum.atan2(_dot(v[0], _cross(b, c)), 1 + _dot(v[0], b) + _dot(b, c) + _dot(c, v[0]))
    a = abs(tot) % (4 * qnum.pi)
    return min(a, 4 * qnum.pi - a) * RADIUS_KM ** 2

def path_km(pts, closed=False) -> qnum.Q:
    pts = list(pts)
    t = sum((haversine(a, b) for a, b in zip(pts, pts[1:])))
    return t + (haversine(pts[-1], pts[0]) if closed and len(pts) > 2 else qnum.Q(0, 1))
_DEPTH = {'Point': 0, 'MultiPoint': 1, 'LineString': 1, 'MultiLineString': 2, 'Polygon': 2, 'MultiPolygon': 3}

def _walk(c, d: int, counter: list):
    if d == 0:
        if not isinstance(c, list) or not 2 <= len(c) <= 3 or any((isinstance(x, bool) or not isinstance(x, (int, qnum.Q)) or (not qnum.isfinite(x)) for x in c)):
            raise GeoError('a position must be [longitude, latitude] (numbers)')
        if abs(c[0]) > 180 or abs(c[1]) > 90:
            raise GeoError('position out of range (longitude +-180, latitude +-90)')
        counter[0] += 1
        if counter[0] > MAX_POINTS * 20:
            raise GeoError('too many positions')
        return (qnum.Q(c[1]), qnum.Q(c[0]))
    if not isinstance(c, list):
        raise GeoError('coordinates must be arrays')
    return [_walk(x, d - 1, counter) for x in c]

def _geometry(g, info: dict) -> None:
    t = g.get('type')
    if t not in _DEPTH:
        raise GeoError(f'unknown geometry type {str(t)[:20]!r}')
    cs = _walk(g.get('coordinates'), _DEPTH[t], info['n'])
    info['types'][t] = info['types'].get(t, 0) + 1
    lines, rings = ([], [])
    if t == 'Point':
        info['shapes'].append(('point', [cs]))
    elif t == 'MultiPoint':
        info['shapes'] += [('point', [p]) for p in cs]
    elif t == 'LineString':
        lines = [cs]
    elif t == 'MultiLineString':
        lines = cs
    elif t == 'Polygon':
        rings = [cs]
    else:
        rings = cs
    for ln in lines:
        if len(ln) < 2:
            raise GeoError('a LineString needs at least 2 positions')
        info['length'] += path_km(ln)
        info['shapes'].append(('line', ln))
    for poly in rings:
        if not poly:
            raise GeoError('a Polygon needs at least one ring')
        for r in poly:
            if len(r) < 4 or r[0] != r[-1]:
                raise GeoError('a polygon ring needs 4+ positions and must be closed (first = last)')
        info['area'] += sphere_area_km2(poly[0]) - sum((sphere_area_km2(h) for h in poly[1:]))
        info['shapes'].append(('poly', poly[0]))
    info['pts'] += [p for s in info['shapes'][-max(1, len(lines) + len(rings)):] for p in s[1]][:MAX_POINTS * 20]

def geojson_check(text) -> dict:
    """Safe parse + validate. Never raises for bad content: returns {'errors': [...], ...}."""
    info = {'errors': [], 'types': {}, 'shapes': [], 'pts': [], 'length': qnum.Q(0, 1), 'area': qnum.Q(0, 1), 'n': [0], 'nodes': 0}
    if not isinstance(text, str) or not text.strip():
        info['errors'].append('empty')
        return info
    if len(text) > MAX_TEXT:
        info['errors'].append(f'too large ({len(text)} characters; the limit is {MAX_TEXT})')
        return info
    try:
        doc = qnum.jloads(text)
    except (ValueError, RecursionError) as e:
        info['errors'].append(f'not valid JSON: {str(e)[:80]}')
        return info
    stack = [(doc, '$', 0)]
    while stack and len(info['errors']) < 10:
        o, path, depth = stack.pop()
        info['nodes'] += 1
        if info['nodes'] > MAX_NODES or depth > 8:
            info['errors'].append('too many or too deeply nested objects')
            break
        if not isinstance(o, dict):
            info['errors'].append(f'{path}: expected an object')
            continue
        t = o.get('type')
        try:
            if t == 'FeatureCollection':
                fs = o.get('features')
                if not isinstance(fs, list):
                    raise GeoError('features must be an array')
                info['types'][t] = info['types'].get(t, 0) + 1
                stack += [(f, f'{path}.features[{i}]', depth + 1) for i, f in reversed(list(enumerate(fs[:MAX_NODES])))]
            elif t == 'Feature':
                info['types'][t] = info['types'].get(t, 0) + 1
                if o.get('geometry') is not None:
                    stack.append((o['geometry'], path + '.geometry', depth + 1))
            elif t == 'GeometryCollection':
                gs = o.get('geometries')
                if not isinstance(gs, list):
                    raise GeoError('geometries must be an array')
                info['types'][t] = info['types'].get(t, 0) + 1
                stack += [(g, f'{path}.geometries[{i}]', depth + 1) for i, g in reversed(list(enumerate(gs[:MAX_NODES])))]
            else:
                _geometry(o, info)
        except GeoError as e:
            info['errors'].append(f'{path}: {e}')
    if not info['errors'] and (not info['types']):
        info['errors'].append('nothing found')
    return info

def geojson_report(text) -> list:
    r = geojson_check(text)
    if r['errors']:
        return ['INVALID', *('  ' + e for e in r['errors'])]
    out = ['VALID GeoJSON (structure and coordinate ranges checked; no schema beyond RFC 7946 shapes)', '']
    out += [f'  {k:<18} {v}' for k, v in sorted(r['types'].items())]
    out += ['', f"  positions: {r['n'][0]}"]
    if r['pts']:
        s, w, n, e = bbox(r['pts'])
        out.append(f'  bounding box (S,W,N,E): {s:.5f}, {w:.5f}, {n:.5f}, {e:.5f}')
    if r['length']:
        out.append(f"  total line length: {r['length']:.3f} km")
    if r['area']:
        out.append(f"  total polygon area: {r['area']:.3f} km2")
    return out

def parse_plot(text) -> list:
    """Lines: 'lat, lon [| label]', 'line c | c | c', 'poly c | c | c'. -> [(kind, [(lat, lon)...], label)]"""
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        raise GeoError('nothing to plot, or too large')
    shapes, total = ([], 0)
    for n, line in enumerate(text.split('\n')[:1000], 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        try:
            word = line.split(None, 1)[0].lower()
            if word in ('line', 'poly'):
                pts = [parse_coord(c) for c in line.split(None, 1)[1].split('|')] if ' ' in line else []
                if len(pts) < (2 if word == 'line' else 3):
                    raise GeoError(f"{word} needs {(2 if word == 'line' else 3)}+ coordinates separated by |")
                shapes.append((word, pts, ''))
            else:
                c, _s, label = line.partition('|')
                pts = [parse_coord(c)]
                shapes.append(('point', pts, label.strip()[:20]))
            total += len(pts)
        except GeoError as e:
            raise GeoError(f'line {n}: {e}')
        if total > MAX_POINTS:
            raise GeoError(f'more than {MAX_POINTS} points')
    if not shapes:
        raise GeoError('no coordinates')
    return shapes

def project(shapes, w: int, h: int, margin: int=10) -> list:
    """Equirectangular (plate carree, x scaled by cos of the middle latitude so shapes are not stretched).
    -> [(kind, [(x, y)...], label)] in pixels, centred in w x h."""
    pts = [p for s in shapes for p in s[1]]
    s, wst, n, e = bbox(pts)
    kx = max(qnum.Q(1, 20), qnum.cos(qnum.radians(qnum.qdiv(s + n, 2))))
    dx, dy = ((e - wst) * kx, n - s)
    aw, ah = (max(1, w - 2 * margin), max(1, h - 2 * margin - 12))
    sc = min(qnum.qdiv(aw, dx) if dx else qnum.Q(1000000000, 1), qnum.qdiv(ah, dy) if dy else qnum.Q(1000000000, 1))
    if sc >= qnum.Q(1000000000, 1):
        sc = qnum.Q(1, 1)
    ox, oy = (margin + qnum.qdiv(aw - dx * sc, 2), margin + 12 + qnum.qdiv(ah - dy * sc, 2))

    def px(p):
        return (round(ox + (p[1] - wst) * kx * sc), round(oy + (n - p[0]) * sc))
    return [(k, [px(p) for p in ps], lab) for k, ps, lab in shapes]

class PlotScreen(Screen):

    def __init__(self, shapes, title='Plot'):
        self.title, self.shapes = (title, shapes)
        self.help = 'Esc back'

    def canvas(self, w, h):
        c = Canvas().clear('#f4f4f0')
        for kind, ps, lab in project(self.shapes, w, h):
            if kind in ('line', 'poly'):
                seq = ps + ([ps[0]] if kind == 'poly' else [])
                for a, b in zip(seq, seq[1:]):
                    c.line(*a, *b, '#0070d2' if kind == 'poly' else '#417505')
            else:
                x, y = ps[0]
                c.rect(x - 2, y - 2, 5, 5, '#d0021b')
                if lab:
                    c.text(x + 5, y - 3, lab, '#111111')
        pts = [p for s in self.shapes for p in s[1]]
        sw, wst, n, e = bbox(pts)
        c.rect(0, 0, w, 12, '#222222').text(3, 2, f'{len(self.shapes)} shapes  lat {sw:.3f}..{n:.3f}  lon {wst:.3f}..{e:.3f}  (not a map)', '#ffffff')
        return c

    def render(self, w, h):
        gw, gh = (max(10, w - 2), max(4, h - 3))
        grid = [[' '] * gw for _ in range(gh)]
        for kind, ps, _lab in project(self.shapes, gw, gh, margin=0):
            for x, y in ps:
                if 0 <= x < gw and 0 <= y < gh:
                    grid[y][x] = 'o' if kind == 'point' else '+'
        return ['  ' + ''.join(r) for r in grid] + [f'  {len(self.shapes)} shape(s). Plain sketch of typed coordinates, no map. Graphical mode draws lines.']

    def key(self, k):
        if k in ('escape', 'q', 'enter'):
            return ('pop', None)

def _coords_lines(text) -> list:
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        raise GeoError('input too large')
    out = []
    for n, line in enumerate(text.split('\n')[:2000], 1):
        line = line.strip()
        if line and (not line.startswith('#')):
            try:
                out.append(parse_coord(line))
            except GeoError as e:
                raise GeoError(f'line {n}: {e}')
    if len(out) > MAX_POINTS:
        raise GeoError(f'more than {MAX_POINTS} points')
    return out

def _convert(text) -> list:
    p = parse_coord(text)
    return ['Decimal:      ' + fmt_dd(p), 'Hemisphere:   ' + fmt_hem(p), 'DMS:          ' + fmt_dms(p)]

def _two(text) -> tuple:
    parts = text.split('|')
    if len(parts) != 2:
        raise GeoError('type two coordinates separated by |   e.g.  51.5074, -0.1278 | 48.8566, 2.3522')
    return (parse_coord(parts[0]), parse_coord(parts[1]))

def _between(text) -> list:
    a, b = _two(text)
    d = haversine(a, b)
    f = (bearing(b, a) + 180) % 360
    m = midpoint(a, b)
    return [f'Distance:   {d:,.3f} km   {qnum.qdiv(d, KM_PER_MI):,.3f} mi   {qnum.qdiv(d, KM_PER_NMI):,.3f} nmi', f'Bearing:    {bearing(a, b):.2f} deg ({compass(bearing(a, b))}) at the start, {f:.2f} deg at the end', f'Midpoint:   {fmt_dd(m)}', '', 'Great-circle on a sphere: within ~0.5% of the real distance. Not a road distance.']

def _dest(text) -> list:
    parts = text.split('|')
    if len(parts) != 3:
        raise GeoError('type start | bearing degrees | distance km   e.g.  0,0 | 90 | 100')
    a = parse_coord(parts[0])
    try:
        brg, km = (qnum.Q(parts[1]), qnum.Q(parts[2]))
    except ValueError:
        raise GeoError('bearing and distance must be numbers')
    if not (qnum.isfinite(brg) and qnum.isfinite(km)) or km < 0 or km > 40100:
        raise GeoError('distance must be 0 to 40100 km')
    p = destination(a, brg, km)
    return ['Destination: ' + fmt_dd(p), '             ' + fmt_dms(p), f'Check: {haversine(a, p):,.3f} km from the start']

def _polygon(text) -> list:
    pts = _coords_lines(text)
    if not pts:
        raise GeoError('type one coordinate per line')
    s, w, n, e = bbox(pts)
    out = [f'{len(pts)} point(s)', f'Bounding box  S {s:.5f}  W {w:.5f}  N {n:.5f}  E {e:.5f}', f'Box size      {haversine((s, w), (s, e)):,.3f} km (south edge) x {haversine((s, w), (n, w)):,.3f} km']
    if len(pts) >= 2:
        out.append(f'Path length   {path_km(pts):,.3f} km open, {path_km(pts, True):,.3f} km closed')
    if len(pts) >= 3:
        a = sphere_area_km2(pts)
        out.append(f'Area          {a:,.4f} km2 = {a * 100:,.2f} ha = {qnum.qdiv(a, KM_PER_MI ** 2):,.4f} mi2  (great-circle edges)')
    out.append('The box does not handle shapes that cross the 180th meridian.')
    return out
SAMPLE_GEOJSON = '{"type":"Feature","properties":{},"geometry":{"type":"Polygon","coordinates":[[[0,0],[1,0],[1,1],[0,1],[0,0]]]}}'

def _stored_editor(host, title, key, example, keymap, hint):
    st = Store(host)
    cur = st.load(key, example)
    if not isinstance(cur, str):
        cur = example

    def save(t):
        st.save(key, t[:MAX_TEXT])

    def wrap_fn(fn):

        def go(ed):
            try:
                r = fn(ed.area.text)
            except GeoError as e:
                return ('push', Message(title, ['Error: ' + str(e)]))
            return ('push', r if isinstance(r, Screen) else TextView(title + ' result', r))
        return go
    return ('push', Editor(title, cur[:MAX_TEXT], on_save=save, extra_keys={k: wrap_fn(f) for k, f in keymap.items()}, hint=hint))

def make_map(host, entry):

    def ask(title, label, fn, initial=''):

        def done(text):
            try:
                lines = fn(text)
            except GeoError as e:
                lines = ['Error: ' + str(e)]
            return ('push', Message(title, lines))
        return ('push', Prompt(title, label, initial, on_done=done))

    def plot_from(text):
        return PlotScreen(parse_plot(text))

    def geo_plot(text):
        r = geojson_check(text)
        if r['errors']:
            raise GeoError(r['errors'][0])
        if not r['shapes']:
            raise GeoError('no geometry to plot')
        return PlotScreen([(k, ps, '') for k, ps in r['shapes'][:MAX_POINTS]], 'GeoJSON plot')

    def plot_places():
        ps = [(r, p) for r, p in place_pts(shared_items(host, 'places'))][:MAX_POINTS]
        if not ps:
            return ('push', Message('Saved places', ['No saved places could be read.', 'Either none are saved in the Places app, or Map Tools has no read grant:', f'  kos grant {entry.name} space:places --level read']))
        return ('push', PlotScreen([('point', [p], str(r.get('name', ''))[:20]) for r, p in ps], 'Saved places'))
    return Menu('Map Tools', [('Convert a coordinate (decimal, DMS, N/S/E/W)', lambda: ask('Convert', 'Coordinate:', _convert, '40 42 46 N, 74 0 22 W')), ('Distance, bearing and midpoint', lambda: ask('Distance', 'A | B :', _between, '51.5074, -0.1278 | 48.8566, 2.3522')), ('Destination from bearing and distance', lambda: ask('Destination', 'start | bearing | km :', _dest, '0, 0 | 90 | 100')), ('Bounding box, length and area of points', lambda: _stored_editor(host, 'Points', 'mt-points', '0, 0\n0, 1\n1, 1\n1, 0', {'ctrl-r': _polygon}, 'one coordinate per line   Ctrl-R measure')), ('GeoJSON: validate and summarise', lambda: _stored_editor(host, 'GeoJSON', 'mt-geojson', SAMPLE_GEOJSON, {'ctrl-r': geojson_report, 'ctrl-l': geo_plot}, 'Ctrl-R check   Ctrl-L plot')), ('Plot my saved places (from Places)', lambda: plot_places()), ('Plot points, lines and polygons', lambda: _stored_editor(host, 'Plot', 'mt-plot', '# point:  lat, lon | label     line/poly:  line c | c | c\n51.5074, -0.1278 | London\n48.8566, 2.3522 | Paris\nline 51.5074, -0.1278 | 48.8566, 2.3522', {'ctrl-r': plot_from}, 'Ctrl-R plot'))], intro=['  Works only on coordinates you type. No map tiles, GPS, traffic, imagery, addresses or directions.', '  Spherical Earth: distances within ~0.5%.', ''])

def latlon(r):
    """(lat, lon) of a place record (own or shared), or None if missing or odd."""
    try:
        a, b = (qnum.Q(r.get('lat')), qnum.Q(r.get('lon')))
    except (TypeError, ValueError):
        return None
    return (a, b) if qnum.isfinite(a) and qnum.isfinite(b) and (abs(a) <= 90) and (abs(b) <= 180) else None

def place_pts(items) -> list:
    return [(r, p) for r in items if isinstance(r, dict) for p in [latlon(r)] if p]
