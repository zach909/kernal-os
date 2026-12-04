from __future__ import annotations
import qnum
import re
from packkit import shared_items
from ui import Confirm, ListNav, Menu, Message, Prompt, Screen, Store, TextView, table
RADIUS_KM = qnum.Q(7963761, 1250)
MAX_WAYPOINTS = 40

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

def haversine(a, b) -> qnum.Q:
    """Great-circle distance in km."""
    p1, p2 = (qnum.radians(a[0]), qnum.radians(b[0]))
    h = qnum.sin(qnum.qdiv(p2 - p1, 2)) ** 2 + qnum.cos(p1) * qnum.cos(p2) * qnum.sin(qnum.qdiv(qnum.radians(b[1] - a[1]), 2)) ** 2
    return 2 * RADIUS_KM * qnum.asin(min(qnum.Q(1, 1), qnum.sqrt(h)))

def path_km(pts, closed=False) -> qnum.Q:
    pts = list(pts)
    t = sum((haversine(a, b) for a, b in zip(pts, pts[1:])))
    return t + (haversine(pts[-1], pts[0]) if closed and len(pts) > 2 else qnum.Q(0, 1))

def matrix(pts) -> list:
    return [[haversine(a, b) for b in pts] for a in pts]

def order_cost(order, dm, closed=False) -> qnum.Q:
    t = sum((dm[a][b] for a, b in zip(order, order[1:])))
    return t + (dm[order[-1]][order[0]] if closed and len(order) > 2 else qnum.Q(0, 1))

def nearest_neighbour(dm, start=0) -> list:
    left, order = (set(range(len(dm))) - {start}, [start])
    while left:
        nxt = min(sorted(left), key=lambda j: dm[order[-1]][j])
        order.append(nxt)
        left.discard(nxt)
    return order

def two_opt(order, dm, closed=False, passes=50) -> list:
    """Reverse segments while that shortens the route. The first stop stays first. Terminates because every
    accepted move strictly lowers the cost; also capped at `passes` sweeps."""
    order, best = (list(order), order_cost(order, dm, closed))
    for _ in range(passes):
        better = False
        for i in range(1, len(order) - 1):
            for j in range(i + 1, len(order)):
                cand = order[:i] + order[i:j + 1][::-1] + order[j + 1:]
                c = order_cost(cand, dm, closed)
                if c < best - qnum.Q(1, 1000000000):
                    order, best, better = (cand, c, True)
        if not better:
            break
    return order

def fmt_eta(km: qnum.Q, kmh: qnum.Q) -> str:
    m = round(qnum.qdiv(km, kmh) * 60)
    return f'{m // 60} h {m % 60:02d} min' if m >= 60 else f'{m} min'
DEFAULT_SPEEDS = {'walk': qnum.Q(5, 1), 'cycle': qnum.Q(15, 1), 'drive': qnum.Q(50, 1)}

def _route_state(raw) -> dict:
    st = {'wps': [], 'speeds': dict(DEFAULT_SPEEDS), 'mode': 'walk', 'round': False}
    if not isinstance(raw, dict):
        return st
    for w in (raw.get('wps') or [])[:MAX_WAYPOINTS]:
        if isinstance(w, list) and len(w) == 3 and isinstance(w[0], str) and all((isinstance(x, (int, qnum.Q)) and (not isinstance(x, bool)) and qnum.isfinite(x) for x in w[1:])) and (abs(w[1]) <= 90) and (abs(w[2]) <= 180):
            st['wps'].append([w[0][:30], qnum.Q(w[1]), qnum.Q(w[2])])
    sp = raw.get('speeds')
    if isinstance(sp, dict):
        for k in DEFAULT_SPEEDS:
            v = sp.get(k)
            if isinstance(v, (int, qnum.Q)) and (not isinstance(v, bool)) and (0 < v <= 1000):
                st['speeds'][k] = qnum.Q(v)
    if raw.get('mode') in DEFAULT_SPEEDS:
        st['mode'] = raw['mode']
    st['round'] = raw.get('round') is True
    return st

class RouteScreen(Screen):
    title = 'Route Planner'

    def __init__(self, host, entry=None):
        self.host, self.entry = (host, entry)
        self.store = Store(host)
        self.st = _route_state(self.store.load('route'))
        self.nav = ListNav(len(self.st['wps']))
        self.msg = ''
        self.help = 'a add  p saved place  d delete  < > move  m mode  v speeds  r round trip  o optimise  O apply  Esc quit'

    def save(self):
        self.store.save('route', self.st)

    def pts(self, order=None):
        w = self.st['wps']
        return [(w[i][1], w[i][2]) for i in (range(len(w)) if order is None else order)]

    def render(self, w, h):
        st, wps = (self.st, self.st['wps'])
        self.nav.resize(len(wps))
        sp = st['speeds'][st['mode']]
        out = [f" Mode {st['mode']} at {sp:g} km/h   round trip: {('yes' if st['round'] else 'no')}   stops {len(wps)}/{MAX_WAYPOINTS}   (straight lines, not roads)"]
        rows, cum, pts = ([], qnum.Q(0, 1), self.pts())
        for i, p in enumerate(wps):
            leg = haversine(pts[i - 1], pts[i]) if i else qnum.Q(0, 1)
            cum += leg
            rows.append([i + 1, p[0], f'{leg:,.2f}' if i else '-', f'{cum:,.2f}', fmt_eta(cum, sp) if i else '-'])
        top, end = self.nav.window(max(1, h - 8))
        tbl = table(rows[top:end], ['#', 'Stop', 'Leg km', 'Total km', 'ETA'], maxw=w - 4)
        out += [tbl[0], tbl[1]] + [('> ' if top + i == self.nav.sel else '  ') + l for i, l in enumerate(tbl[2:])]
        if not wps:
            out += ['', "  Press a to add a stop: 'name | lat, lon' or just 'lat, lon'."]
        else:
            tot = path_km(pts, st['round'])
            out += ['', f' Total {tot:,.2f} km   ' + '   '.join((f'{m} {fmt_eta(tot, v)}' for m, v in st['speeds'].items()))]
        if self.msg:
            out.append(' ' + self.msg)
        return out

    def _add(self, text):
        text = text.strip()
        if len(self.st['wps']) >= MAX_WAYPOINTS:
            self.msg = f'at most {MAX_WAYPOINTS} stops'
            return
        try:
            try:
                name, p = ('', parse_coord(text))
            except GeoError:
                name, _s, c = text.partition('|')
                p = parse_coord(c)
        except GeoError as e:
            self.msg = 'not added: ' + str(e)
            return
        self.st['wps'].append([(name.strip() or f"Stop {len(self.st['wps']) + 1}")[:30], p[0], p[1]])
        self.save()
        self.msg = 'added'

    def _add_place(self, r):
        p = latlon(r)
        if p and len(self.st['wps']) < MAX_WAYPOINTS:
            self.st['wps'].append([str(r.get('name', 'Place'))[:30], p[0], p[1]])
            self.save()
            self.msg = 'added'
        else:
            self.msg = f'not added (at most {MAX_WAYPOINTS} stops)'

    def _speeds(self, text):
        try:
            v = [qnum.Q(x) for x in text.replace(',', ' ').split()]
            if len(v) != 3 or not all((0 < x <= 1000 and qnum.isfinite(x) for x in v)):
                raise ValueError
        except ValueError:
            self.msg = 'type three speeds in km/h, e.g. 5 15 50 (each above 0, up to 1000)'
            return
        self.st['speeds'] = dict(zip(DEFAULT_SPEEDS, v))
        self.save()
        self.msg = 'speeds saved'

    def optimise(self) -> tuple:
        """-> (nn order, improved order) over indices; stop 1 stays first."""
        dm = matrix(self.pts())
        nn = nearest_neighbour(dm, 0)
        return (nn, two_opt(nn, dm, self.st['round']))

    def report(self) -> list:
        wps, closed = (self.st['wps'], self.st['round'])
        if len(wps) < 3:
            return ['Add at least 3 stops to optimise.']
        dm = matrix(self.pts())
        nn, imp = self.optimise()
        mine = order_cost(range(len(wps)), dm, closed)
        sp = self.st['speeds'][self.st['mode']]
        names = lambda o: ' > '.join((wps[i][0] for i in o))
        c_nn, c_imp = (order_cost(nn, dm, closed), order_cost(imp, dm, closed))
        save = mine - c_imp
        return [f"Starting at '{wps[0][0]}', {('round trip' if closed else 'one way')}, straight-line distances.", '', f'Your order:      {mine:,.2f} km  {fmt_eta(mine, sp)}', '  ' + names(range(len(wps))), f'Nearest-neighbour: {c_nn:,.2f} km', f'Improved (2-opt): {c_imp:,.2f} km  {fmt_eta(c_imp, sp)}', '  ' + names(imp), '', f'Saves {save:,.2f} km ({qnum.qdiv(100 * save, mine):.1f}%).' if save > qnum.Q(1, 1000000) else 'Your order is already as short as this heuristic finds.', 'Heuristic: not guaranteed to be the shortest possible.', 'Press O on the list to apply the improved order.']

    def key(self, k):
        self.msg = ''
        if self.nav.key(k):
            return
        n, i = (len(self.st['wps']), self.nav.sel)
        if k == 'p':
            return pick_places(self.host, self.entry, self._add_place, 'Add a saved place')
        if k == 'a':
            return ('push', Prompt('Add stop', 'name | lat, lon   (or just lat, lon):', '', self._add))
        if k == 'd' and n:
            return ('push', Confirm('Delete this stop?', self._del))
        if k in ('<', '>') and n:
            j = i + (1 if k == '>' else -1)
            if 0 <= j < n:
                w = self.st['wps']
                w[i], w[j] = (w[j], w[i])
                self.nav.sel = j
                self.save()
        elif k == 'm':
            ms = list(DEFAULT_SPEEDS)
            self.st['mode'] = ms[(ms.index(self.st['mode']) + 1) % 3]
            self.save()
        elif k == 'v':
            return ('push', Prompt('Speeds', 'walk cycle drive in km/h:', ' '.join((f'{v:g}' for v in self.st['speeds'].values())), self._speeds))
        elif k == 'r':
            self.st['round'] = not self.st['round']
            self.save()
        elif k == 'o':
            return ('push', TextView('Optimise', self.report()))
        elif k == 'O' and n >= 3:
            w = self.st['wps']
            self.st['wps'] = [w[j] for j in self.optimise()[1]]
            self.save()
            self.msg = 'improved order applied'
        elif k == 'escape':
            return ('quit',)

    def _del(self):
        if self.st['wps']:
            self.st['wps'].pop(self.nav.sel)
            self.save()
            self.msg = 'deleted'

def make_route(host, entry):
    return RouteScreen(host, entry)

def latlon(r):
    """(lat, lon) of a place record (own or shared), or None if missing or odd."""
    try:
        a, b = (qnum.Q(r.get('lat')), qnum.Q(r.get('lon')))
    except (TypeError, ValueError):
        return None
    return (a, b) if qnum.isfinite(a) and qnum.isfinite(b) and (abs(a) <= 90) and (abs(b) <= 180) else None

def place_pts(items) -> list:
    return [(r, p) for r in items if isinstance(r, dict) for p in [latlon(r)] if p]

def pick_places(host, entry, on_pick, title):
    """A menu of the saved places (read from the shared 'places' folder), or a message saying why there is none."""
    items = [r for r, _p in place_pts(shared_items(host, 'places'))][:MAX_WAYPOINTS]
    if not items:
        return ('push', Message(title, ['No saved places could be read.', 'Either none are saved in the Places app yet, or this app has no read grant:', f'  kos grant {entry.name} space:places --level read', 'You can still type coordinates.']))
    return ('push', Menu(title, [(f"{r.get('name', '?')}  ({r['lat']}, {r['lon']})", lambda r=r: ('pop', lambda: on_pick(r))) for r in items]))
