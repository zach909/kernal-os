from __future__ import annotations
import qnum
import re
from records import Field, RecordList, Data, validate
from specs import R
from ui import SpaceHost, Confirm, Editor, ListNav, Message, Prompt, Screen, Store, TextView, now_stamp, table, today
RADIUS_KM = qnum.Q(7963761, 1250)
MAX_PLACES = 500
MAX_VISITS = 2000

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
SPEC = R('places', 'Places', 'place', 'name*; lat*; lon*; category: choice(home|work|food|shop|sight|nature|other)=other; notes: long; visits: number=0; last_visit: date', list_cols=('name', 'lat', 'lon', 'category', 'visits'), group='category', blurb='Places you save yourself: a name, latitude and longitude in decimal degrees, a category and notes. Press v to log a visit.')

def latlon(r):
    """(lat, lon) of a place record (own or shared), or None if missing or odd."""
    try:
        a, b = (qnum.Q(r.get('lat')), qnum.Q(r.get('lon')))
    except (TypeError, ValueError):
        return None
    return (a, b) if qnum.isfinite(a) and qnum.isfinite(b) and (abs(a) <= 90) and (abs(b) <= 180) else None

def place_pts(items) -> list:
    return [(r, p) for r in items if isinstance(r, dict) for p in [latlon(r)] if p]

def nearest(items, pt, n=10) -> list:
    return sorted(((haversine(pt, p), r) for r, p in place_pts(items)), key=lambda x: (x[0], x[1].get('name', '')))[:n]

def within(items, pt, km) -> list:
    return [(d, r) for d, r in nearest(items, pt, MAX_PLACES) if d <= km]

def most_visited(items, log, n=10) -> list:
    names = {r['_id']: r.get('name', '') for r in items}
    cnt: dict = {}
    for v in log:
        if v.get('p') in names:
            cnt[v['p']] = cnt.get(v['p'], 0) + 1
    return [(names[i], c) for i, c in sorted(cnt.items(), key=lambda x: (-x[1], names[x[0]]))[:n]]

class PlacesList(RecordList):

    def __init__(self, host):
        super().__init__(Data(SpaceHost(host, 'places'), SPEC))
        self.store = Store(host)
        self.help += '   v visit  L log  n nearest  w within  m most visited'

    def log(self) -> list:
        raw = self.store.load('visits', [])
        return [v for v in raw if isinstance(v, dict) and isinstance(v.get('p'), int) and isinstance(v.get('d'), str)][:MAX_VISITS] if isinstance(raw, list) else []

    def _point(self, text):
        try:
            return parse_coord(text)
        except GeoError:
            for r, p in place_pts(self.data.items):
                if r.get('name', '').lower() == text.strip().lower():
                    return p
            raise GeoError('not a coordinate or a saved place name')

    def _norm(self, rec) -> bool:
        try:
            p = parse_coord(f"{rec.get('lat', '')}, {rec.get('lon', '')}")
        except GeoError as e:
            self.msg = 'not saved: ' + str(e)
            return False
        rec['lat'], rec['lon'] = (f'{p[0]:.6f}'.rstrip('0').rstrip('.'), f'{p[1]:.6f}'.rstrip('0').rstrip('.'))
        return True

    def _added(self, rec):
        if len(self.data.items) >= MAX_PLACES:
            self.msg = f'at most {MAX_PLACES} places'
        elif self._norm(rec):
            super()._added(rec)

    def _saved(self, rec):
        if self._norm(rec):
            super()._saved(rec)

    def _deleted(self, rec):
        super()._deleted(rec)
        self.store.save('visits', [v for v in self.log() if v['p'] != rec['_id']])

    def _visit(self, rec, text):
        tok = text.strip().split(None, 1)
        d, note = (today(), text.strip())
        if tok and re.match('^\\d{4}-\\d{2}-\\d{2}', tok[0]):
            ok, val = validate(Field('d', 'd', 'date'), tok[0])
            if not ok:
                self.msg = 'date: ' + val
                return
            d, note = (val, tok[1] if len(tok) > 1 else '')
        log = (self.log() + [{'p': rec['_id'], 'd': d, 'n': note[:80]}])[-MAX_VISITS:]
        self.store.save('visits', log)
        mine = [v['d'] for v in log if v['p'] == rec['_id']]
        rec['visits'], rec['last_visit'] = (str(len(mine)), max(mine))
        self.data.update(rec)
        self.msg = f'visit logged ({len(mine)} total)'

    def _show(self, title, fn):

        def done(text):
            try:
                lines = fn(text)
            except GeoError as e:
                lines = ['Error: ' + str(e)]
            return ('push', Message(title, lines))
        return done

    def _near(self, text):
        res = nearest(self.data.items, self._point(text))
        return [f"{d:>9,.2f} km  {r['name']}  ({r.get('category', '')})" for d, r in res] or ['no saved places']

    def _radius(self, text):
        c, _s, km = text.rpartition('|')
        try:
            rad = qnum.Q(km)
        except ValueError:
            raise GeoError('type  point | radius km   e.g.  Home | 5')
        if not 0 < rad <= 20100:
            raise GeoError('radius must be above 0 and at most 20100 km')
        res = within(self.data.items, self._point(c), rad)
        return [f'{len(res)} place(s) within {rad:g} km', ''] + [f"{d:>9,.2f} km  {r['name']}" for d, r in res]

    def key(self, k):
        cur = self.current()
        if k == 'v' and cur:
            self.msg = ''
            return ('push', Prompt('Log visit', 'date YYYY-MM-DD and note (empty = today):', '', lambda t: self._visit(cur, t)))
        if k == 'L':
            names = {r['_id']: r.get('name', '') for r in self.data.items}
            rows = sorted(self.log(), key=lambda v: v['d'], reverse=True)
            return ('push', TextView('Visit log', [f"{v['d']}  {names.get(v['p'], '?'):<24} {v.get('n', '')}" for v in rows[:300]] or ['no visits logged']))
        if k == 'n':
            return ('push', Prompt('Nearest', 'point (coordinate or a saved place name):', '', self._show('Nearest places', self._near)))
        if k == 'w':
            return ('push', Prompt('Within radius', 'point | radius km :', '', self._show('Within radius', self._radius)))
        if k == 'm':
            mv = most_visited(self.data.items, self.log())
            return ('push', TextView('Most visited', [f'{c:>4}  {n}' for n, c in mv] or ['no visits logged yet']))
        return super().key(k)

def make_places(host, entry):
    return PlacesList(host)
