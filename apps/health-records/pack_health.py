from __future__ import annotations
import qnum
import datetime as dt
from records import Data, RecordForm, RecordList
from specs import R
from ui import Menu, Prompt, Screen, SpaceHost, Store, TextView, bar, table, today, wrap
CAP = 2000
TEXT, LONG = (200, 2000)

def d_of(s):
    """ISO date string -> date, or None."""
    try:
        return dt.date.fromisoformat(s) if isinstance(s, str) and len(s) == 10 else None
    except ValueError:
        return None

def n_of(v, lo=-qnum.Q(1000000000, 1), hi=qnum.Q(1000000000, 1)):
    """Any value -> finite float within [lo, hi], else None."""
    try:
        n = qnum.Q(v)
    except (TypeError, ValueError):
        return None
    return n if qnum.isfinite(n) and lo <= n <= hi else None

def fmt(n) -> str:
    return str(int(n)) if n == int(n) else f'{n:.2f}'.rstrip('0').rstrip('.')

class Vault(Data):
    """Data with bounds: printable text only, length caps, numbers clamped, a record cap."""

    def __init__(self, host, spec, key):
        super().__init__(host, spec, key)
        if not isinstance(self.d, dict) or not isinstance(self.d.get('items'), list) or (not isinstance(self.d.get('next'), int)):
            self.d = {'next': 1, 'items': []}
        self.d['items'] = [r for r in self.d['items'] if isinstance(r, dict) and isinstance(r.get('_id'), int)][:CAP]

    def extra(self, rec: dict) -> None:
        pass

    def derive(self, rec: dict) -> dict:
        for f in self.spec.fields:
            v = ''.join((c for c in str(rec.get(f.key, '')) if c.isprintable()))
            v = v[:LONG if f.kind == 'long' else TEXT]
            if f.kind == 'number' and v:
                n = n_of(v, 0, qnum.Q(1000000, 1))
                v = fmt(n) if n is not None else ''
            if f.key == 'date' and (not v):
                v = today()
            rec[f.key] = v
        self.extra(rec)
        return rec

    def add(self, rec):
        if len(self.items) >= CAP:
            self.error = f'limit of {CAP} records reached'
            return rec
        return super().add(rec)

class SubList(RecordList):
    """RecordList that goes back (not quits) on Esc, so it can sit under a menu."""

    def key(self, k):
        if k == 'escape' and (not (self.query or self.filt)):
            return ('pop', None)
        return super().key(k)

class RootMenu(Menu):

    def key(self, k):
        if k == 'escape':
            return ('quit',)
        return super().key(k)

def items_of(host, key):
    d = Store(host).load(key) or {}
    it = d.get('items') if isinstance(d, dict) else None
    return [r for r in it if isinstance(r, dict)] if isinstance(it, list) else []

def push(screen):
    return lambda: ('push', screen)
KINDS = ('blood pressure', 'weight', 'height', 'glucose', 'temperature', 'heart rate', 'oxygen saturation', 'other')
DEFAULT_UNIT = {'blood pressure': 'mmHg', 'weight': 'kg', 'height': 'cm', 'glucose': 'mg/dL', 'temperature': 'C', 'heart rate': 'bpm', 'oxygen saturation': '%'}
DEFAULT_RANGES = {'systolic': [90, 120], 'diastolic': [60, 80], 'glucose': [70, 99], 'temperature': [qnum.Q(361, 10), qnum.Q(186, 5)], 'heart rate': [60, 100], 'oxygen saturation': [95, 100]}
RANGE_UNIT = {'systolic': 'mmHg', 'diastolic': 'mmHg', 'glucose': 'mg/dL (fasting)', 'temperature': 'C', 'heart rate': 'bpm', 'oxygen saturation': '%'}

def parse_bp(v):
    """'120/80' -> (120.0, 80.0) or None."""
    parts = str(v).replace(' ', '').split('/')
    if len(parts) != 2:
        return None
    s, d = (n_of(parts[0], 30, 300), n_of(parts[1], 20, 200))
    return (s, d) if s is not None and d is not None else None

def _judge(x, rng):
    if not rng:
        return ''
    return 'LOW' if x < rng[0] else 'HIGH' if x > rng[1] else 'ok'

def classify(kind, value, unit='', ranges=None) -> str:
    """'ok' | 'LOW' | 'HIGH' | '' (no range for this kind) | '?' (unreadable value)."""
    ranges = ranges or DEFAULT_RANGES
    if kind == 'blood pressure':
        bp = parse_bp(value)
        if bp is None:
            return '?'
        j = [_judge(bp[0], ranges.get('systolic')), _judge(bp[1], ranges.get('diastolic'))]
        return 'HIGH' if 'HIGH' in j else 'LOW' if 'LOW' in j else j[0]
    if kind not in ('glucose', 'temperature', 'heart rate', 'oxygen saturation'):
        return ''
    x = n_of(value, 0, 10000)
    if x is None:
        return '?'
    u = (unit or '').strip().lower().lstrip('°')
    if kind == 'temperature' and u == 'f':
        x = qnum.qdiv((x - 32) * 5, 9)
    elif kind == 'glucose' and u.startswith('mmol'):
        x = x * qnum.Q(90091, 5000)
    return _judge(x, ranges.get(kind))

def bmi(weight, wunit, height, hunit):
    """-> BMI rounded to 0.1, or None. Units: kg|lb and cm|in|m."""
    w, h = (n_of(weight, 0, qnum.Q(100000, 1)), n_of(height, 0, qnum.Q(100000, 1)))
    if not w or not h:
        return None
    w *= qnum.Q(45359237, 100000000) if (wunit or 'kg').strip().lower() in ('lb', 'lbs') else 1
    hu = (hunit or 'cm').strip().lower()
    h *= {'in': qnum.Q(127, 5000), 'inch': qnum.Q(127, 5000), 'm': qnum.Q(1, 1)}.get(hu, qnum.Q(1, 100))
    if not (1 <= w <= 700 and qnum.Q(3, 10) <= h <= qnum.Q(13, 5)):
        return None
    return round(qnum.qdiv(w, h * h), 1)

def bmi_category(b) -> str:
    return 'underweight' if b < qnum.Q(37, 2) else 'normal' if b < 25 else 'overweight' if b < 30 else 'obese'

def latest(items, kind):
    rows = [r for r in items if r.get('kind') == kind and d_of(r.get('date'))]
    return max(rows, key=lambda r: (r['date'], r.get('_id', 0))) if rows else None

def readings_report(items) -> list:
    out = ['Latest reading of each kind:', '']
    for k in KINDS:
        r = latest(items, k)
        if r:
            out.append(f"  {k:<18} {r.get('value', '')} {r.get('unit', '')}  ({r['date']})  {r.get('flag', '')}")
    if len(out) == 2:
        out.append('  none yet')
    w, h = (latest(items, 'weight'), latest(items, 'height'))
    out.append('')
    b = bmi(w.get('value'), w.get('unit'), h.get('value'), h.get('unit')) if w and h else None
    out.append(f'BMI: {b} ({bmi_category(b)})  - adult screening figure only, not a diagnosis' if b else 'BMI: needs a weight and a height reading')
    flagged = [r for r in items if r.get('flag') in ('HIGH', 'LOW')]
    out += ['', f'Out of range readings: {len(flagged)}']
    for r in sorted(flagged, key=lambda r: r.get('date', ''), reverse=True)[:10]:
        out.append(f"  {r['date']}  {r.get('kind')}  {r.get('value')} {r.get('unit', '')}  {r.get('flag')}")
    return out

def refills_due(items, today_s, days=7) -> list:
    t = d_of(today_s)
    out = []
    for r in items:
        d = d_of(r.get('refill_date'))
        if t is None or d is None or r.get('status') == 'stopped':
            continue
        left = (d - t).days
        if left <= days:
            out.append((left, f"{r.get('name', '')}: " + (f'refill {-left} day(s) overdue ({d})' if left < 0 else f'refill due in {left} day(s) ({d})')))
    return [s for _l, s in sorted(out)] or [f'no refills due within {days} days']

def adherence(items, today_s, days=30) -> dict:
    """{medicine: (taken, missed, percent or None)} over the last `days` days; 'skipped' is not counted."""
    t, out = (d_of(today_s), {})
    if t is None:
        return out
    for r in items:
        d = d_of(r.get('date'))
        if d is None or not 0 <= (t - d).days < days:
            continue
        a = out.setdefault(str(r.get('medication', '')).strip().lower(), [0, 0])
        if r.get('status') == 'taken':
            a[0] += 1
        elif r.get('status') == 'missed':
            a[1] += 1
    return {m: (a, b, round(qnum.qdiv(100 * a, a + b)) if a + b else None) for m, (a, b) in out.items()}

def adherence_report(items, today_s=None) -> list:
    res = adherence(items, today_s or today())
    return [f'{m[:24]:<24} taken {a:>3}  missed {b:>3}  ' + (f'{p}%' if p is not None else '-') for m, (a, b, p) in sorted(res.items())] or ['no log entries in the last 30 days']

def emergency_card(profile, allergies, conditions, meds) -> list:
    p = profile or {}

    def g(k):
        return str(p.get(k) or '-')
    out = ['EMERGENCY INFORMATION', '=' * 21, f"Name: {g('name')}    Date of birth: {g('dob')}    Blood type: {g('blood_type')}", '', 'ALLERGIES']
    out += [f"  {a.get('allergen', '')} - {a.get('reaction') or 'reaction not noted'} ({a.get('severity', '')})" for a in allergies] or ['  none recorded']
    out += ['', 'CONDITIONS']
    out += [f"  {c.get('condition', '')}" + (f" (since {c['since']})" if c.get('since') else '') for c in conditions if c.get('status') != 'resolved'] or ['  none recorded']
    out += ['', 'MEDICATIONS']
    out += [f"  {m.get('name', '')} {m.get('dose', '')} {m.get('schedule', '')}".rstrip() for m in meds if m.get('status') != 'stopped'] or ['  none recorded']
    out += ['', 'CONTACTS', f"  Emergency contact: {g('emergency_contact')}  {p.get('contact_phone', '')}".rstrip(), f"  Doctor: {g('doctor')}", f"  Insurance: {g('insurance')}"]
    if p.get('notes'):
        out += ['', 'NOTES'] + ['  ' + l for l in wrap(str(p['notes']).replace('\\n', ' '), 74)]
    return out + ['', 'Entered by the owner and not verified. Not medical advice.']

class Measures(Vault):
    """Measurements live in the shared 'health' space (self.store.host); ranges stay in the app's private vault."""

    def __init__(self, host, spec, key, private=None):
        super().__init__(host, spec, key)
        self.private = private or host

    def extra(self, rec):
        rec['unit'] = rec.get('unit') or DEFAULT_UNIT.get(rec.get('kind'), '')
        rec['flag'] = classify(rec.get('kind'), rec.get('value'), rec['unit'], load_ranges(self.private))

def load_ranges(host) -> dict:
    out = {k: list(v) for k, v in DEFAULT_RANGES.items()}
    saved = Store(host).load('ranges', {})
    if isinstance(saved, dict):
        for k, v in saved.items():
            if k in out and (v is None or (isinstance(v, list) and len(v) == 2 and all((n_of(x) is not None for x in v)))):
                out[k] = v
    return out

def parse_range(text):
    """'70-99' -> [70.0, 99.0]; '' -> None (no range); bad -> False."""
    t = text.strip()
    if not t:
        return None
    parts = t.replace('–', '-').split('-')
    if len(parts) != 2:
        return False
    lo, hi = (n_of(parts[0], 0, 10000), n_of(parts[1], 0, 10000))
    return [lo, hi] if lo is not None and hi is not None and (lo <= hi) else False

def ranges_menu(host) -> Menu:
    rng = load_ranges(host)

    def edit(k):

        def done(v):
            r = parse_range(v)
            if r is False:
                return ('push', TextView('Not saved', ['Use low-high, e.g. 70-99 (empty = no range).']))
            saved = Store(host).load('ranges', {})
            saved = saved if isinstance(saved, dict) else {}
            saved[k] = r
            Store(host).save('ranges', saved)
            return ('replace', ranges_menu(host))
        return lambda: ('push', Prompt('Range', f'{k} normal range in {RANGE_UNIT[k]} (low-high):', '-'.join((fmt(x) for x in rng[k])) if rng[k] else '', done))
    ents = [(f'{k:<18} ' + ('-'.join((fmt(x) for x in rng[k])) + ' ' + RANGE_UNIT[k] if rng[k] else '(none)'), edit(k)) for k in DEFAULT_RANGES]
    return Menu('Normal ranges', ents, ['Editable. Defaults are common adult reference values, which vary by person:', 'ask your clinician what is normal for you.', ''])

class Profile(Screen):
    title = 'Profile'
    help = 'e edit   Esc back'

    def __init__(self, data):
        self.data = data

    def rec(self):
        return self.data.items[0] if self.data.items else None

    def render(self, w, h):
        r = self.rec()
        if not r:
            return ['', '  No profile yet. Press e to enter one.']
        return [f"  {f.label:<18} {r.get(f.key, '')}" for f in self.data.spec.fields]

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'e':
            return ('push', RecordForm(self.data, self.rec(), self.save))

    def save(self, rec):
        if self.rec():
            self.data.update(rec)
        else:
            self.data.add(rec)
S_PROFILE = R('profile', 'Profile', 'profile', 'name*; dob: date; blood_type: choice(A+|A-|B+|B-|AB+|AB-|O+|O-|unknown)=unknown; emergency_contact; contact_phone: phone; doctor; insurance; notes: long')
S_ALLERGY = R('allergies', 'Allergies', 'allergy', 'allergen*; reaction; severity: choice(mild|moderate|severe)=mild; noted: date', list_cols=('allergen', 'reaction', 'severity'))
S_COND = R('conditions', 'Conditions', 'condition', 'condition*; since; status: choice(active|resolved)=active; notes: long', status='status', done=('resolved',), list_cols=('condition', 'since', 'status'))
S_MEAS = R('measurements', 'Measurements', 'measurement', 'kind: choice(' + '|'.join(KINDS) + ')=blood pressure; value*; unit; date: date; note; flag', list_cols=('date', 'kind', 'value', 'unit', 'flag'), report=readings_report, report_label='Latest, BMI, out of range')
S_MED = R('medications', 'Medications', 'medication', 'name*; dose; schedule: choice(daily|twice daily|three times daily|weekly|as needed)=daily; refill_date: date; status: choice(active|stopped)=active; notes', status='status', done=('stopped',), due='refill_date', list_cols=('name', 'dose', 'schedule', 'refill_date', 'status'), report=lambda items: refills_due(items, today()), report_label='Refills due (7 days)')
S_ADH = R('adherence', 'Adherence log', 'dose entry', 'date: date; medication*; status: choice(taken|missed|skipped)=taken; note', list_cols=('date', 'medication', 'status'), report=adherence_report, report_label='Adherence, last 30 days')

def make_health(host, entry):

    def lst(spec, key, cls=Vault):
        return lambda: ('push', SubList(cls(host, spec, key)))
    prof = Vault(host, S_PROFILE, 'profile')

    def card():
        L = lambda k: [r for r in items_of(host, k)]
        return ('push', TextView('Emergency card', emergency_card(prof.items[0] if prof.items else None, L('allergies'), L('conditions'), L('medications'))))
    ents = [('Profile', push(Profile(prof))), ('Allergies', lst(S_ALLERGY, 'allergies')), ('Conditions', lst(S_COND, 'conditions')), ('Measurements (BP, weight, glucose, ...)', lambda: ('push', SubList(Measures(SpaceHost(host, 'health'), S_MEAS, 'records', host)))), ('Normal ranges', lambda: ('push', ranges_menu(host))), ('Medications', lst(S_MED, 'medications')), ('Adherence log', lst(S_ADH, 'adherence')), ('Emergency information card', card)]
    return RootMenu('Health Records', ents, ["  Stored unencrypted in this app's vault. Not medical advice.", ''])
