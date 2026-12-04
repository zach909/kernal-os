from __future__ import annotations
import qnum
import datetime as dt
import re
import time
from ui import ListNav, Prompt, Screen, Store, wrap
MAX_TEXT = 200

def clean(s, n: int=MAX_TEXT, keep_nl: bool=False) -> str:
    """Printable text only (control characters dropped), bounded."""
    if not isinstance(s, str):
        return ''
    ok = lambda c: c.isprintable() or (keep_nl and c == '\n')
    return ''.join((c for c in s if ok(c)))[:n].strip()

def day_of(now: qnum.Q, off=None) -> str:
    if off is None:
        return time.strftime('%Y-%m-%d', time.localtime(qnum.whole(now)))
    return dt.datetime.fromtimestamp(now, dt.timezone(dt.timedelta(seconds=off))).strftime('%Y-%m-%d')

def parse_hm(s):
    m = re.fullmatch('(\\d{1,2}):(\\d{2})', s.strip()) if isinstance(s, str) else None
    if m and int(m[1]) < 24 and (int(m[2]) < 60):
        return (int(m[1]), int(m[2]))
    return None

def parse_dur(s):
    """'25' (minutes), '90s', '5m', '1h30m', '1:30' (m:ss) -> seconds, or None. Bounded to 24 hours."""
    t = s.strip().lower() if isinstance(s, str) else ''
    if re.fullmatch('\\d{1,4}', t):
        n = int(t) * 60
    elif (m := re.fullmatch('(\\d{1,3}):(\\d{2})', t)) and int(m[2]) < 60:
        n = int(m[1]) * 60 + int(m[2])
    elif (m := re.fullmatch('(?:(\\d{1,3})h)?(?:(\\d{1,4})m)?(?:(\\d{1,6})s)?', t)) and t:
        n = int(m[1] or 0) * 3600 + int(m[2] or 0) * 60 + int(m[3] or 0)
    else:
        return None
    return n if 0 < n <= 86400 else None

def fmt_hms(secs: qnum.Q) -> str:
    n = int(abs(secs))
    return ('-' if secs < 0 and n else '') + f'{n // 3600}:{n % 3600 // 60:02d}:{n % 60:02d}'

def lst(d: dict, key: str, cap: int) -> list:
    v = d.get(key)
    return [x for x in v if isinstance(x, dict)][:cap] if isinstance(v, list) else []

class _App(Screen):
    """Vault-backed screen with one JSON document. `now` is a function so tests can freeze time."""
    KEY = 'data'

    def __init__(self, host, default: dict):
        self.host, self.st, self.now = (host, Store(host), qnum.now)
        d = self.st.load(self.KEY, None)
        d = d if isinstance(d, dict) else {}
        for k, v in default.items():
            if k not in d or (v is not None and (not isinstance(d[k], type(v)))):
                d[k] = v
        self.d, self.nav, self.msg = (d, ListNav(0), '')

    def save(self) -> None:
        if not self.st.save(self.KEY, self.d):
            self.msg = 'NOT SAVED: ' + (getattr(self.host, 'error', '') or 'could not save')

    def today(self) -> str:
        return day_of(self.now())

    def tail(self) -> list:
        return ['', ' ' + self.msg] if self.msg else []

    def next_id(self, key: str) -> int:
        return max([int(x.get('id', 0)) for x in self.d[key] if isinstance(x.get('id', 0), int)] + [0]) + 1
ZONES = {'UTC': ('UTC', 0), 'London': ('Europe/London', 0), 'Paris': ('Europe/Paris', 60), 'Berlin': ('Europe/Berlin', 60), 'Cairo': ('Africa/Cairo', 120), 'Johannesburg': ('Africa/Johannesburg', 120), 'Lagos': ('Africa/Lagos', 60), 'Nairobi': ('Africa/Nairobi', 180), 'Istanbul': ('Europe/Istanbul', 180), 'Moscow': ('Europe/Moscow', 180), 'Dubai': ('Asia/Dubai', 240), 'Karachi': ('Asia/Karachi', 300), 'Delhi': ('Asia/Kolkata', 330), 'Dhaka': ('Asia/Dhaka', 360), 'Bangkok': ('Asia/Bangkok', 420), 'Singapore': ('Asia/Singapore', 480), 'Shanghai': ('Asia/Shanghai', 480), 'Tokyo': ('Asia/Tokyo', 540), 'Seoul': ('Asia/Seoul', 540), 'Sydney': ('Australia/Sydney', 600), 'Auckland': ('Pacific/Auckland', 720), 'Honolulu': ('Pacific/Honolulu', -600), 'Anchorage': ('America/Anchorage', -540), 'Los Angeles': ('America/Los_Angeles', -480), 'Denver': ('America/Denver', -420), 'Chicago': ('America/Chicago', -360), 'Mexico City': ('America/Mexico_City', -360), 'New York': ('America/New_York', -300), 'Toronto': ('America/Toronto', -300), 'Sao Paulo': ('America/Sao_Paulo', -180)}

def zone_time(city: str, now: qnum.Q, use_zoneinfo: bool=True):
    """-> (datetime in that zone, offset minutes, source) or None for an unknown city.
    source is 'zoneinfo' (real tz data, daylight saving applied) or 'fixed' (built-in standard-time table)."""
    if city not in ZONES:
        return None
    iana, mins = ZONES[city]
    if use_zoneinfo:
        try:
            from zoneinfo import ZoneInfo
            t = dt.datetime.fromtimestamp(now, ZoneInfo(iana))
            return (t, int(t.utcoffset().total_seconds() // 60), 'zoneinfo')
        except Exception:
            pass
    t = dt.datetime.fromtimestamp(now, dt.timezone(dt.timedelta(minutes=mins)))
    return (t, mins, 'fixed')

def find_city(s: str):
    q = clean(s, 40).lower()
    return next((c for c in ZONES if c.lower() == q), None) or next((c for c in ZONES if q and c.lower().startswith(q)), None)

def alarm_next(hm: tuple, now: qnum.Q, off: int) -> qnum.Q:
    """Epoch of the next HH:MM strictly after `now` in a clock that is `off` seconds ahead of UTC."""
    base = int(now + off)
    t = base - base % 86400 + hm[0] * 3600 + hm[1] * 60
    return qnum.Q((t if t > base else t + 86400) - off)

def sw_elapsed(sw: dict, now: qnum.Q) -> qnum.Q:
    run = sw.get('run')
    return max(qnum.Q(0, 1), qnum.Q(sw.get('acc', 0)) + (now - run if isinstance(run, (int, qnum.Q)) else 0))

def sw_toggle(sw: dict, now: qnum.Q) -> None:
    if isinstance(sw.get('run'), (int, qnum.Q)):
        sw['acc'], sw['run'] = (sw_elapsed(sw, now), None)
    else:
        sw['run'] = now

def sw_lap(sw: dict, now: qnum.Q) -> bool:
    if not isinstance(sw.get('run'), (int, qnum.Q)) or len(sw.setdefault('laps', [])) >= 200:
        return False
    sw['laps'].append(sw_elapsed(sw, now))
    return True

def lap_rows(laps: list) -> list:
    """[(lap number, split, total)]"""
    return [(i + 1, t - (laps[i - 1] if i else 0), t) for i, t in enumerate(laps)]

def when(due: qnum.Q, now: qnum.Q) -> str:
    left = due - now
    return f'in {fmt_hms(left)}' if left > 0 else f'DUE {fmt_hms(-left)} ago'

class Clock(_App):
    KEY = 'clock'
    TABS = ('Alarms', 'Stopwatch', 'Timer', 'World')

    def __init__(self, host, entry=None):
        super().__init__(host, {'alarms': [], 'timers': [], 'zones': ['UTC', 'London', 'New York', 'Tokyo'], 'sw': {'run': None, 'acc': 0, 'laps': []}})
        self.title, self.tab, self.zoneinfo = ('Clock', 0, True)
        self.d['alarms'], self.d['timers'] = (lst(self.d, 'alarms', 20), lst(self.d, 'timers', 10))
        self.d['zones'] = [z for z in self.d['zones'] if z in ZONES][:12]
        if not isinstance(self.d['sw'].get('laps'), list):
            self.d['sw']['laps'] = []
        self.help = '1-4 or left/right tab   a add   d delete   Stopwatch: space start/stop, l lap, r reset   Alarms: r re-arm'

    def items(self) -> list:
        return [self.d['alarms'], [], self.d['timers'], self.d['zones']][self.tab]

    def render(self, w, h):
        now = self.now()
        self.nav.resize(len(self.items()))
        out = [' ' + '  '.join((f'[{i + 1} {t}]' if i == self.tab else f' {i + 1} {t} ' for i, t in enumerate(self.TABS))), '']
        if self.tab == 0:
            off = time.localtime(qnum.whole(now)).tm_gmtoff or 0
            out.append(f" now {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(qnum.whole(now)))}   (a: add alarm as HH:MM [label])")
            for i, a in enumerate(self.d['alarms']):
                out.append(f"{('>' if i == self.nav.sel else ' ')} {a.get('hm', '?')}  {when(a.get('due', 0), now):<22} {a.get('label', '')}")
            del off
        elif self.tab == 1:
            sw = self.d['sw']
            out += [f"  {fmt_hms(sw_elapsed(sw, now))}   {('running' if sw.get('run') else 'stopped')}", '']
            for n, split, total in reversed(lap_rows(sw['laps'])[-(h - 6):]):
                out.append(f'  lap {n:<3} {fmt_hms(split):>9}   total {fmt_hms(total)}')
        elif self.tab == 2:
            out.append(' a: add a timer, e.g. 5   90s   1h30m   1:30 (m:ss)')
            for i, t in enumerate(self.d['timers']):
                left = t.get('end', 0) - now
                out.append(f"{('>' if i == self.nav.sel else ' ')} {t.get('label', '')[:24]:<24} {('DONE ' + fmt_hms(-left) + ' ago' if left <= 0 else fmt_hms(left) + ' left')}")
        else:
            out.append(' a: add a city (type a name from the list: ' + ', '.join(list(ZONES)[:6]) + ', ...)')
            for i, c in enumerate(self.d['zones']):
                r = zone_time(c, now, self.zoneinfo)
                t, mins, src = r
                out.append(f"{('>' if i == self.nav.sel else ' ')} {c:<14} {t:%a %H:%M}   UTC{('+' if mins >= 0 else '-')}{abs(mins) // 60:02d}:{abs(mins) % 60:02d}  ({src})")
        out += ['', ' Nothing rings: there is no sound and no background timer. Due items show when this app is open.']
        return (out + self.tail())[:h]

    def key(self, k):
        self.msg = ''
        if k in ('1', '2', '3', '4'):
            self.tab, self.nav.sel = (int(k) - 1, 0)
        elif k in ('left', 'right'):
            self.tab, self.nav.sel = ((self.tab + (1 if k == 'right' else -1)) % 4, 0)
        elif self.nav.key(k):
            pass
        elif k == 'escape':
            return ('quit',)
        elif self.tab == 1:
            sw, now = (self.d['sw'], self.now())
            if k == ' ':
                sw_toggle(sw, now)
            elif k == 'l':
                self.msg = '' if sw_lap(sw, now) else 'start the stopwatch first (max 200 laps)'
            elif k == 'r':
                sw.update({'run': None, 'acc': 0, 'laps': []})
            self.save()
        elif k == 'a':
            return ('push', Prompt(self.TABS[self.tab], ['', 'Alarm HH:MM [label]', 'Timer length [label]', 'City name'][self.tab], '', self.add))
        elif k == 'd' and self.items():
            del self.items()[self.nav.sel]
            self.save()
        elif k == 'r' and self.tab == 0 and self.items():
            a = self.items()[self.nav.sel]
            hm = parse_hm(a.get('hm', ''))
            if hm:
                a['due'] = alarm_next(hm, self.now(), time.localtime(qnum.whole(self.now())).tm_gmtoff or 0)
                self.save()

    def add(self, text):
        now, parts = (self.now(), clean(text, 80).split(None, 1))
        if not parts:
            return
        label = parts[1] if len(parts) > 1 else ''
        if self.tab == 0 and parse_hm(parts[0]) and (len(self.d['alarms']) < 20):
            self.d['alarms'].append({'hm': parts[0], 'label': label, 'due': alarm_next(parse_hm(parts[0]), now, time.localtime(qnum.whole(now)).tm_gmtoff or 0)})
        elif self.tab == 2 and parse_dur(parts[0]) and (len(self.d['timers']) < 10):
            secs = parse_dur(parts[0])
            self.d['timers'].append({'label': label or parts[0], 'secs': secs, 'end': now + secs})
        elif self.tab == 3 and find_city(clean(text, 40)) and (len(self.d['zones']) < 12):
            self.d['zones'].append(find_city(clean(text, 40)))
        else:
            self.msg = 'not understood (or list full)'
            return
        self.save()
