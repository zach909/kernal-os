from __future__ import annotations
import qnum
import re
from ui import ListNav, Prompt, Screen, Store, TextInput

class CalcError(Exception):
    pass

def dec(f, sig=12):
    """A Fraction as a decimal string with at most sig significant digits."""
    if f.denominator == 1 and abs(f.numerator) < qnum.power(10, sig):
        return str(f.numerator)
    s = format(qnum.qdiv(qnum.Dec(f.numerator), qnum.Dec(f.denominator)), f'.{sig}g')
    return '0' if s in ('-0', '0E+0') else s
F = qnum.Q
_GAL = F('0.003785411784')
_LB = F('0.45359237')
_G = F('9.80665')
_IN = F('0.0254')
_FT = F('0.3048')

def _u(*rows):
    return [(n, F(sc), F(off)) for n, sc, off in rows]
UNITS = {'Length': _u(('m', 1, 0), ('km', 1000, 0), ('cm', '0.01', 0), ('mm', '0.001', 0), ('um', '0.000001', 0), ('nm', '0.000000001', 0), ('in', _IN, 0), ('ft', _FT, 0), ('yd', '0.9144', 0), ('mi', '1609.344', 0), ('nmi', 1852, 0)), 'Mass': _u(('kg', 1, 0), ('g', '0.001', 0), ('mg', '0.000001', 0), ('ug', '0.000000001', 0), ('t', 1000, 0), ('lb', _LB, 0), ('oz', qnum.qdiv(_LB, 16), 0), ('st', _LB * 14, 0)), 'Temperature': _u(('C', 1, '273.15'), ('F', F(5, 9), F('459.67') * F(5, 9)), ('K', 1, 0), ('R', F(5, 9), 0)), 'Volume': _u(('m3', 1, 0), ('L', '0.001', 0), ('mL', '0.000001', 0), ('gal', _GAL, 0), ('qt', qnum.qdiv(_GAL, 4), 0), ('pt', qnum.qdiv(_GAL, 8), 0), ('cup', qnum.qdiv(_GAL, 16), 0), ('floz', qnum.qdiv(_GAL, 128), 0), ('tbsp', qnum.qdiv(_GAL, 256), 0), ('tsp', qnum.qdiv(_GAL, 768), 0), ('gal_uk', '0.00454609', 0)), 'Area': _u(('m2', 1, 0), ('km2', 1000000, 0), ('cm2', '0.0001', 0), ('mm2', '0.000001', 0), ('ha', 10000, 0), ('in2', _IN ** 2, 0), ('ft2', _FT ** 2, 0), ('yd2', F('0.9144') ** 2, 0), ('acre', _FT ** 2 * 43560, 0), ('mi2', F('1609.344') ** 2, 0)), 'Speed': _u(('m/s', 1, 0), ('km/h', F(1000, 3600), 0), ('mph', qnum.qdiv(F('1609.344'), 3600), 0), ('kn', F(1852, 3600), 0), ('ft/s', _FT, 0)), 'Time': _u(('ns', '0.000000001', 0), ('us', '0.000001', 0), ('ms', '0.001', 0), ('s', 1, 0), ('min', 60, 0), ('h', 3600, 0), ('day', 86400, 0), ('week', 604800, 0), ('year', 31557600, 0)), 'Data': _u(('bit', 1, 0), ('byte', 8, 0), ('kB', 8000, 0), ('MB', 8 * 10 ** 6, 0), ('GB', 8 * 10 ** 9, 0), ('TB', 8 * 10 ** 12, 0), ('PB', 8 * 10 ** 15, 0), ('KiB', 8 * 2 ** 10, 0), ('MiB', 8 * 2 ** 20, 0), ('GiB', 8 * 2 ** 30, 0), ('TiB', 8 * 2 ** 40, 0), ('PiB', 8 * 2 ** 50, 0)), 'Energy': _u(('J', 1, 0), ('kJ', 1000, 0), ('cal', '4.184', 0), ('kcal', 4184, 0), ('Wh', 3600, 0), ('kWh', 3600000, 0), ('eV', '0.0000000000000000001602176634', 0), ('BTU', '1055.05585262', 0), ('ft_lbf', _FT * _LB * _G, 0)), 'Pressure': _u(('Pa', 1, 0), ('kPa', 1000, 0), ('MPa', 1000000, 0), ('bar', 100000, 0), ('mbar', 100, 0), ('atm', 101325, 0), ('torr', F(101325, 760), 0), ('mmHg', '133.322387415', 0), ('psi', qnum.qdiv(_LB * _G, _IN ** 2), 0))}
CATS = list(UNITS) + ['Currency']
_Q = re.compile('^[+-]?(?:\\d+\\.?\\d*|\\.\\d+)(?:[eE][+-]?\\d{1,3})?(?:/\\d{1,30})?$')
MAXRATES = 30

def parse_q(text):
    t = text.strip()
    if len(t) > 40 or not _Q.match(t):
        raise CalcError('enter a number like 12, 3.5, 1e3 or 1/3')
    try:
        return F(t)
    except ZeroDivisionError:
        raise CalcError('division by zero')

def convert(q, units, frm, to):
    d = {n: (sc, off) for n, sc, off in units}
    base = q * d[frm][0] + d[frm][1]
    return qnum.qdiv(base - d[to][1], d[to][0])

def currency_units(rates):
    return [('USD', F(1), F(0))] + [(c, qnum.qdiv(1, r), F(0)) for c, r in rates.items()]

class Units(Screen):
    title = 'Unit Converter'
    help = 'type a value   Tab category   Up/Down from-unit   Currency: Ctrl-R add rate, Ctrl-D delete'

    def __init__(s, host):
        s.host, s.st = (host, Store(host))
        d = s.st.load('units', {})
        d = d if isinstance(d, dict) else {}
        s.cat = CATS.index(d['cat']) if d.get('cat') in CATS else 0
        s.rates = {}
        r = d.get('rates')
        if isinstance(r, dict):
            for c, t in list(r.items())[:MAXRATES]:
                try:
                    q = parse_q(str(t))
                    if re.fullmatch('[A-Z]{2,6}', str(c)) and q > 0 and (c != 'USD'):
                        s.rates[c] = q
                except CalcError:
                    pass
        s.inp = TextInput(str(d.get('value', '1'))[:40])
        s.nav = ListNav(len(s.units()))
        names = [n for n, _, _ in s.units()]
        if d.get('unit') in names:
            s.nav.sel = names.index(d['unit'])
        s.msg = ''

    def units(s):
        return currency_units(s.rates) if CATS[s.cat] == 'Currency' else UNITS[CATS[s.cat]]

    def save(s):
        s.st.save('units', {'cat': CATS[s.cat], 'unit': s.units()[s.nav.sel][0], 'value': s.inp.value, 'rates': {c: dec(r, 15) for c, r in s.rates.items()}})

    def render(s, w, h):
        u = s.units()
        s.nav.resize(len(u))
        out = [f' Category: {CATS[s.cat]}', f' Value: {s.inp.render()}  {u[s.nav.sel][0]}', '']
        if CATS[s.cat] == 'Currency':
            out[2] = " No live rates (no network): only the rates you type. Ctrl-R: 'EUR 0.92' = 1 USD buys 0.92 EUR."
        try:
            q = parse_q(s.inp.value)
        except CalcError as e:
            q, s.msg = (None, str(e))
        top, end = s.nav.window(h - 5)
        for i in range(top, end):
            val = dec(convert(q, u, u[s.nav.sel][0], u[i][0])) if q is not None else ''
            out.append(('> ' if i == s.nav.sel else '  ') + f'{u[i][0]:<8} {val}')
        return out + [' ' + s.msg]

    def key(s, k):
        s.msg = ''
        if k == 'tab':
            s.cat = (s.cat + 1) % len(CATS)
            s.nav = ListNav(len(s.units()))
        elif k in ('up', 'down'):
            s.nav.resize(len(s.units()))
            s.nav.key(k)
        elif k == 'ctrl-r' and CATS[s.cat] == 'Currency':
            return ('push', Prompt('Currency rate', 'CODE rate  (units of CODE per 1 USD, e.g. EUR 0.92)', '', s.add_rate))
        elif k == 'ctrl-d' and CATS[s.cat] == 'Currency':
            name = s.units()[s.nav.sel][0]
            if name in s.rates:
                del s.rates[name]
                s.nav.resize(len(s.units()))
        elif k != 'enter':
            s.inp.key(k)
            s.inp.value = s.inp.value[:40]
            s.inp.pos = min(s.inp.pos, len(s.inp.value))
            return None
        s.save()

    def add_rate(s, text):
        p = text.split()
        try:
            if len(p) != 2 or not re.fullmatch('[A-Za-z]{2,6}', p[0]) or p[0].upper() == 'USD':
                raise CalcError('type a code and a rate, e.g. EUR 0.92 (USD is the reference)')
            q = parse_q(p[1])
            if q <= 0:
                raise CalcError('rate must be positive')
            if p[0].upper() not in s.rates and len(s.rates) >= MAXRATES:
                raise CalcError('too many currencies')
            s.rates[p[0].upper()] = q
            s.save()
        except CalcError as e:
            s.msg = str(e)
        return None
