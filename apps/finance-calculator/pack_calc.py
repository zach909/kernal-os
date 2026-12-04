from __future__ import annotations
import qnum
import math
import re
from ui import ListNav, Menu, Screen, Store, TextInput, TextView, table
MAXLEN = 200
MAXDEPTH = 40
MAXBITS = 200000

class CalcError(Exception):
    pass
CONSTS = {'pi': qnum.pi, 'e': qnum.e, 'tau': qnum.tau, 'phi': qnum.qdiv(1 + qnum.sqrt(5), 2)}
FUNCS = frozenset('sin cos tan asin acos atan atan2 sinh cosh tanh asinh acosh atanh sqrt cbrt ln log log2 exp abs floor ceil round fact ncr npr deg rad sign min max hypot mod pow gcd numerator denominator'.split())
ARITY = {'atan2': (2, 2), 'hypot': (2, 2), 'mod': (2, 2), 'pow': (2, 2), 'ncr': (2, 2), 'npr': (2, 2), 'gcd': (2, 2), 'log': (1, 2), 'round': (1, 2), 'min': (1, 20), 'max': (1, 20)}
_NUM = re.compile('(?:\\d+\\.?\\d*|\\.\\d+)(?:[eE][+-]?\\d+)?')
_ID = re.compile('[A-Za-z_][A-Za-z_0-9]*')
_WORD = re.compile('[0-9A-Za-z_]+')
_OP = re.compile('\\*\\*|//|<<|>>|[-+*/%^&|~(),!]')

def wrap_int(v: int, w: int) -> int:
    """Two's-complement wraparound to w bits."""
    v &= (1 << w) - 1
    return v - (1 << w) if v >> w - 1 else v

def _lit(text, mode):
    if mode == 'float':
        return qnum.Q(text)
    m = re.search('[eE]([+-]?\\d+)', text)
    if m and len(m.group(1)) > 4 or (m and abs(int(m.group(1))) > 300):
        raise CalcError('exponent too large')
    return qnum.Q(text)

def lex(src, mode, base):
    if not isinstance(src, str) or len(src) > MAXLEN:
        raise CalcError(f'expression too long (max {MAXLEN} characters)')
    out, i = ([], 0)
    while i < len(src):
        ch = src[i]
        if ch in ' \t':
            i += 1
            continue
        if mode == 'int':
            m = _WORD.match(src, i)
            if m:
                w = m.group().lower()
                try:
                    v = int(w, 0) if w[:2] in ('0x', '0b', '0o') else int(w, base)
                    out.append(('n', v))
                except ValueError:
                    if w in ('ans', 'm'):
                        out.append(('i', w))
                    else:
                        raise CalcError(f'bad number {w}')
                i = m.end()
                continue
        else:
            m = _NUM.match(src, i)
            if m:
                out.append(('n', _lit(m.group(), mode)))
                i = m.end()
                continue
            m = _ID.match(src, i)
            if m:
                out.append(('i', m.group().lower()))
                i = m.end()
                continue
        m = _OP.match(src, i)
        if m:
            out.append(('o', m.group()))
            i = m.end()
            continue
        raise CalcError(f'unexpected character {ch!r}')
    return out
_LV_INT = [('|',), ('^',), ('&',), ('<<', '>>'), ('+', '-'), ('*', '/', '//', '%')]
_LV_NUM = [('+', '-'), ('*', '/', '//', '%')]

class _P:

    def __init__(s, toks, mode, names):
        s.t, s.i, s.mode, s.names, s.depth = (toks, 0, mode, names, 0)
        s.lv = _LV_INT if mode == 'int' else _LV_NUM

    def peek(s):
        return s.t[s.i] if s.i < len(s.t) else ('e', '')

    def op(s, *ops):
        k, v = s.peek()
        if k == 'o' and v in ops:
            s.i += 1
            return v
        return None

    def enter(s):
        s.depth += 1
        if s.depth > MAXDEPTH:
            raise CalcError('expression nested too deeply')

    def binary(s, lvl):
        if lvl == len(s.lv):
            return s.unary()
        a = s.binary(lvl + 1)
        while True:
            o = s.op(*s.lv[lvl])
            if o is None and lvl == len(s.lv) - 1 and (s.mode != 'int') and (s.peek()[0] == 'i' or s.peek() == ('o', '(')):
                o = '*'
            if o is None:
                return a
            a = ('b', o, a, s.binary(lvl + 1))

    def unary(s):
        s.enter()
        try:
            o = s.op('-', '+', '~')
            if o:
                if o == '~' and s.mode != 'int':
                    raise CalcError('~ is only in programmer mode')
                a = s.unary()
                return a if o == '+' else ('u', o, a)
            return s.power()
        finally:
            s.depth -= 1

    def power(s):
        a = s.postfix()
        if s.op(*(('**',) if s.mode == 'int' else ('^', '**'))):
            return ('b', '**', a, s.unary())
        return a

    def postfix(s):
        a = s.atom()
        while s.op('!'):
            if s.mode == 'int':
                raise CalcError('! is not available in programmer mode')
            a = ('f', 'fact', [a])
        return a

    def atom(s):
        k, v = s.peek()
        if k == 'n':
            s.i += 1
            return ('n', v)
        if k == 'i':
            s.i += 1
            if s.mode != 'int' and v in FUNCS and s.op('('):
                args = []
                if not s.op(')'):
                    while True:
                        s.enter()
                        args.append(s.binary(0))
                        s.depth -= 1
                        if s.op(')'):
                            break
                        if not s.op(',') or len(args) >= 20:
                            raise CalcError('expected , or )')
                lo, hi = ARITY.get(v, (1, 1))
                if not lo <= len(args) <= hi:
                    raise CalcError(f'{v} takes {lo} argument(s)' if lo == hi else f'{v} takes {lo} to {hi} arguments')
                return ('f', v, args)
            if v in s.names:
                return ('v', v)
            raise CalcError(f'unknown name {v}')
        if (k, v) == ('o', '('):
            s.i += 1
            s.enter()
            a = s.binary(0)
            s.depth -= 1
            if not s.op(')'):
                raise CalcError('missing )')
            return a
        raise CalcError('expected a value' if k == 'e' else f'unexpected {v}')

def parse(src, mode='float', names=(), base=10):
    toks = lex(src, mode, base)
    if not toks:
        raise CalcError('empty expression')
    p = _P(toks, mode, set(names))
    ast = p.binary(0)
    if p.i != len(toks):
        raise CalcError(f'unexpected {toks[p.i][1]}')
    return ast

class Ctx:

    def __init__(s, mode='float', deg=False, width=64, variables=None):
        s.mode, s.deg, s.width, s.variables = (mode, deg, width, variables if variables is not None else {})

def _chk(r, c):
    if c.mode == 'float':
        if r != r or r in (qnum.inf, -qnum.inf):
            raise CalcError('overflow or undefined')
    elif c.mode == 'exact' and r.numerator.bit_length() + r.denominator.bit_length() > MAXBITS:
        raise CalcError('number too large')
    return r

def _tdiv(a, b):
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q

def _bin(o, a, b, c):
    m = c.mode
    if m == 'int':
        w = c.width
        if o in '+-*' and len(o) == 1:
            r = a + b if o == '+' else a - b if o == '-' else a * b
        elif o == '/':
            r = _tdiv(a, b)
        elif o == '//':
            r = a // b
        elif o == '%':
            r = a - _tdiv(a, b) * b
        elif o == '&':
            r = a & b
        elif o == '|':
            r = a | b
        elif o == '^':
            r = a ^ b
        elif o in ('<<', '>>'):
            if b < 0:
                raise CalcError('negative shift')
            r = a << min(b, w) if o == '<<' else a >> min(b, w)
        else:
            if b < 0:
                raise CalcError('negative exponent in integer mode')
            r = pow(a, b, 1 << w)
        return wrap_int(r, w)
    if m == 'exact':
        if o == '+':
            r = a + b
        elif o == '-':
            r = a - b
        elif o == '*':
            r = a * b
        elif o == '/':
            r = qnum.qdiv(a, b)
        elif o == '//':
            r = qnum.Q(a // b)
        elif o == '%':
            r = a % b
        else:
            if b.denominator != 1:
                raise CalcError('exact mode needs a whole-number exponent (sqrt() for roots)')
            if abs(b) > 10000 or max(a.numerator.bit_length(), a.denominator.bit_length()) * abs(b) > MAXBITS:
                raise CalcError('exponent too large')
            r = qnum.power(a, int(b))
        return _chk(qnum.Q(r), c)
    if o == '+':
        r = a + b
    elif o == '-':
        r = a - b
    elif o == '*':
        r = a * b
    elif o == '/':
        r = qnum.qdiv(a, b)
    elif o == '//':
        r = qnum.Q(qnum.floor(qnum.qdiv(a, b)))
    elif o == '%':
        r = a % b
    else:
        r = qnum.pow(a, b)
    return _chk(r, c)

def _whole(x, lim):
    if isinstance(x, qnum.Q):
        ok = x.is_integer()
    else:
        ok = x.denominator == 1
    if not ok or not 0 <= x <= lim:
        raise CalcError(f'needs a whole number from 0 to {lim}')
    return int(x)

def _half_up(x, d):
    s = qnum.power(10, d)
    v = qnum.Q(x) * s
    r = qnum.floor(abs(v) + qnum.Q(1, 2))
    return qnum.Q(-r if v < 0 else r, s)

def _cbrt(x):
    y = qnum.copysign(qnum.power(abs(x), qnum.qdiv(1, 3)), x)
    r = round(y)
    return qnum.Q(r) if r ** 3 == x else y

def _fn(name, a, c):
    x = a[0]
    if name in ('min', 'max'):
        return (min if name == 'min' else max)(a)
    if name == 'fact':
        return _chk((qnum.Q if c.mode == 'exact' else qnum.Q)(math.factorial(_whole(x, 1000 if c.mode == 'exact' else 170))), c)
    if name in ('ncr', 'npr'):
        n, k = (_whole(x, 1000), _whole(a[1], 1000))
        r = (math.comb if name == 'ncr' else math.perm)(n, k)
        return _chk(qnum.Q(r) if c.mode == 'exact' else qnum.Q(r), c)
    if name == 'gcd':
        r = math.gcd(_whole(x, 10 ** 15), _whole(a[1], 10 ** 15))
        return qnum.Q(r) if c.mode == 'exact' else qnum.Q(r)
    if c.mode == 'exact':
        if name == 'abs':
            return abs(x)
        if name == 'floor':
            return qnum.Q(qnum.floor(x))
        if name == 'ceil':
            return qnum.Q(qnum.ceil(x))
        if name == 'sign':
            return qnum.Q((x > 0) - (x < 0))
        if name == 'numerator':
            return qnum.Q(x.numerator)
        if name == 'denominator':
            return qnum.Q(x.denominator)
        if name == 'round':
            d = _whole(a[1], 30) if len(a) > 1 else 0
            return _half_up(x, d)
        if name == 'mod':
            return _bin('%', x, a[1], c)
        if name == 'pow':
            return _bin('**', x, a[1], c)
        if name == 'sqrt':
            if x < 0:
                raise CalcError('sqrt of a negative number')
            n, d = (math.isqrt(x.numerator), math.isqrt(x.denominator))
            if n * n == x.numerator and d * d == x.denominator:
                return qnum.Q(n, d)
            raise CalcError('sqrt is not exact here (use sci mode)')
        raise CalcError(f'{name} is not exact (use sci mode)')
    deg = c.deg
    if name in ('sin', 'cos', 'tan'):
        t = qnum.radians(x) if deg else x
        s, co = (qnum.sin(t), qnum.cos(t))
        s, co = (qnum.Q(0, 1) if abs(s) < qnum.Q(1, 1000000000000000) else s, qnum.Q(0, 1) if abs(co) < qnum.Q(1, 1000000000000000) else co)
        if name == 'sin':
            return s
        if name == 'cos':
            return co
        if co == 0:
            raise CalcError('tan is undefined here')
        return _chk(qnum.qdiv(s, co), c)
    if name in ('asin', 'acos', 'atan'):
        r = getattr(math, name)(x)
        return qnum.degrees(r) if deg else r
    if name == 'atan2':
        r = qnum.atan2(x, a[1])
        return qnum.degrees(r) if deg else r
    if name in ('sinh', 'cosh', 'tanh', 'asinh', 'acosh', 'atanh', 'sqrt', 'exp', 'log2', 'hypot'):
        return _chk(qnum.hypot(x, a[1]) if name == 'hypot' else getattr(math, name)(x), c)
    if name == 'cbrt':
        return _cbrt(x)
    if name == 'ln':
        return qnum.log(x)
    if name == 'log':
        return qnum.qdiv(qnum.log(x), qnum.log(a[1])) if len(a) > 1 else qnum.log10(x)
    if name == 'abs':
        return abs(x)
    if name == 'floor':
        return qnum.Q(qnum.floor(x))
    if name == 'ceil':
        return qnum.Q(qnum.ceil(x))
    if name == 'sign':
        return qnum.Q((x > 0) - (x < 0))
    if name == 'deg':
        return qnum.degrees(x)
    if name == 'rad':
        return qnum.radians(x)
    if name == 'mod':
        return x % a[1]
    if name == 'pow':
        return _chk(qnum.pow(x, a[1]), c)
    if name == 'round':
        d = _whole(a[1], 15) if len(a) > 1 else 0
        return qnum.Q(_half_up(qnum.Q(x), d))
    raise CalcError(f'{name} is not available in this mode')

def ev(n, c):
    k = n[0]
    if k == 'n':
        v = n[1]
        return wrap_int(v, c.width) if c.mode == 'int' else _chk(v, c)
    if k == 'v':
        return c.variables[n[1]] if n[1] in c.variables else CONSTS[n[1]]
    if k == 'u':
        a = ev(n[2], c)
        if c.mode == 'int':
            return wrap_int(-a if n[1] == '-' else ~a, c.width)
        return _chk(-a, c)
    if k == 'b':
        return _bin(n[1], ev(n[2], c), ev(n[3], c), c)
    return _fn(n[1], [ev(x, c) for x in n[2]], c)

def run(ast, c):
    try:
        return ev(ast, c)
    except CalcError:
        raise
    except ZeroDivisionError:
        raise CalcError('division by zero')
    except OverflowError:
        raise CalcError('result too large')
    except (ValueError, ArithmeticError, RecursionError, TypeError):
        raise CalcError("undefined (outside the function's domain)")

def evaluate(src, mode='float', deg=False, width=64, base=10, variables=None):
    variables = dict(variables or {})
    names = set(variables) | (set(CONSTS) if mode == 'float' else set())
    return run(parse(src, mode, names, base), Ctx(mode, deg, width, variables))

class FinError(Exception):
    pass

def money(v):
    return f'{v:,.2f}'

def loan(P, rate, years, ppy):
    n = round(years * ppy)
    if not (P > 0 and 0 <= rate <= 1000 and (0 < years <= 100) and (1 <= ppy <= 366) and qnum.Q(ppy).is_integer() and (1 <= n <= 1200)):
        raise FinError('need amount > 0, rate 0-1000 %, years 0-100, 1-366 payments per year, at most 1200 payments')
    r = qnum.qdiv(qnum.qdiv(rate, 100), ppy)
    pay = round(qnum.qdiv(P, n) if r == 0 else qnum.qdiv(P * r, 1 - qnum.power(1 + r, -n)), 2)
    bal, rows, tot_int, tot_paid = (round(P * 100), [], 0, 0)
    pc = round(pay * 100)
    for i in range(1, n + 1):
        interest = qnum.floor(bal * r + qnum.Q(1, 2))
        princ = bal if i == n or pc - interest > bal else pc - interest
        bal -= princ
        tot_int += interest
        tot_paid += princ + interest
        rows.append([i, f'{qnum.qdiv(princ + interest, 100):,.2f}', f'{qnum.qdiv(interest, 100):,.2f}', f'{qnum.qdiv(princ, 100):,.2f}', f'{qnum.qdiv(bal, 100):,.2f}'])
        if bal <= 0:
            break
    return {'payment': pay, 'interest': qnum.qdiv(tot_int, 100), 'paid': qnum.qdiv(tot_paid, 100), 'rows': rows}

def compound(P, rate, years, m, contrib):
    if not (0 < years <= 100 and 1 <= m <= 366 and qnum.Q(m).is_integer() and (-100 <= rate <= 1000)):
        raise FinError('need years 0-100, 1-366 periods per year, rate -100 to 1000 %')
    i = qnum.qdiv(qnum.qdiv(rate, 100), m)
    out = []
    for y in range(1, qnum.ceil(years) + 1):
        n = min(round(y * m), round(years * m))
        a = qnum.power(1 + i, n)
        out.append((y, P * a + (qnum.qdiv(contrib * (a - 1), i) if i else contrib * n)))
    n = round(years * m)
    return (out[-1][1], P + contrib * n, out)

def goal(target, rate, years, m, initial):
    if not (0 < years <= 100 and 1 <= m <= 366 and qnum.Q(m).is_integer() and (-100 < rate <= 1000)):
        raise FinError('need years 0-100, 1-366 periods per year, rate over -100 %')
    n, i = (round(years * m), qnum.qdiv(qnum.qdiv(rate, 100), m))
    if n < 1:
        raise FinError('period count rounds to zero')
    a = qnum.power(1 + i, n)
    return qnum.qdiv((target - initial * a) * i, a - 1) if i else qnum.qdiv(target - initial, n)

def npv(rate, flows):
    if rate <= -100:
        raise FinError('rate must be above -100 %')
    return sum((qnum.qdiv(cf, qnum.power(1 + qnum.qdiv(rate, 100), t)) for t, cf in enumerate(flows)))

def irr(flows):
    """All rates (percent) in -99..1000 where NPV changes sign; first is the usual answer."""
    if len(flows) < 2 or not (any((f < 0 for f in flows)) and any((f > 0 for f in flows))):
        raise FinError('cash flows need at least one negative and one positive amount')

    def f(r):
        try:
            return sum((qnum.qdiv(cf, qnum.power(1 + r, t)) for t, cf in enumerate(flows)))
        except (OverflowError, ZeroDivisionError):
            return None
    rs = [-qnum.Q(99, 100) + qnum.Q(1, 100) * k for k in range(1100)]
    out = []
    for a, b in zip(rs, rs[1:]):
        fa, fb = (f(a), f(b))
        if fa is None or fb is None:
            continue
        if fa == 0:
            out.append(a)
        elif fa * fb < 0:
            lo, hi = (a, b)
            for _ in range(80):
                mid = qnum.qdiv(lo + hi, 2)
                fm = f(mid)
                if fm is None:
                    break
                if fa * fm <= 0:
                    hi = mid
                else:
                    lo, fa = (mid, fm)
            out.append(qnum.qdiv(lo + hi, 2))
    return [r * 100 for r in out[:5]]

def tvm(pv, fv, pmt, rate, n):
    """Exactly one of the five is None; payments at period end: pv*A + pmt*B + fv = 0."""
    missing = [k for k, v in (('pv', pv), ('fv', fv), ('pmt', pmt), ('rate', rate), ('n', n)) if v is None]
    if len(missing) != 1:
        raise FinError('leave exactly one field blank - that is the one solved for')
    k = missing[0]
    if k == 'rate':

        def g(r):
            A = qnum.power(1 + r, n)
            return pv * A + pmt * (qnum.qdiv(A - 1, r) if r else n) + fv
        rs = [-qnum.Q(99, 100) + qnum.Q(1, 200) * j for j in range(2200)]
        for a, b in zip(rs, rs[1:]):
            try:
                ga, gb = (g(a), g(b))
            except (OverflowError, ZeroDivisionError):
                continue
            if ga == 0:
                return ('rate', a * 100)
            if ga * gb < 0:
                for _ in range(80):
                    m = qnum.qdiv(a + b, 2)
                    gm = g(m)
                    if ga * gm <= 0:
                        b = m
                    else:
                        a, ga = (m, gm)
                return ('rate', qnum.qdiv(a + b, 2) * 100)
        raise FinError('no rate found between -99 % and 1000 % per period')
    r = qnum.qdiv(rate, 100)
    if r <= -1:
        raise FinError('rate must be above -100 %')
    if k == 'n':
        if r == 0:
            if pmt == 0:
                raise FinError('payment is zero')
            return ('n', qnum.qdiv(-(pv + fv), pmt))
        x, y = (pmt - fv * r, pmt + pv * r)
        if x == 0 or y == 0 or qnum.qdiv(x, y) <= 0:
            raise FinError('these numbers never reach the target')
        return ('n', qnum.qdiv(qnum.log(qnum.qdiv(x, y)), qnum.log(1 + r)))
    A = qnum.power(1 + r, n)
    B = qnum.qdiv(A - 1, r) if r else n
    if k == 'fv':
        return ('fv', -(pv * A + pmt * B))
    if k == 'pv':
        return ('pv', qnum.qdiv(-(fv + pmt * B), A))
    if B == 0:
        raise FinError('zero periods')
    return ('pmt', qnum.qdiv(-(fv + pv * A), B))

class Form(Screen):
    help = 'Up/Down/Tab field   Enter calculate   Esc back'

    def __init__(s, host, key, title, fields, compute, intro=()):
        s.host, s.st, s.key_, s.title, s.fields, s.compute, s.intro = (host, Store(host), key, title, fields, compute, list(intro))
        d = s.st.load('fin-' + key, {})
        d = d if isinstance(d, dict) else {}
        s.vals = [TextInput(str(d.get(k, dflt))[:400]) for k, _l, dflt in fields]
        s.sel, s.msg = (0, '')

    def render(s, w, h):
        out = list(s.intro) + ['']
        for i, (k, label, _d) in enumerate(s.fields):
            out.append(f"{('>' if i == s.sel else ' ')} {label}: " + (s.vals[i].render() if i == s.sel else s.vals[i].value))
        return [l[:w - 1] for l in out] + ['', ' ' + s.msg]

    def key(s, k):
        s.msg = ''
        if k in ('up',):
            s.sel = (s.sel - 1) % len(s.fields)
        elif k in ('down', 'tab'):
            s.sel = (s.sel + 1) % len(s.fields)
        elif k == 'enter':
            vals = {f[0]: s.vals[i].value.strip() for i, f in enumerate(s.fields)}
            try:
                lines = s.compute(vals)
            except FinError as e:
                s.msg = str(e)
                return None
            except (OverflowError, ValueError, ZeroDivisionError):
                s.msg = 'numbers out of range'
                return None
            s.st.save('fin-' + s.key_, vals)
            return ('push', TextView(s.title, lines))
        else:
            v = s.vals[s.sel]
            v.key(k)
            v.value = v.value[:400]
            v.pos = min(v.pos, len(v.value))
        return None

def _n(vals, key, label, blank=False):
    if not vals[key]:
        if blank:
            return None
        raise FinError(f'{label} is empty')
    try:
        x = evaluate(vals[key], 'float')
    except CalcError as e:
        raise FinError(f'{label}: {e}')
    if abs(x) > qnum.Q(1000000000000, 1):
        raise FinError(f'{label} is too large')
    return x

def _flows(text):
    parts = [p for p in text.split(',') if p.strip()]
    if not 2 <= len(parts) <= 100:
        raise FinError('give 2 to 100 comma-separated cash flows (first is today)')
    return [_n({'x': p.strip()}, 'x', 'cash flow') for p in parts]

def f_loan(v):
    P, rate, yrs, ppy = (_n(v, 'P', 'Amount'), _n(v, 'r', 'Rate'), _n(v, 'y', 'Years'), _n(v, 'm', 'Payments per year'))
    L = loan(P, rate, yrs, ppy)
    head = [f"Payment each period: {money(L['payment'])}", f"Total interest: {money(L['interest'])}", f"Total paid: {money(L['paid'])}   payments: {len(L['rows'])}", '(last payment adjusted so the balance ends at 0)', '']
    return head + table(L['rows'], ['#', 'payment', 'interest', 'principal', 'balance'])

def f_compound(v):
    fv, put, rows = compound(_n(v, 'P', 'Principal'), _n(v, 'r', 'Rate'), _n(v, 'y', 'Years'), _n(v, 'm', 'Compounds per year'), _n(v, 'c', 'Contribution'))
    return [f'Future value: {money(fv)}', f'Money put in: {money(put)}', f'Interest earned: {money(fv - put)}', '(contributions are made at the end of each compounding period)', ''] + table([[y, money(b)] for y, b in rows], ['year', 'balance'])

def f_goal(v):
    c = goal(_n(v, 'T', 'Target'), _n(v, 'r', 'Rate'), _n(v, 'y', 'Years'), _n(v, 'm', 'Deposits per year'), _n(v, 'i', 'Starting balance'))
    return [f'Deposit needed each period: {money(c)}', '(deposits at the end of each period, interest compounded per period)']

def f_npv(v):
    r, fl = (_n(v, 'r', 'Rate'), _flows(v['f']))
    return [f'NPV at {r:g} %: {money(npv(r, fl))}', '(first cash flow is at time 0 and is not discounted)']

def f_irr(v):
    r = irr(_flows(v['f']))
    if not r:
        raise FinError('no IRR between -99 % and 1000 %')
    return [f'IRR: {r[0]:.6f} %'] + ([f'Other IRRs: ' + ', '.join((f'{x:.4f} %' for x in r[1:]))] if len(r) > 1 else [])

def f_tvm(v):
    k, x = tvm(*[_n(v, key, key, True) for key in ('pv', 'fv', 'pmt', 'rate', 'n')])
    return [f'{k} = {x:,.6f}'.replace(' = ', ' = '), '', 'pv*(1+r)^n + pmt*((1+r)^n-1)/r + fv = 0, payments at period end.', 'Money you receive is positive, money you pay is negative.']

def finance(host):

    def form(key, title, fields, fn, intro=()):
        return lambda: ('push', Form(host, key, title, fields, fn, intro))
    entries = [('Loan / mortgage amortization', form('loan', 'Loan', [('P', 'Amount', '200000'), ('r', 'Annual rate %', '6'), ('y', 'Years', '30'), ('m', 'Payments per year', '12')], f_loan)), ('Compound interest', form('comp', 'Compound interest', [('P', 'Principal', '1000'), ('r', 'Annual rate %', '5'), ('y', 'Years', '10'), ('m', 'Compounds per year', '12'), ('c', 'Contribution per period', '0')], f_compound)), ('Savings goal', form('goal', 'Savings goal', [('T', 'Target amount', '100000'), ('r', 'Annual rate %', '5'), ('y', 'Years', '10'), ('m', 'Deposits per year', '12'), ('i', 'Starting balance', '0')], f_goal)), ('Net present value (NPV)', form('npv', 'NPV', [('r', 'Discount rate %', '10'), ('f', 'Cash flows (t=0 first)', '-1000, 300, 400, 500, 600')], f_npv)), ('Internal rate of return (IRR)', form('irr', 'IRR', [('f', 'Cash flows (t=0 first)', '-1000, 300, 400, 500, 600')], f_irr)), ('Payment / PV / FV / periods / rate', form('tvm', 'Time value of money', [('pv', 'Present value', '200000'), ('fv', 'Future value', '0'), ('pmt', 'Payment', ''), ('rate', 'Rate % per period', '0.5'), ('n', 'Periods', '360')], f_tvm, ['Leave ONE field blank to solve for it.']))]
    return Menu('Finance Calculator', entries)
