from __future__ import annotations
import qnum
import math
import re
from ui import ListNav, Prompt, Screen, Store, TextInput, TextView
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
COLORS = ['#d33333', '#2277cc', '#22aa44', '#aa33cc']
SYMS = '*o#x'
DEFAULT_VIEW = [-qnum.Q(10, 1), qnum.Q(10, 1), -qnum.Q(10, 1), qnum.Q(10, 1)]

def compile_fn(src, deg=False):
    src = re.sub('^\\s*(?:y|f\\(x\\))\\s*=', '', src)
    ast = parse(src, 'float', {'x'})
    c = Ctx('float', deg, 64, {'x': qnum.Q(0, 1)})

    def f(x):
        c.variables['x'] = x
        try:
            return run(ast, c)
        except CalcError:
            return None
    return f

def roots_in(f, lo, hi, n=400):
    """Sign-change scan plus bisection. A sign change at a pole is rejected because |f| stays huge there.
    Roots that touch zero without crossing it are not found."""
    xs = [lo + qnum.qdiv((hi - lo) * i, n) for i in range(n + 1)]
    ys = [f(x) for x in xs]
    found = []
    for i in range(n + 1):
        if ys[i] == 0:
            found.append(xs[i])
        if i < n and ys[i] and ys[i + 1] and (ys[i] * ys[i + 1] < 0):
            a, b, fa = (xs[i], xs[i + 1], ys[i])
            for _ in range(60):
                m = qnum.qdiv(a + b, 2)
                fm = f(m)
                if fm is None:
                    break
                if fm == 0:
                    a = b = m
                    break
                if fa * fm < 0:
                    b = m
                else:
                    a, fa = (m, fm)
            r = qnum.qdiv(a + b, 2)
            fr = f(r)
            if fr is not None and abs(fr) <= qnum.Q(1, 1000000) * max(qnum.Q(1, 1), abs(ys[i]), abs(ys[i + 1])):
                found.append(r)
    found.sort()
    out = []
    for r in found:
        if not out or abs(r - out[-1]) > qnum.Q(1, 1000000000) * max(qnum.Q(1, 1), abs(r)):
            out.append(r)
    return out[:20]

def jumps(f, lo, hi, span, n=400):
    """x positions where adjacent samples differ by more than the view height (poles, jumps)."""
    out, prev = ([], None)
    for i in range(n + 1):
        x = lo + qnum.qdiv((hi - lo) * i, n)
        y = f(x)
        if prev is not None and y is not None and (abs(y - prev[1]) > span):
            out.append(qnum.qdiv(prev[0] + x, 2))
        prev = (x, y) if y is not None else None
    return out[:10]

def _diff(f, g):

    def d(x):
        a, b = (f(x), g(x))
        return None if a is None or b is None else a - b
    return d

class Graph(Screen):
    title = 'Graphing Calculator'
    help = '1-4 edit y1..y4   arrows pan   + - zoom   0 reset   f fit y   r roots   d deg/rad'

    def __init__(s, host):
        s.host, s.st = (host, Store(host))
        d = s.st.load('graph', {})
        d = d if isinstance(d, dict) else {}
        fs = d.get('f') if isinstance(d.get('f'), list) else []
        s.src = [str(x)[:MAXLEN] if isinstance(x, str) else '' for x in fs[:4]]
        s.src += [''] * (4 - len(s.src))
        if not any(s.src):
            s.src[0] = 'sin(x)'
        v = d.get('view')
        s.view = [qnum.Q(x) for x in v] if isinstance(v, list) and len(v) == 4 and all((type(x) in (int, qnum.Q) and qnum.isfinite(x) for x in v)) and (v[0] < v[1]) and (v[2] < v[3]) else list(DEFAULT_VIEW)
        s.deg = d.get('deg') is True
        s.msg = ''
        s.build()

    def build(s):
        s.fns, s.errs = ([], [])
        for t in s.src:
            if not t.strip():
                s.fns.append(None)
                s.errs.append('')
                continue
            try:
                s.fns.append(compile_fn(t, s.deg))
                s.errs.append('')
            except CalcError as e:
                s.fns.append(None)
                s.errs.append(str(e))

    def save(s):
        s.st.save('graph', {'f': s.src, 'view': s.view, 'deg': s.deg})

    def pan(s, fx, fy):
        x0, x1, y0, y1 = s.view
        dx, dy = ((x1 - x0) * fx, (y1 - y0) * fy)
        if max(abs(x0 + dx), abs(x1 + dx), abs(y0 + dy), abs(y1 + dy)) < qnum.Q(1000000000, 1):
            s.view = [x0 + dx, x1 + dx, y0 + dy, y1 + dy]

    def zoom(s, k):
        x0, x1, y0, y1 = s.view
        cx, cy, hx, hy = (qnum.qdiv(x0 + x1, 2), qnum.qdiv(y0 + y1, 2), qnum.qdiv(x1 - x0, 2) * k, qnum.qdiv(y1 - y0, 2) * k)
        if qnum.Q(1, 1000000) <= hx * 2 <= qnum.Q(1000000000, 1) and qnum.Q(1, 1000000) <= hy * 2 <= qnum.Q(1000000000, 1):
            s.view = [cx - hx, cx + hx, cy - hy, cy + hy]

    def fit(s):
        vals = []
        for f in s.fns:
            if f:
                for i in range(200):
                    y = f(s.view[0] + qnum.qdiv((s.view[1] - s.view[0]) * i, 199))
                    if y is not None and abs(y) <= qnum.Q(1000000, 1):
                        vals.append(y)
        if len(vals) < 2:
            return
        vals.sort()
        lo, hi = (vals[int(len(vals) * qnum.Q(1, 50))], vals[max(0, int(len(vals) * qnum.Q(49, 50)) - 1)])
        if hi - lo < qnum.Q(1, 1000000000):
            lo, hi = (lo - 1, hi + 1)
        pad = (hi - lo) * qnum.Q(1, 10)
        s.view[2], s.view[3] = (lo - pad, hi + pad)

    def key(s, k):
        s.msg = ''
        if k in ('left', 'right'):
            s.pan(-qnum.Q(1, 10) if k == 'left' else qnum.Q(1, 10), 0)
        elif k in ('up', 'down'):
            s.pan(0, qnum.Q(1, 10) if k == 'up' else -qnum.Q(1, 10))
        elif k in ('+', '='):
            s.zoom(qnum.Q(1, 2))
        elif k in ('-', '_'):
            s.zoom(2)
        elif k == '0':
            s.view = list(DEFAULT_VIEW)
        elif k == 'f':
            s.fit()
        elif k == 'd':
            s.deg = not s.deg
            s.build()
        elif k in ('1', '2', '3', '4'):
            i = int(k) - 1
            return ('push', Prompt(f'y{i + 1}', f'y{i + 1} = (blank to remove)', s.src[i], lambda t, i=i: s.set_fn(i, t)))
        elif k == 'r':
            return ('push', TextView('Roots and intersections', s.report()))
        else:
            return None
        s.save()

    def set_fn(s, i, t):
        s.src[i] = t.strip()[:MAXLEN]
        s.build()
        s.msg = s.errs[i]
        s.save()
        return None

    def report(s):
        x0, x1, y0, y1 = s.view
        span = y1 - y0
        out = [f'View x {x0:.6g}..{x1:.6g}, y {y0:.6g}..{y1:.6g}. Bisection on 400 samples; roots that only touch zero are missed.', '']
        live = [(i, f) for i, f in enumerate(s.fns) if f]
        for i, f in live:
            r = roots_in(f, x0, x1)
            out.append(f'y{i + 1}: roots at x = ' + (', '.join((f'{v:.8g}' for v in r)) if r else 'none in view'))
            j = jumps(f, x0, x1, span)
            if j:
                out.append(f'    possible discontinuity near x = ' + ', '.join((f'{v:.5g}' for v in j[:5])))
        for a in range(len(live)):
            for b in range(a + 1, len(live)):
                (i, f), (j, g) = (live[a], live[b])
                r = roots_in(_diff(f, g), x0, x1)
                out.append(f'y{i + 1} = y{j + 1} at ' + ('; '.join((f'({v:.8g}, {f(v):.8g})' for v in r)) if r else 'no crossing in view'))
        for i, e in enumerate(s.errs):
            if e:
                out.append(f'y{i + 1} error: {e}')
        return out

    def legend(s):
        return [f'y{i + 1}={t}' + (f' [{s.errs[i]}]' if s.errs[i] else '') for i, t in enumerate(s.src) if t]

    def render(s, w, h):
        x0, x1, y0, y1 = s.view
        cols, rows = (max(10, min(w - 10, 120)), max(5, h - 5))
        g = [[' '] * cols for _ in range(rows)]
        ar = round(qnum.qdiv(y1, y1 - y0) * (rows - 1)) if y0 <= 0 <= y1 else None
        ac = round(qnum.qdiv(-x0, x1 - x0) * (cols - 1)) if x0 <= 0 <= x1 else None
        for c in range(cols):
            if ar is not None:
                g[ar][c] = '-'
        for r in range(rows):
            if ac is not None:
                g[r][ac] = '+' if r == ar else '|'
        span = y1 - y0
        for i, f in enumerate(s.fns):
            if not f:
                continue
            prev = None
            for c in range(cols):
                y = f(x0 + qnum.qdiv((x1 - x0) * c, cols - 1))
                if y is None:
                    prev = None
                    continue
                r = max(-10 ** 6, min(10 ** 6, round(qnum.qdiv(y1 - y, span) * (rows - 1))))
                lo, hi = (r, r)
                if prev is not None and abs(y - prev[1]) <= span:
                    lo, hi = (min(r, prev[0]), max(r, prev[0]))
                for rr in range(max(0, lo), min(rows - 1, hi) + 1):
                    g[rr][c] = SYMS[i]
                prev = (r, y)
        out = ['  '.join((f'{SYMS[int(l[1]) - 1]} {l}' for l in s.legend()))[:w - 1]]
        for r in range(rows):
            lab = f'{y1:>8.3g}' if r == 0 else f'{y0:>8.3g}' if r == rows - 1 else ' ' * 8
            out.append(lab + ' ' + ''.join(g[r]))
        out.append(f"{'':9}x {x0:.4g} .. {x1:.4g}   {('deg' if s.deg else 'rad')}   {s.msg}")
        return out

    def canvas(s, w, h):
        from kos.sdk import Canvas
        c = Canvas().clear('#ffffff')
        x0, x1, y0, y1 = s.view
        top, ph, pw = (16, max(20, h - 32), max(40, w))
        span = y1 - y0
        c.rect(0, 0, w, 14, '#222222')
        c.text(3, 3, '  '.join(s.legend())[:120], '#ffffff', 1)
        if y0 <= 0 <= y1:
            ay = top + round(qnum.qdiv(y1, span) * ph)
            c.line(0, ay, pw, ay, '#999999')
        if x0 <= 0 <= x1:
            ax = round(qnum.qdiv(-x0, x1 - x0) * pw)
            c.line(ax, top, ax, top + ph, '#999999')
        c.text(3, top + ph + 4, f"x {x0:.4g}..{x1:.4g}   y {y0:.4g}..{y1:.4g}   {('deg' if s.deg else 'rad')}  {s.msg}"[:120], '#222222', 1)
        step = max(1, pw // 400)

        def py(y):
            return top + qnum.qdiv(y1 - y, span) * ph
        for i, f in enumerate(s.fns):
            if not f:
                continue
            prev = None
            for px in range(0, pw + 1, step):
                y = f(x0 + qnum.qdiv((x1 - x0) * px, pw))
                if y is None:
                    prev = None
                    continue
                if prev is not None and abs(y - prev[1]) <= span and (not (y > y1 and prev[1] > y1)) and (not (y < y0 and prev[1] < y0)):
                    ya = int(max(top - 2, min(top + ph + 2, py(prev[1]))))
                    yb = int(max(top - 2, min(top + ph + 2, py(y))))
                    c.line(prev[0], ya, px, yb, COLORS[i])
                prev = (px, y)
        return c
