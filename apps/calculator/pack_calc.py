from __future__ import annotations
import qnum
import math
import re
from ui import ListNav, Screen, Store, TextInput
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

def dec(f, sig=12):
    """A Fraction as a decimal string with at most sig significant digits."""
    if f.denominator == 1 and abs(f.numerator) < qnum.power(10, sig):
        return str(f.numerator)
    s = format(qnum.qdiv(qnum.Dec(f.numerator), qnum.Dec(f.denominator)), f'.{sig}g')
    return '0' if s in ('-0', '0E+0') else s

def fmt_float(v):
    if v == int(v) and abs(v) < qnum.Q(1000000000000000, 1):
        return str(int(v))
    return f'{v:.12g}'

def fmt_lines(v, mode='float', width=64):
    if mode == 'float':
        return [fmt_float(v)]
    if mode == 'exact':
        return [str(v)] + (['~ ' + dec(v)] if v.denominator != 1 else [])
    u = v & (1 << width) - 1
    bits = format(u, f'0{width}b')
    groups = [bits[i:i + 4] for i in range(0, width, 4)]
    out = [f'DEC {v}', f'HEX {u:0{width // 4}X}', f'OCT {u:o}']
    out += ['BIN ' + ' '.join(groups[i:i + 8]) for i in range(0, len(groups), 8)]
    return out

def to_frac(v):
    return v if isinstance(v, qnum.Q) else qnum.Q(v) if isinstance(v, int) else qnum.Q(repr(v))

def conv(fr, mode, width=64):
    if mode == 'float':
        try:
            return qnum.Q(fr)
        except OverflowError:
            return qnum.Q(0, 1)
    if mode == 'exact':
        return fr
    return wrap_int(int(fr), width)
MODES = ('sci', 'exact', 'prog')
MODEVAL = {'sci': 'float', 'exact': 'exact', 'prog': 'int'}
BASES = (10, 16, 8, 2)
BASENAME = {10: 'dec', 16: 'hex', 8: 'oct', 2: 'bin'}

class Calc(Screen):
    title = 'Calculator'
    help = 'Enter =   Tab mode   Ctrl-G deg/rad   Ctrl-W bits   Ctrl-B base   Up/Down history   ms m+ m- mc clear'

    def __init__(s, host):
        s.host, s.st = (host, Store(host))
        d = s.st.load('calc', {})
        d = d if isinstance(d, dict) else {}
        s.mode = d.get('mode') if d.get('mode') in MODES else 'sci'
        s.deg = d.get('deg') is True
        s.width = d.get('width') if d.get('width') in (8, 16, 32, 64) else 64
        s.base = d.get('base') if d.get('base') in BASES else 10
        h = d.get('hist')
        s.hist = [[str(a)[:MAXLEN], str(b)[:80]] for a, b in h[-50:] if isinstance(a, str) and isinstance(b, str)] if isinstance(h, list) and all((isinstance(x, list) and len(x) == 2 for x in h)) else []
        s.mem, s.ans = (qnum.Q(0), qnum.Q(0))
        for k in ('mem', 'ans'):
            try:
                v = d.get(k)
                if isinstance(v, str) and len(v) < 400:
                    setattr(s, k, qnum.Q(v))
            except (ValueError, ZeroDivisionError):
                pass
        s.inp, s.out, s.err, s.hpos = (TextInput(), [], '', None)

    def save(s):
        s.st.save('calc', {'mode': s.mode, 'deg': s.deg, 'width': s.width, 'base': s.base, 'hist': s.hist[-50:], 'mem': str(s.mem), 'ans': str(s.ans)})

    def variables(s):
        return {'ans': conv(s.ans, MODEVAL[s.mode], s.width), 'm': conv(s.mem, MODEVAL[s.mode], s.width)}

    def header(s):
        if s.mode == 'sci':
            return f"sci  {('deg' if s.deg else 'rad')}"
        if s.mode == 'exact':
            return 'exact (fractions)'
        return f'programmer  {s.width}-bit  input {BASENAME[s.base]}'

    def render(s, w, h):
        out = [f' {s.header()}   M={dec(s.mem)}', '']
        room = max(0, h - 8 - len(s.out))
        for a, b in s.hist[-room:] if room else []:
            out.append(f'  {a} = {b}'[:w - 1])
        out += ['', '  > ' + s.inp.render()[:w - 6]]
        out += ['    ' + l for l in s.out]
        if s.err:
            out.append('  error: ' + s.err)
        return out

    def key(s, k):
        s.err = ''
        if k == 'enter':
            s.run_line()
        elif k == 'tab':
            s.mode = MODES[(MODES.index(s.mode) + 1) % 3]
            s.out = []
            s.save()
        elif k == 'ctrl-g':
            s.deg = not s.deg
            s.save()
        elif k == 'ctrl-w':
            s.width = {8: 16, 16: 32, 32: 64, 64: 8}[s.width]
            s.save()
        elif k == 'ctrl-b':
            s.base = BASES[(BASES.index(s.base) + 1) % 4]
            s.save()
        elif k in ('up', 'down') and s.hist:
            s.hpos = (len(s.hist) if s.hpos is None else s.hpos) + (-1 if k == 'up' else 1)
            s.hpos = max(0, min(len(s.hist) - 1, s.hpos))
            s.inp = TextInput(s.hist[s.hpos][0])
        else:
            s.inp.key(k)
            s.inp.value = s.inp.value[:MAXLEN]
            s.inp.pos = min(s.inp.pos, len(s.inp.value))

    def run_line(s):
        src, s.hpos = (s.inp.value.strip(), None)
        if not src:
            return
        low = src.lower()
        if low in ('ms', 'm+', 'm-', 'mc', 'clear'):
            if low == 'ms':
                s.mem = s.ans
            elif low == 'm+':
                s.mem += s.ans
            elif low == 'm-':
                s.mem -= s.ans
            elif low == 'mc':
                s.mem = qnum.Q(0)
            else:
                s.hist = []
            s.inp, s.out = (TextInput(), [])
            s.save()
            return
        try:
            v = evaluate(src, MODEVAL[s.mode], s.deg, s.width, s.base, s.variables())
        except CalcError as e:
            s.err = str(e)
            return
        s.ans = to_frac(v)
        s.out = fmt_lines(v, MODEVAL[s.mode], s.width)
        s.hist.append([src, s.out[0].replace('DEC ', '')])
        del s.hist[:-50]
        s.inp = TextInput()
        s.save()
