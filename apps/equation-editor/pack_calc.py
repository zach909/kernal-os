from __future__ import annotations
import qnum
import html
import re
import unicodedata
from ui import ListNav, Screen, Store, TextInput
MAXDEPTH = 40
GREEK = 'alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi pi rho sigma tau upsilon phi chi psi omega Gamma Delta Theta Lambda Xi Pi Sigma Phi Psi Omega'.split()
UNI = {g: unicodedata.lookup(f"GREEK {('CAPITAL' if g[0].isupper() else 'SMALL')} LETTER {g.upper().replace('LAMBDA', 'LAMDA')}") for g in GREEK}
UNI.update({'inf': '∞', 'infinity': '∞', 'partial': '∂'})
TEXN = {**{g: '\\' + g for g in GREEK}, 'inf': '\\infty', 'infinity': '\\infty', 'partial': '\\partial'}
FNAMES = {'sin', 'cos', 'tan', 'cot', 'sec', 'csc', 'arcsin', 'arccos', 'arctan', 'sinh', 'cosh', 'tanh', 'ln', 'log', 'exp', 'min', 'max', 'det', 'lim'}
OPTEX = {'*': '\\cdot ', '+-': '\\pm ', '<=': '\\le ', '>=': '\\ge ', '!=': '\\ne ', '->': '\\to ', '==': '='}
OPUNI = {'*': '⋅', '+-': '±', '<=': '≤', '>=': '≥', '!=': '≠', '->': '→', '==': '=', '-': '−'}
EQMAX = 300
_EQ = re.compile('\\s*(?:(\\d+\\.?\\d*|\\.\\d+)|([A-Za-z]+)|(<=|>=|!=|==|->|\\+-|[-+*/^_(),=<>!]))')

class EqError(Exception):
    pass

def eq_lex(src):
    if not isinstance(src, str) or len(src) > EQMAX:
        raise EqError(f'too long (max {EQMAX} characters)')
    out, i = ([], 0)
    while src[i:].strip():
        m = _EQ.match(src, i)
        if not m:
            raise EqError(f'unsupported character {src[i:].lstrip()[0]!r}')
        out.append(('n', m.group(1)) if m.group(1) else ('i', m.group(2)) if m.group(2) else ('o', m.group(3)))
        i = m.end()
    return out

class _EP:

    def __init__(s, t):
        s.t, s.i, s.d = (t, 0, 0)

    def peek(s):
        return s.t[s.i] if s.i < len(s.t) else ('e', '')

    def op(s, *o):
        k, v = s.peek()
        if k == 'o' and v in o:
            s.i += 1
            return v

    def deeper(s):
        s.d += 1
        if s.d > MAXDEPTH:
            raise EqError('nested too deeply')

    def rel(s):
        a = s.add()
        while True:
            o = s.op('=', '<', '>', '<=', '>=', '!=', '==', '->')
            if not o:
                return a
            a = ('bin', o, a, s.add())

    def add(s):
        a = s.mul()
        while True:
            o = s.op('+', '-', '+-')
            if not o:
                return a
            a = ('bin', o, a, s.mul())

    def mul(s):
        a = s.unary()
        while True:
            if s.op('/'):
                a = ('frac', a, s.unary())
            elif s.op('*'):
                a = ('bin', '*', a, s.unary())
            elif s.peek()[0] == 'i' or s.peek() == ('o', '('):
                a = ('juxt', a, s.unary())
            else:
                return a

    def unary(s):
        s.deeper()
        try:
            if s.op('-'):
                return ('neg', s.unary())
            s.op('+')
            return s.postfix()
        finally:
            s.d -= 1

    def postfix(s):
        a = s.atom()
        while s.op('!'):
            a = ('fact', a)
        sub = sup = None
        if s.op('_'):
            sub = s.atom()
        if s.op('^'):
            sup = s.unary()
        return ('subsup', a, sub, sup) if sub and sup else ('sub', a, sub) if sub else ('pow', a, sup) if sup else a

    def args(s):
        out = []
        if s.op(')'):
            return out
        while True:
            s.deeper()
            out.append(s.rel())
            s.d -= 1
            if s.op(')'):
                return out
            if not s.op(',') or len(out) >= 6:
                raise EqError('expected , or )')

    def atom(s):
        k, v = s.peek()
        if k == 'n':
            s.i += 1
            return ('num', v)
        if k == 'i':
            s.i += 1
            if s.op('('):
                return s.call(v, s.args())
            return ('sym', v) if v in UNI else ('id', v)
        if (k, v) == ('o', '('):
            s.i += 1
            s.deeper()
            a = s.rel()
            s.d -= 1
            if not s.op(')'):
                raise EqError('missing )')
            return ('paren', a)
        raise EqError('expected a value' if k == 'e' else f'unexpected {v}')

    def call(s, name, a):
        n = len(a)

        def need(*c):
            if n not in c:
                raise EqError(f"{name} takes {' or '.join(map(str, c))} argument(s)")
        if name == 'sqrt':
            need(1)
            return ('sqrt', a[0])
        if name == 'root':
            need(2)
            return ('root', a[0], a[1])
        if name == 'abs':
            need(1)
            return ('abs', a[0])
        if name == 'frac':
            need(2)
            return ('frac', a[0], a[1])
        if name in ('sum', 'prod'):
            need(3)
            return ('big', name, a[0], a[1], a[2])
        if name == 'int':
            need(2, 4)
            return ('int', None, None, a[0], a[1]) if n == 2 else ('int', a[0], a[1], a[2], a[3])
        if name == 'lim':
            need(2)
            return ('lim', a[0], a[1])
        return ('call', name, a)

def eq_parse(src):
    t = eq_lex(src)
    if not t:
        raise EqError('type an expression, e.g. sum(i=1,n,i^2) = n(n+1)/2')
    p = _EP(t)
    ast = p.rel()
    if p.i != len(t):
        raise EqError(f'unexpected {t[p.i][1]}')
    return ast

def _strip(n):
    return n[1] if n[0] == 'paren' else n

def _tname(n):
    return n if len(n) == 1 else '\\' + n if n in FNAMES else '\\mathrm{' + n + '}'

def tex(n):
    k = n[0]
    if k == 'num':
        return n[1]
    if k == 'id':
        return n[1] if len(n[1]) == 1 else '\\mathrm{' + n[1] + '}'
    if k == 'sym':
        return TEXN[n[1]]
    if k == 'neg':
        return '-' + tex(n[1])
    if k == 'bin':
        return f'{tex(n[2])} {OPTEX.get(n[1], n[1])} {tex(n[3])}'
    if k == 'juxt':
        return tex(n[1]) + ' ' + tex(n[2])
    if k == 'frac':
        return '\\frac{' + tex(_strip(n[1])) + '}{' + tex(_strip(n[2])) + '}'
    if k == 'pow':
        return tex(n[1]) + '^{' + tex(_strip(n[2])) + '}'
    if k == 'sub':
        return tex(n[1]) + '_{' + tex(_strip(n[2])) + '}'
    if k == 'subsup':
        return tex(n[1]) + '_{' + tex(_strip(n[2])) + '}^{' + tex(_strip(n[3])) + '}'
    if k == 'sqrt':
        return '\\sqrt{' + tex(_strip(n[1])) + '}'
    if k == 'root':
        return '\\sqrt[' + tex(_strip(n[1])) + ']{' + tex(_strip(n[2])) + '}'
    if k == 'abs':
        return '\\left|' + tex(_strip(n[1])) + '\\right|'
    if k == 'paren':
        return '\\left(' + tex(n[1]) + '\\right)'
    if k == 'fact':
        return tex(n[1]) + '!'
    if k == 'call':
        return _tname(n[1]) + '\\left(' + ', '.join((tex(x) for x in n[2])) + '\\right)'
    if k == 'big':
        return ('\\sum' if n[1] == 'sum' else '\\prod') + '_{' + tex(n[2]) + '}^{' + tex(n[3]) + '} ' + tex(n[4])
    if k == 'int':
        lim = '' if n[1] is None else '_{' + tex(n[1]) + '}^{' + tex(n[2]) + '}'
        return '\\int' + lim + ' ' + tex(n[3]) + ' \\, d' + tex(n[4])
    return '\\lim_{' + tex(n[1]) + '} ' + tex(n[2])

def _mi(name):
    if name in UNI:
        return f'<mi>{UNI[name]}</mi>'
    return f'<mi>{name}</mi>' if len(name) == 1 else f'<mi mathvariant="normal">{name}</mi>'

def mml(n):
    k = n[0]
    g = lambda x: mml(_strip(x))
    if k == 'num':
        return f'<mn>{n[1]}</mn>'
    if k == 'id':
        return _mi(n[1])
    if k == 'sym':
        return _mi(n[1])
    if k == 'neg':
        return f'<mrow><mo>−</mo>{mml(n[1])}</mrow>'
    if k == 'bin':
        return f'<mrow>{mml(n[2])}<mo>{html.escape(OPUNI.get(n[1], n[1]))}</mo>{mml(n[3])}</mrow>'
    if k == 'juxt':
        return f'<mrow>{mml(n[1])}<mo>&#x2062;</mo>{mml(n[2])}</mrow>'
    if k == 'frac':
        return f'<mfrac>{g(n[1])}{g(n[2])}</mfrac>'
    if k == 'pow':
        return f'<msup>{mml(n[1])}{g(n[2])}</msup>'
    if k == 'sub':
        return f'<msub>{mml(n[1])}{g(n[2])}</msub>'
    if k == 'subsup':
        return f'<msubsup>{mml(n[1])}{g(n[2])}{g(n[3])}</msubsup>'
    if k == 'sqrt':
        return f'<msqrt>{g(n[1])}</msqrt>'
    if k == 'root':
        return f'<mroot>{g(n[2])}{g(n[1])}</mroot>'
    if k == 'abs':
        return f'<mrow><mo>|</mo>{g(n[1])}<mo>|</mo></mrow>'
    if k == 'paren':
        return f'<mrow><mo>(</mo>{mml(n[1])}<mo>)</mo></mrow>'
    if k == 'fact':
        return f'<mrow>{mml(n[1])}<mo>!</mo></mrow>'
    if k == 'call':
        inner = '<mo>,</mo>'.join((mml(x) for x in n[2]))
        return f'<mrow>{_mi(n[1])}<mo>&#x2061;</mo><mrow><mo>(</mo>{inner}<mo>)</mo></mrow></mrow>'
    if k == 'big':
        sym = '∑' if n[1] == 'sum' else '∏'
        return f'<mrow><munderover><mo>{sym}</mo>{mml(n[2])}{mml(n[3])}</munderover>{mml(n[4])}</mrow>'
    if k == 'int':
        head = '<mo>∫</mo>' if n[1] is None else f'<msubsup><mo>∫</mo>{mml(n[1])}{mml(n[2])}</msubsup>'
        return f'<mrow>{head}{mml(n[3])}<mo>d</mo>{mml(n[4])}</mrow>'
    return f'<mrow><munder><mo>lim</mo>{mml(n[1])}</munder>{mml(n[2])}</mrow>'

def mathml(ast):
    return f'<math xmlns="http://www.w3.org/1998/Math/MathML" display="block">{mml(ast)}</math>'

def _w(b):
    return max((len(l) for l in b[0]))

def _tb(t):
    return ([t], 0)

def _hcat(*bs):
    up = max((b[1] for b in bs))
    down = max((len(b[0]) - b[1] for b in bs))
    rows = []
    for r in range(up + down):
        row = ''
        for lines, base in bs:
            i = r - (up - base)
            row += (lines[i] if 0 <= i < len(lines) else '').ljust(max((len(l) for l in lines)))
        rows.append(row)
    return (rows, up)

def _center(lines, w):
    return [l.center(w) for l in lines]

def _stack(parts, base_idx):
    w = max((_w(p) for p in parts))
    lines, base = ([], 0)
    for i, p in enumerate(parts):
        if i == base_idx:
            base = len(lines) + p[1]
        lines += _center(p[0], w)
    return (lines, base)

def _side(l1, l2):
    w = max((len(l) for l in l1))
    return [a.ljust(w) + b for a, b in zip(l1, l2)]

def _brackets(b, lt, rt, mids):
    lines, base = b
    if len(lines) == 1:
        return _hcat(_tb(lt), b, _tb(rt))
    n = len(lines)
    L = [mids[0]] + [mids[1]] * (n - 2) + [mids[2]]
    R = [mids[3]] + [mids[4]] * (n - 2) + [mids[5]]
    return _hcat((L, base), b, (R, base))

def tb2(n):
    k = n[0]
    if k == 'num':
        return _tb(n[1])
    if k == 'id':
        return _tb(n[1])
    if k == 'sym':
        return _tb(UNI[n[1]])
    if k == 'neg':
        return _hcat(_tb('-'), tb2(n[1]))
    if k == 'bin':
        return _hcat(tb2(n[2]), _tb(' ' + OPUNI.get(n[1], n[1]) + ' ' if n[1] != '*' else ' ⋅ '), tb2(n[3]))
    if k == 'juxt':
        return _hcat(tb2(n[1]), tb2(n[2]))
    if k == 'frac':
        a, b = (tb2(_strip(n[1])), tb2(_strip(n[2])))
        w = max(_w(a), _w(b)) + 2
        return (_center(a[0], w) + ['─' * w] + _center(b[0], w), len(a[0]))
    if k == 'pow':
        b, e = (tb2(n[1]), tb2(_strip(n[2])))
        return (_side([''] * len(e[0]) + b[0], e[0] + [''] * len(b[0])), len(e[0]) + b[1])
    if k == 'sub':
        b, e = (tb2(n[1]), tb2(_strip(n[2])))
        return (_side(b[0] + [''] * len(e[0]), [''] * len(b[0]) + e[0]), b[1])
    if k == 'subsup':
        b, s_, e = (tb2(n[1]), tb2(_strip(n[2])), tb2(_strip(n[3])))
        return (_side([''] * len(e[0]) + b[0] + [''] * len(s_[0]), e[0] + [''] * len(b[0]) + s_[0]), len(e[0]) + b[1])
    if k in ('sqrt', 'root'):
        i = tb2(_strip(n[1] if k == 'sqrt' else n[2]))
        lines = [' ' + '_' * _w(i)] + [('√' if r == i[1] else '│') + l for r, l in enumerate(i[0])]
        box = (lines, i[1] + 1)
        if k == 'root':
            idx = tb2(_strip(n[1]))
            box = _hcat((idx[0] + [''] * (len(lines) - len(idx[0])), 0), box) if len(idx[0]) <= len(lines) else box
        return box
    if k == 'abs':
        return _brackets(tb2(_strip(n[1])), '|', '|', '│' * 6)
    if k == 'paren':
        return _brackets(tb2(n[1]), '(', ')', '⎛⎜⎝⎞⎟⎠')
    if k == 'fact':
        return _hcat(tb2(n[1]), _tb('!'))
    if k == 'call':
        parts = [_tb(n[1] + '(')]
        for i, x in enumerate(n[2]):
            parts += ([_tb(', ')] if i else []) + [tb2(x)]
        return _hcat(*parts, _tb(')'))
    if k == 'big':
        st = _stack([tb2(n[3]), _tb('Σ' if n[1] == 'sum' else 'Π'), tb2(n[2])], 1)
        return _hcat(st, _tb(' '), tb2(n[4]))
    if k == 'int':
        if n[1] is None:
            return _hcat(_tb('∫ '), tb2(n[3]), _tb(' d'), tb2(n[4]))
        st = _stack([tb2(n[2]), _tb('∫'), tb2(n[1])], 1)
        return _hcat(st, _tb(' '), tb2(n[3]), _tb(' d'), tb2(n[4]))
    return _hcat(_stack([_tb('lim'), tb2(n[1])], 0), _tb(' '), tb2(n[2]))

def text2d(ast):
    return [l.rstrip() for l in tb2(ast)[0]]

class Equation(Screen):
    title = 'Equation Editor'
    VIEWS = ('2-D text', 'LaTeX', 'MathML')
    help = 'type plain math   Tab view   Ctrl-S save to vault   Up/Down history   Ctrl-U clear'
    EXAMPLE = 'sum(i=1,n,i^2) = n(n+1)(2n+1)/6'

    def __init__(s, host):
        s.host, s.st = (host, Store(host))
        h = s.st.load('equation', {})
        s.hist = [x[:EQMAX] for x in h.get('hist', [])[-30:] if isinstance(x, str)] if isinstance(h, dict) and isinstance(h.get('hist'), list) else []
        s.inp, s.view, s.msg, s.hpos = (TextInput(s.hist[-1] if s.hist else s.EXAMPLE), 0, '', None)

    def outputs(s):
        ast = eq_parse(s.inp.value)
        return (text2d(ast), tex(ast), mathml(ast))

    def render(s, w, h):
        out = ['', '  > ' + s.inp.render()[:w - 6], f'  view: {s.VIEWS[s.view]}   {s.msg}', '']
        try:
            o = s.outputs()
        except EqError as e:
            return out + ['  error: ' + str(e), '  names: sqrt root abs frac sum prod int lim, greek names (alpha, Omega), inf, x_1, x^2, a/b, <= >= != ->']
        body = o[0] if s.view == 0 else [o[s.view]]
        out += ['  ' + l for l in body]
        if s.view:
            out += ['', '  (long lines are cut on screen; Ctrl-S saves the full text)']
        return [l[:w - 1] for l in out] if s.view else out

    def key(s, k):
        s.msg = ''
        if k == 'tab':
            s.view = (s.view + 1) % 3
        elif k in ('up', 'down') and s.hist:
            s.hpos = (len(s.hist) if s.hpos is None else s.hpos) + (-1 if k == 'up' else 1)
            s.hpos = max(0, min(len(s.hist) - 1, s.hpos))
            s.inp = TextInput(s.hist[s.hpos])
        elif k == 'ctrl-s':
            try:
                o = s.outputs()
            except EqError as e:
                s.msg = 'cannot save: ' + str(e)
                return
            ok = s.host.put('export-equation.tex', '$$' + o[1] + '$$\n') and s.host.put('export-equation.mathml', o[2] + '\n')
            s.hist = (s.hist + [s.inp.value])[-30:]
            ok = ok and s.st.save('equation', {'hist': s.hist})
            s.msg = 'saved export-equation.tex and .mathml to the vault' if ok else 'not saved: ' + (s.host.error or 'storage refused')
        else:
            s.inp.key(k)
            s.inp.value = s.inp.value[:EQMAX]
            s.inp.pos = min(s.inp.pos, len(s.inp.value))
