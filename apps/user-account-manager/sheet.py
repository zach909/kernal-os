from __future__ import annotations
import qnum
import csv
import io
import re
import time
from typing import Any

class SheetError(Exception):

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code

def col_name(i: int) -> str:
    s = ''
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s

def col_index(name: str) -> int:
    n = 0
    for ch in name:
        n = n * 26 + ord(ch) - 64
    return n - 1
_REF = re.compile('^\\$?([A-Z]{1,3})\\$?(\\d{1,5})$')
_TOK = re.compile('\\s*(?:\n    (?P<num>\\d+\\.?\\d*(?:[eE][+-]?\\d+)?|\\.\\d+)|\n    (?P<str>"(?:[^"]|"")*")|\n    (?P<ref>\\$?[A-Z]{1,3}\\$?\\d{1,5}(?::\\$?[A-Z]{1,3}\\$?\\d{1,5})?)|\n    (?P<name>[A-Za-z_][A-Za-z0-9_.]*)|\n    (?P<op><=|>=|<>|[-+*/^&=<>(),%])\n)', re.X)

def tokenize(src: str) -> list:
    out, i = ([], 0)
    while i < len(src):
        m = _TOK.match(src, i)
        if not m or m.end() == i:
            if src[i:].strip() == '':
                break
            raise SheetError('#PARSE!')
        i = m.end()
        kind = m.lastgroup
        out.append((kind, m.group(kind)))
    return out

def to_num(v: Any) -> qnum.Q:
    if isinstance(v, bool):
        return qnum.Q(1, 1) if v else qnum.Q(0, 1)
    if isinstance(v, (int, qnum.Q)):
        return qnum.Q(v)
    if v is None or v == '':
        return qnum.Q(0, 1)
    try:
        return qnum.Q(v)
    except (TypeError, ValueError):
        raise SheetError('#VALUE!') from None

def to_str(v: Any) -> str:
    if v is None:
        return ''
    if isinstance(v, bool):
        return 'TRUE' if v else 'FALSE'
    if isinstance(v, qnum.Q) and v == int(v) and (abs(v) < qnum.Q(1000000000000000, 1)):
        return str(int(v))
    if isinstance(v, qnum.Q):
        return f'{v:.10g}'
    return str(v)

class Sheet:
    MAXR, MAXC = (500, 52)

    def __init__(self, cells: dict | None=None):
        self.cells: dict = dict(cells or {})
        self._cache: dict = {}
        self._busy: set = set()
        self.names: dict = {}

    def set(self, ref: str, raw: str) -> None:
        if raw == '':
            self.cells.pop(ref, None)
        else:
            self.cells[ref] = raw
        self._cache.clear()

    def raw(self, ref: str) -> str:
        return self.cells.get(ref, '')

    def extent(self) -> tuple[int, int]:
        r = c = 0
        for ref in self.cells:
            m = _REF.match(ref)
            c = max(c, col_index(m.group(1)) + 1)
            r = max(r, int(m.group(2)))
        return (r, c)

    def value(self, ref: str) -> Any:
        if ref in self._cache:
            return self._cache[ref]
        if ref in self._busy:
            raise SheetError('#CYCLE!')
        raw = self.cells.get(ref, '')
        self._busy.add(ref)
        try:
            if raw.startswith('='):
                try:
                    v = Parser(self, tokenize(raw[1:])).run()
                except SheetError as e:
                    v = e
            else:
                v = self._literal(raw)
        finally:
            self._busy.discard(ref)
        if isinstance(v, SheetError) and v.code == '#CYCLE!' and self._busy:
            raise v
        self._cache[ref] = v
        return v

    @staticmethod
    def _literal(raw: str) -> Any:
        if raw == '':
            return None
        try:
            return qnum.Q(raw) if not raw.lstrip('+-').isdigit() else int(raw)
        except ValueError:
            return raw

    def display(self, ref: str) -> str:
        try:
            v = self.value(ref)
        except SheetError as e:
            return e.code
        if isinstance(v, SheetError):
            return v.code
        return to_str(v)

    def to_csv(self) -> str:
        r, c = self.extent()
        out = io.StringIO()
        w = csv.writer(out, lineterminator='\n')
        for i in range(1, r + 1):
            w.writerow([self.display(f'{col_name(j)}{i}') for j in range(c)])
        return out.getvalue()

    @classmethod
    def from_csv(cls, text: str) -> 'Sheet':
        s = cls()
        for i, row in enumerate(csv.reader(io.StringIO(text)), 1):
            for j, v in enumerate(row[:cls.MAXC]):
                if v != '':
                    s.cells[f'{col_name(j)}{i}'] = v
        return s

class Parser:

    def __init__(self, sheet: Sheet, toks: list):
        self.sh, self.t, self.i = (sheet, toks, 0)

    def run(self):
        if not self.t:
            return None
        v = self.expr()
        if self.i != len(self.t):
            raise SheetError('#PARSE!')
        return v

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def eat(self, val=None):
        k, v = self.peek()
        if val is not None and v != val:
            raise SheetError('#PARSE!')
        self.i += 1
        return (k, v)

    def expr(self):
        return self.compare()

    def compare(self):
        a = self.concat()
        while self.peek()[1] in ('=', '<>', '<', '>', '<=', '>='):
            op = self.eat()[1]
            b = self.concat()
            try:
                x, y = (to_num(a), to_num(b)) if not (isinstance(a, str) or isinstance(b, str)) else (to_str(a).lower(), to_str(b).lower())
            except SheetError:
                x, y = (to_str(a), to_str(b))
            a = {'=': x == y, '<>': x != y, '<': x < y, '>': x > y, '<=': x <= y, '>=': x >= y}[op]
        return a

    def concat(self):
        a = self.add()
        while self.peek()[1] == '&':
            self.eat()
            a = to_str(a) + to_str(self.add())
        return a

    def add(self):
        a = self.mul()
        while self.peek()[1] in ('+', '-'):
            op = self.eat()[1]
            b = self.mul()
            a = to_num(a) + to_num(b) if op == '+' else to_num(a) - to_num(b)
        return a

    def mul(self):
        a = self.power()
        while self.peek()[1] in ('*', '/'):
            op = self.eat()[1]
            b = self.power()
            if op == '*':
                a = to_num(a) * to_num(b)
            else:
                d = to_num(b)
                if d == 0:
                    raise SheetError('#DIV/0!')
                a = qnum.qdiv(to_num(a), d)
        return a

    def power(self):
        a = self.unary()
        if self.peek()[1] == '^':
            self.eat()
            b = self.power()
            try:
                a = qnum.power(to_num(a), to_num(b))
            except (OverflowError, ZeroDivisionError):
                raise SheetError('#NUM!') from None
            if isinstance(a, qnum.C):
                raise SheetError('#NUM!')
        return a

    def unary(self):
        if self.peek()[1] == '-':
            self.eat()
            return -to_num(self.unary())
        if self.peek()[1] == '+':
            self.eat()
            return to_num(self.unary())
        v = self.atom()
        while self.peek()[1] == '%':
            self.eat()
            v = qnum.qdiv(to_num(v), 100)
        return v

    def atom(self):
        k, v = self.eat()
        if k == 'num':
            return qnum.Q(v) if '.' in v or 'e' in v.lower() else int(v)
        if k == 'str':
            return v[1:-1].replace('""', '"')
        if k == 'ref':
            if ':' in v:
                return self.range(v)
            return self.sh.value(v.replace('$', ''))
        if k == 'op' and v == '(':
            r = self.expr()
            self.eat(')')
            return r
        if k == 'name':
            name = v.upper()
            if self.peek()[1] == '(':
                self.eat('(')
                args = []
                if self.peek()[1] != ')':
                    args.append(self.expr())
                    while self.peek()[1] == ',':
                        self.eat()
                        args.append(self.expr())
                self.eat(')')
                return call(name, args)
            if name in ('TRUE', 'FALSE'):
                return name == 'TRUE'
            if v in self.sh.names:
                return self.sh.names[v]
            raise SheetError('#NAME?')
        raise SheetError('#PARSE!')

    def range(self, text: str) -> list:
        a, b = text.replace('$', '').split(':')
        ma, mb = (_REF.match(a), _REF.match(b))
        c1, c2 = sorted((col_index(ma.group(1)), col_index(mb.group(1))))
        r1, r2 = sorted((int(ma.group(2)), int(mb.group(2))))
        if (r2 - r1 + 1) * (c2 - c1 + 1) > 20000:
            raise SheetError('#REF!')
        vals = []
        for r in range(r1, r2 + 1):
            for c in range(c1, c2 + 1):
                v = self.sh.value(f'{col_name(c)}{r}')
                if isinstance(v, SheetError):
                    raise v
                vals.append(v)
        return vals

def _flat(args):
    for a in args:
        if isinstance(a, list):
            yield from a
        else:
            yield a

def _nums(args):
    out = []
    for a in args:
        if isinstance(a, list):
            out += [qnum.Q(x) for x in a if isinstance(x, (int, qnum.Q)) and (not isinstance(x, bool))]
        else:
            out.append(to_num(a))
    return out

def call(name: str, a: list):
    n = _nums
    if name == 'SUM':
        return sum(n(a))
    if name == 'AVERAGE':
        v = n(a)
        if not v:
            raise SheetError('#DIV/0!')
        return qnum.qdiv(sum(v), len(v))
    if name == 'MIN':
        return min(n(a) or [0])
    if name == 'MAX':
        return max(n(a) or [0])
    if name == 'COUNT':
        return len(n([x for x in _flat(a) if isinstance(x, (int, qnum.Q))]))
    if name == 'COUNTA':
        return sum((1 for x in _flat(a) if x not in (None, '')))
    if name == 'PRODUCT':
        p = qnum.Q(1, 1)
        for x in n(a):
            p *= x
        return p
    if name == 'MEDIAN':
        v = sorted(n(a))
        if not v:
            raise SheetError('#NUM!')
        m = len(v) // 2
        return v[m] if len(v) % 2 else qnum.qdiv(v[m - 1] + v[m], 2)
    if name == 'STDEV':
        v = n(a)
        if len(v) < 2:
            raise SheetError('#DIV/0!')
        mu = qnum.qdiv(sum(v), len(v))
        return qnum.sqrt(qnum.qdiv(sum(((x - mu) ** 2 for x in v)), len(v) - 1))
    if name == 'IF':
        if len(a) < 2:
            raise SheetError('#PARSE!')
        cond = a[0]
        truthy = bool(to_num(cond)) if not isinstance(cond, str) else cond.upper() == 'TRUE'
        return a[1] if truthy else a[2] if len(a) > 2 else False
    if name == 'AND':
        return all((bool(to_num(x)) for x in _flat(a)))
    if name == 'OR':
        return any((bool(to_num(x)) for x in _flat(a)))
    if name == 'NOT':
        return not bool(to_num(a[0]))
    if name == 'ROUND':
        d = int(to_num(a[1])) if len(a) > 1 else 0
        x, f = (to_num(a[0]), qnum.power(10, d))
        return qnum.qdiv(qnum.floor(abs(x) * f + qnum.Q(1, 2)), f) * (1 if x >= 0 else -1)
    if name == 'ABS':
        return abs(to_num(a[0]))
    if name == 'SQRT':
        x = to_num(a[0])
        if x < 0:
            raise SheetError('#NUM!')
        return qnum.sqrt(x)
    if name == 'POWER':
        return qnum.power(to_num(a[0]), to_num(a[1]))
    if name == 'MOD':
        if to_num(a[1]) == 0:
            raise SheetError('#DIV/0!')
        return to_num(a[0]) % to_num(a[1])
    if name in ('INT', 'FLOOR'):
        return qnum.floor(to_num(a[0]))
    if name == 'CEILING':
        return qnum.ceil(to_num(a[0]))
    if name == 'LEN':
        return len(to_str(a[0]))
    if name == 'UPPER':
        return to_str(a[0]).upper()
    if name == 'LOWER':
        return to_str(a[0]).lower()
    if name == 'TRIM':
        return ' '.join(to_str(a[0]).split())
    if name in ('CONCAT', 'CONCATENATE'):
        return ''.join((to_str(x) for x in _flat(a)))
    if name == 'LEFT':
        return to_str(a[0])[:int(to_num(a[1])) if len(a) > 1 else 1]
    if name == 'RIGHT':
        k = int(to_num(a[1])) if len(a) > 1 else 1
        return to_str(a[0])[-k:] if k else ''
    if name == 'TODAY':
        return time.strftime('%Y-%m-%d')
    if name == 'CONTAINS':
        return to_str(a[1]).strip().lower() in [x.strip().lower() for x in to_str(a[0]).replace(';', ',').split(',')] or to_str(a[1]).lower() in to_str(a[0]).lower()
    if name in ('DATEADD', 'DAYS'):
        import datetime as _dt
        try:
            d0 = _dt.date.fromisoformat(to_str(a[0]))
            if name == 'DATEADD':
                return (d0 + _dt.timedelta(days=int(to_num(a[1])))).isoformat()
            return (_dt.date.fromisoformat(to_str(a[1])) - d0).days
        except (ValueError, IndexError):
            raise SheetError('#VALUE!') from None
    if name == 'SUMIF':
        rng, crit = (a[0], a[1])
        tot = a[2] if len(a) > 2 else rng
        tot = tot if isinstance(tot, list) else [tot]
        rng = rng if isinstance(rng, list) else [rng]
        s = qnum.Q(0, 1)
        for x, t in zip(rng, tot):
            if _match(x, crit) and isinstance(t, (int, qnum.Q)):
                s += t
        return s
    if name == 'COUNTIF':
        rng = a[0] if isinstance(a[0], list) else [a[0]]
        return sum((1 for x in rng if _match(x, a[1])))
    raise SheetError('#NAME?')

def _match(x, crit) -> bool:
    c = to_str(crit)
    m = re.match('^(<=|>=|<>|<|>|=)(.*)$', c)
    if m:
        op, rhs = m.groups()
        try:
            l, r = (to_num(x), qnum.Q(rhs))
        except (SheetError, ValueError):
            l, r = (to_str(x).lower(), rhs.lower())
        return {'<': l < r, '>': l > r, '<=': l <= r, '>=': l >= r, '<>': l != r, '=': l == r}[op]
    try:
        return to_num(x) == qnum.Q(c)
    except (SheetError, ValueError):
        return to_str(x).lower() == c.lower()
