"""Exact numbers for an app: whole numbers and ratios of whole numbers, never a decimal.

Every app that does arithmetic beyond whole numbers carries its own copy of this file (the proof gate
forbids floats, ``/``, ``Fraction`` and most of ``math`` inside an app). ``suite/split.py`` rewrites an
app's maths to call it: ``a / b`` becomes ``qdiv(a, b)``, ``0.25`` becomes ``Q(1, 4)``, ``math.sin``
becomes ``qnum.sin``.

A result that is a whole number is a plain ``int``; any other is a ``Q`` (numerator, denominator in lowest
terms). ``str(Q(7, 2))`` is ``7/2``. A format spec that asks for a precision (``{x:.2f}``) prints that many
digits as *text*, the same as an ``int`` does; no float is ever made.

Functions that have no exact answer (sin, cos, log, exp, sqrt of a non-square) return the ratio nearest to
the true value at 20 decimal places (``RES``), computed with big whole numbers. They are approximations of
irrational numbers, never claimed exact. A float handed in by the standard library is converted exactly
(``as_integer_ratio``), so nothing is lost on the way in.
"""

from __future__ import annotations

import json
import math
import re
import time

RES = 10 ** 20                # approximate results are rounded to a multiple of 1/RES
_S = 10 ** 60                  # fixed point used inside the series
_PI = 314159265358979323846264338327950288419716939937510582097494459230781640628620899
_E = 271828182845904523536028747135266249775724709369995957496696762772407663035354759
_P80 = 10 ** 80
PI_FIX = _PI * _S // _P80
E_FIX = _E * _S // _P80
CAP = 10 ** 40                 # a ratio whose denominator would pass this is rounded to the nearest 1/CAP
INF = 10 ** 400                # stands in for math.inf: larger than any number an app makes

_NUM = re.compile(r"^\s*([+-]?)(\d+(?:_\d+)*)?(?:\.(\d*))?(?:[eE]([+-]?\d+))?\s*$")
_FRAC = re.compile(r"^\s*([+-]?\d+)\s*/\s*(\d+)\s*$")


def _norm(n: int, d: int):
    if d == 0:
        raise ZeroDivisionError("division by zero")
    if d < 0:
        n, d = -n, -d
    g = math.gcd(n, d)
    if g > 1:
        n, d = n // g, d // g
    if d > CAP:                                  # iterative maths (filters, training loops) must not grow forever
        n, d = _round_half_up(n * CAP, d), CAP
        g = math.gcd(n, d)
        n, d = n // g, d // g
    if d == 1:
        return n
    q = object.__new__(Q)
    q.n, q.d = n, d
    return q


def _pair(x):
    """(numerator, denominator) of an int, bool, Q, or a float from the standard library; else None."""
    t = type(x)
    if t is int or t is bool:
        return int(x), 1
    if t is Q:
        return x.n, x.d
    if hasattr(x, "as_integer_ratio") and not isinstance(x, str):
        try:
            n, d = x.as_integer_ratio()
        except (OverflowError, ValueError):
            return None
        return n, d
    return None


Dec = None                     # the money type, defined below
C = None                       # the complex type, defined below


def _qp(o):
    """_pair for a Q's operators: a Dec is left to Dec, so a money sum stays money."""
    return None if type(o) is Dec else _pair(o)


def _parse(text: str):
    low = text.strip().lower()
    if low in ("inf", "+inf", "infinity", "+infinity"):
        return INF
    if low in ("-inf", "-infinity"):
        return -INF
    m = _FRAC.match(text)
    if m:
        return _norm(int(m.group(1)), int(m.group(2)))
    m = _NUM.match(text)
    if not m or not (m.group(2) or m.group(3)):
        raise ValueError(f"not a number: {text!r}")
    sign, whole, frac, exp = m.group(1), m.group(2) or "0", m.group(3) or "", m.group(4)
    n = int((whole + frac).replace("_", "") or "0")
    d = 10 ** len(frac)
    if exp:
        e = int(exp)
        if abs(e) > 400:
            raise ValueError("exponent too large")
        if e >= 0:
            n *= 10 ** e
        else:
            d *= 10 ** (-e)
    return _norm(-n if sign == "-" else n, d)


class Q:
    """A ratio of whole numbers in lowest terms that is not itself whole. ``Q(a, b)`` returns an int when b divides a."""

    __slots__ = ("n", "d")

    def __new__(cls, n=0, d=1):
        if isinstance(n, str):
            if d != 1:
                raise TypeError("Q(text) takes no denominator")
            return _parse(n)
        a, b = _pair(n), _pair(d)
        if a is None or b is None:
            raise TypeError("Q needs numbers")
        return _norm(a[0] * b[1], a[1] * b[0])

    numerator = property(lambda s: s.n)
    denominator = property(lambda s: s.d)

    def __repr__(self):
        return f"Q({self.n}, {self.d})"

    def __str__(self):
        return f"{self.n}/{self.d}"

    def __hash__(self):
        return hash((self.n, self.d))

    def __bool__(self):
        return True

    def __neg__(self):
        return _norm(-self.n, self.d)

    def __pos__(self):
        return self

    def __abs__(self):
        return _norm(abs(self.n), self.d)

    def __int__(self):
        return abs(self.n) // self.d * (1 if self.n > 0 else -1)

    __trunc__ = __int__

    def __floor__(self):
        return self.n // self.d

    def __ceil__(self):
        return -(-self.n // self.d)

    def __round__(self, ndigits=None):
        if ndigits is None:
            return _round_half_even(self.n, self.d)
        k = 10 ** abs(ndigits)
        if ndigits >= 0:
            return _norm(_round_half_even(self.n * k, self.d), k)
        return _round_half_even(self.n, self.d * k) * k

    def is_integer(self):
        return False

    def as_integer_ratio(self):
        return self.n, self.d

    def limit_denominator(self, max_denominator=10 ** 6):
        if self.d <= max_denominator:
            return self
        p0, q0, p1, q1 = 0, 1, 1, 0
        n, d = self.n, self.d
        while True:
            a = n // d
            q2 = q0 + a * q1
            if q2 > max_denominator:
                break
            p0, q0, p1, q1 = p1, q1, p0 + a * p1, q2
            n, d = d, n - a * d
        k = (max_denominator - q0) // q1
        b1 = _norm(p0 + k * p1, q0 + k * q1)
        b2 = _norm(p1, q1)
        return b2 if abs(b2 - self) <= abs(b1 - self) else b1

    def __format__(self, spec):
        return _format(self, spec)

    # arithmetic: every operator accepts an int or a Q; anything else is somebody else's problem
    def __add__(self, o):
        p = _qp(o)
        return NotImplemented if p is None else _norm(self.n * p[1] + p[0] * self.d, self.d * p[1])

    __radd__ = __add__

    def __sub__(self, o):
        p = _qp(o)
        return NotImplemented if p is None else _norm(self.n * p[1] - p[0] * self.d, self.d * p[1])

    def __rsub__(self, o):
        p = _qp(o)
        return NotImplemented if p is None else _norm(p[0] * self.d - self.n * p[1], self.d * p[1])

    def __mul__(self, o):
        p = _qp(o)
        return NotImplemented if p is None else _norm(self.n * p[0], self.d * p[1])

    __rmul__ = __mul__

    def __truediv__(self, o):
        p = _qp(o)
        return NotImplemented if p is None else _norm(self.n * p[1], self.d * p[0])

    div = __truediv__     # exact division by name: the proof gate refuses calling a dunder

    def __rtruediv__(self, o):
        p = _qp(o)
        return NotImplemented if p is None else _norm(p[0] * self.d, p[1] * self.n)

    def __floordiv__(self, o):
        p = _qp(o)
        return NotImplemented if p is None else (self.n * p[1]) // (self.d * p[0])

    def __rfloordiv__(self, o):
        p = _qp(o)
        return NotImplemented if p is None else (p[0] * self.d) // (p[1] * self.n)

    def __mod__(self, o):
        p = _qp(o)
        if p is None:
            return NotImplemented
        return self - ((self.n * p[1]) // (self.d * p[0])) * _norm(p[0], p[1])

    def __rmod__(self, o):
        p = _qp(o)
        if p is None:
            return NotImplemented
        return _norm(p[0], p[1]) - ((p[0] * self.d) // (p[1] * self.n)) * self

    def __divmod__(self, o):
        p = _qp(o)
        if p is None:
            return NotImplemented
        q = (self.n * p[1]) // (self.d * p[0])
        return q, self - q * _norm(p[0], p[1])

    def __rdivmod__(self, o):
        p = _qp(o)
        if p is None:
            return NotImplemented
        a = _norm(p[0], p[1])
        q = (p[0] * self.d) // (p[1] * self.n)
        return q, a - q * self

    def __pow__(self, o):
        return power(self, o)

    def __rpow__(self, o):
        return power(o, self)

    def _cmp(self, o):
        p = _qp(o)
        if p is None:
            return None
        a, b = self.n * p[1], p[0] * self.d
        return (a > b) - (a < b)

    def __eq__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c == 0

    def __lt__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c < 0

    def __le__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c <= 0

    def __gt__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c > 0

    def __ge__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c >= 0


def _round_half_even(n: int, d: int) -> int:
    q, r = divmod(n, d)
    twice = 2 * r
    if twice > d or (twice == d and q % 2 == 1):
        q += 1
    return q


def _round_half_up(n: int, d: int) -> int:
    """Nearest whole number, halves away from zero (what people expect on a receipt)."""
    q, r = divmod(abs(n), d)
    if 2 * r >= d:
        q += 1
    return q if n >= 0 else -q


def num(x):
    """x as an int or Q, or raise TypeError. Floats from the standard library are converted exactly."""
    p = _pair(x)
    if p is None:
        raise TypeError(f"not a number: {type(x).__name__}")
    return _norm(p[0], p[1])


def qdiv(a, b):
    """a / b, exact. A whole result is an int; a Dec or a complex number keeps its own kind."""
    ta, tb = type(a), type(b)
    if ta is C or tb is C:
        return (a if ta is C else C(a)).div(b)
    if ta is Dec or tb is Dec:
        return (a if ta is Dec else Dec(a)).div(b)
    p, q = _pair(a), _pair(b)
    if p is None or q is None:
        raise TypeError("unsupported operand type(s) for /")
    if q[0] == 0:
        raise ZeroDivisionError("division by zero")
    return _norm(p[0] * q[1], p[1] * q[0])


def qf(x=0):
    """What ``float(x)`` did: a number from a number or from text (``"2.5"`` is exactly 5/2)."""
    if isinstance(x, str):
        return _parse(x)
    if isinstance(x, (bytes, bytearray)):
        return _parse(bytes(x).decode("ascii", "replace"))
    return num(x)


def whole(x) -> int:
    """x cut toward zero (for functions that take whole seconds, like time.localtime)."""
    p = _pair(x)
    if p is None:
        raise TypeError("not a number")
    return abs(p[0]) // p[1] * (1 if p[0] >= 0 else -1)


def now():
    """Seconds since 1970 as an exact ratio (what time.time() did)."""
    return _norm(time.time_ns(), 10 ** 9)


def mono():
    """A clock that only goes forward, in seconds (what time.monotonic() did)."""
    return _norm(time.monotonic_ns(), 10 ** 9)


def power(x, y):
    px, py = _pair(x), _pair(y)
    if px is None or py is None:
        raise TypeError("unsupported operand type(s) for **")
    if py[1] == 1:
        e = py[0]
        if e >= 0:
            return _norm(px[0] ** e, px[1] ** e)
        if px[0] == 0:
            raise ZeroDivisionError("0 cannot be raised to a negative power")
        return _norm(px[1] ** -e, px[0] ** -e)
    if px[0] < 0:
        raise ValueError("a negative number to a fractional power")
    if px[0] == 0:
        return 0
    if py == (1, 2):
        return sqrt(x)
    return exp(_mul(y, log(x)))


# -------------------------------------------------------- fixed-point helpers (whole numbers only) ----
def _fix(x) -> int:
    n, d = _pair(x)
    return n * _S // d


def _out(v: int):
    """A fixed-point value (scaled by _S) as the nearest multiple of 1/RES."""
    return _norm(_round_half_up(v * RES, _S), RES)


def _mul(a, b):
    return num(a) * num(b)


def _sin_fix(x: int) -> int:
    x %= 2 * PI_FIX
    if x > PI_FIX:
        x -= 2 * PI_FIX
    if x > PI_FIX // 2:
        x = PI_FIX - x
    elif x < -(PI_FIX // 2):
        x = -PI_FIX - x
    x2 = x * x // _S
    term, total, k = x, x, 1
    while term:
        term = -term * x2 // _S // ((2 * k) * (2 * k + 1))
        total += term
        k += 1
    return total


def sin(x):
    return _out(_sin_fix(_fix(x)))


def cos(x):
    return _out(_sin_fix(_fix(x) + PI_FIX // 2))


def tan(x):
    s, c = _sin_fix(_fix(x)), _sin_fix(_fix(x) + PI_FIX // 2)
    if c == 0:
        raise ValueError("tan is undefined here")
    return _out(s * _S // c)


def _atan_fix(x: int) -> int:
    if x < 0:
        return -_atan_fix(-x)
    if x > _S:
        return PI_FIX // 2 - _atan_fix(_S * _S // x)
    for _ in range(3):                      # atan x = 2 atan(x / (1 + sqrt(1 + x^2)))
        x = x * _S // (_S + math.isqrt(_S * _S + x * x))
    x2 = x * x // _S
    term, total, k = x, x, 0
    while term:
        term = -term * x2 // _S
        k += 1
        total += term // (2 * k + 1)
    return total * 8


def atan(x):
    return _out(_atan_fix(_fix(x)))


def atan2(y, x):
    py, px = num(y), num(x)
    if px == 0:
        return 0 if py == 0 else _out((PI_FIX // 2) * (1 if py > 0 else -1))
    a = _atan_fix(_fix(qdiv(py, px)))
    if px < 0:
        a += PI_FIX if py >= 0 else -PI_FIX
    return _out(a)


def _asin_fix(v: int) -> int:
    if abs(v) > _S:
        raise ValueError("math domain error")
    if abs(v) == _S:
        return PI_FIX // 2 * (1 if v > 0 else -1)
    return _atan_fix(v * _S // math.isqrt(_S * _S - v * v))


def asin(x):
    return _out(_asin_fix(_fix(x)))


def acos(x):
    return _out(PI_FIX // 2 - _asin_fix(_fix(x)))


def exp(x):
    v = _fix(x)
    if v > 700 * _S:
        raise OverflowError("exp overflow")
    if v < -700 * _S:
        return 0
    m = max(0, abs(v).bit_length() - _S.bit_length() + 6)
    y = v >> m if v >= 0 else -((-v) >> m)
    term, total, k = _S, _S, 1
    while term:
        term = term * y // _S // k
        total += term
        k += 1
    for _ in range(m):
        total = total * total // _S
    return _out(total)


def _scaled(n: int, d: int, k: int):
    return (n, d << k) if k >= 0 else (n << -k, d)


def _ln_fix(n: int, d: int) -> int:
    if n <= 0 or d <= 0:
        raise ValueError("math domain error")
    k = n.bit_length() - d.bit_length()
    a, b = _scaled(n, d, k)
    if a < b:
        k -= 1
        a, b = _scaled(n, d, k)
    m = a * _S // b                          # in [1, 2), scaled by _S
    z = (m - _S) * _S // (m + _S)
    z2 = z * z // _S
    term, total, i = z, z, 0
    while term:
        term = term * z2 // _S
        i += 1
        total += term // (2 * i + 1)
    return 2 * total + k * _LN2


def _ln2() -> int:
    z = _S // 3
    z2 = z * z // _S
    term, total, i = z, z, 0
    while term:
        term = term * z2 // _S
        i += 1
        total += term // (2 * i + 1)
    return 2 * total


_LN2 = _ln2()


def log(x, base=None):
    p = _pair(x)
    if p is None:
        raise TypeError("not a number")
    v = _ln_fix(p[0], p[1])
    if base is not None:
        b = _pair(base)
        v = v * _S // _ln_fix(b[0], b[1])
    return _out(v)


def log2(x):
    return log(x, 2)


def log10(x):
    return log(x, 10)


def sqrt(x):
    p = _pair(x)
    if p is None:
        raise TypeError("not a number")
    n, d = p
    if n < 0:
        raise ValueError("sqrt of a negative number")
    a, b = math.isqrt(n), math.isqrt(d)
    if a * a == n and b * b == d:
        return _norm(a, b)
    return _norm(_round_half_up(math.isqrt(n * RES * RES * 4 // d), 2), RES)


def pow(x, y):
    return power(x, y)


def hypot(*xs):
    return sqrt(sum((num(v) * num(v) for v in xs), 0))


def tanh(x):
    e2 = exp(num(x) * 2)
    return qdiv(e2 - 1, e2 + 1)


def floor(x):
    p = _pair(x)
    return p[0] // p[1]


def ceil(x):
    p = _pair(x)
    return -(-p[0] // p[1])


def radians(x):
    return qdiv(num(x) * PI, 180)


def degrees(x):
    return qdiv(num(x) * 180, PI)


def fabs(x):
    return abs(num(x))


def isfinite(x):
    return _pair(x) is not None


def copysign(x, y):
    a, b = abs(num(x)), num(y)
    return -a if b < 0 else a


PI = _norm(_round_half_up(PI_FIX * RES, _S), RES)
TAU = PI * 2
E = _norm(_round_half_up(E_FIX * RES, _S), RES)
pi, tau, e, inf = PI, TAU, E, INF


# ------------------------------------------------------------------------------------- text ----
_SPEC = re.compile(r"^(?:(.)?([<>=^]))?([-+ ])?(#)?(0)?(\d+)?([,_])?(?:\.(\d+))?([fFeEgGn%])?$", re.S)


def _digits(n: int, d: int, prec: int) -> str:
    """|n/d| rounded to prec decimal places (halves up), as text, with whole numbers only."""
    scaled = _round_half_up(abs(n) * 10 ** prec, d)
    s = str(scaled).rjust(prec + 1, "0")
    return s[:-prec] + "." + s[-prec:] if prec else s


def _general(n: int, d: int, sig: int, alt) -> str:
    """Python's %g for |n/d| with ``sig`` significant digits, from whole numbers."""
    sig = max(sig, 1)
    if n == 0:
        return "0"
    e = len(str(n)) - len(str(d))                    # a first guess of floor(log10 (n/d)); fixed below

    def ge(k):                                       # is n/d >= 10**k ?
        return n >= d * 10 ** k if k >= 0 else n * 10 ** -k >= d
    while not ge(e):
        e -= 1
    while ge(e + 1):
        e += 1
    scaled = _round_half_up(n * 10 ** (sig - 1 - e) if sig - 1 - e >= 0 else n, d * (1 if sig - 1 - e >= 0 else 10 ** (e - sig + 1)))
    if len(str(scaled)) > sig:                       # rounding carried into a new digit (9.99 -> 10.0)
        e += 1
        scaled = _round_half_up(scaled, 10)
    digits = str(scaled).rjust(sig, "0")
    if e < -4 or e >= sig:
        mant = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
        if not alt and "." in mant:
            mant = mant.rstrip("0").rstrip(".")
        return f"{mant}e{'-' if e < 0 else '+'}{abs(e):02d}"
    if e >= 0:
        head, tail = digits[:e + 1], digits[e + 1:]
    else:
        head, tail = "0", "0" * (-e - 1) + digits
    if not alt:
        tail = tail.rstrip("0")
    return head + ("." + tail if tail else "")


def _format(x, spec: str) -> str:
    p = _pair(x)
    if p is None:
        raise TypeError("not a number")
    m = _SPEC.match(spec)
    if not m:
        raise ValueError(f"bad format spec {spec!r}")
    fill, align, sign, alt, zero, width, group, prec, typ = m.groups()
    n, d = p
    if typ is None and prec is None:
        body = str(abs(n)) if d == 1 else f"{abs(n)}/{d}"
    else:
        if typ == "%":
            n *= 100
        if typ in ("g", "G", "n"):
            body = _general(abs(n), d, int(prec) if prec is not None else 6, alt)
        else:
            body = _digits(n, d, int(prec) if prec is not None else 6)
        if group:
            head, dot, tail = body.partition(".")
            body = format(int(head), ",").replace(",", group) + dot + tail
        if typ == "%":
            body += "%"
    neg = n < 0 and any(c in "123456789" for c in body)
    sgn = "-" if neg else ("+" if sign == "+" else (" " if sign == " " else ""))
    w = int(width) if width else 0
    if zero and not align:
        return sgn + body.rjust(max(0, w - len(sgn)), "0")
    out = sgn + body
    f = fill or " "
    if align == "<":
        return out.ljust(w, f)
    if align == "^":
        return out.center(w, f)
    if align == "=":
        return sgn + body.rjust(max(0, w - len(sgn)), f)
    return out.rjust(w, f)


_PCT = re.compile(r"%(?:\((\w+)\))?([-+ 0#]*)(\*|\d+)?(?:\.(\*|\d+))?[hlL]?([diouxXeEfFgGcrsa%])")


def percent(fmt: str, args):
    """``fmt % args`` that also takes exact numbers for %d %f %g %e (printed as text, no float is made)."""
    named = args if isinstance(args, dict) else None
    items = list(args) if isinstance(args, tuple) else [args]
    pos = [0]

    def take():
        pos[0] += 1
        return items[pos[0] - 1]

    def one(m):
        name, flags, width, prec, typ = m.groups()
        if typ == "%":
            return "%"
        if width == "*":
            width = str(take())
        if prec == "*":
            prec = str(take())
        v = named[name] if name else take()
        p = _pair(v) if typ in "diouxXeEfFgG" else None
        if p is not None and typ in "eEfFgG":
            spec = ("<" if "-" in flags else "") + ("+" if "+" in flags else (" " if " " in flags else ""))
            spec += ("0" if "0" in flags and "-" not in flags else "") + (width or "")
            return _format(num(v), spec + "." + (prec if prec is not None else "6") + "f")
        if p is not None and type(v) is not int:
            v = whole(v)
        spec = "%" + flags + (width or "") + ("." + prec if prec is not None else "") + typ
        return spec % (v,)
    return _PCT.sub(one, fmt)


# ------------------------------------------------------------------------------------- json ----
def _enc(o):
    if type(o) is Q:
        return {"$q": f"{o.n}/{o.d}"}
    if isinstance(o, dict):
        return {k: _enc(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_enc(v) for v in o]
    if hasattr(o, "as_integer_ratio") and not isinstance(o, (int, str)):
        return _enc(num(o))
    return o


def _dec_hook(d):
    if len(d) == 1 and "$q" in d and isinstance(d["$q"], str):
        try:
            return _parse(d["$q"])
        except ValueError:
            return d
    return d


def jdumps(obj, **kw):
    return json.dumps(_enc(obj), **kw)


def jloads(text, **kw):
    kw.setdefault("object_hook", _dec_hook)
    kw.setdefault("parse_float", _parse)
    return json.loads(text, **kw)


# ------------------------------------------------------------------- money (a Decimal that never rounds early) ----
ROUND_HALF_UP, ROUND_HALF_EVEN, ROUND_HALF_DOWN = "ROUND_HALF_UP", "ROUND_HALF_EVEN", "ROUND_HALF_DOWN"
ROUND_DOWN, ROUND_UP, ROUND_FLOOR, ROUND_CEILING = "ROUND_DOWN", "ROUND_UP", "ROUND_FLOOR", "ROUND_CEILING"


def _places(n: int, d: int) -> int:
    """How many decimal places n/d needs (it must be a terminating decimal), else 28."""
    k = 0
    while d != 1 and k < 28:
        if (n * 10) % d == 0 or d in (2, 5, 4, 8, 10, 16, 20, 25, 32, 40, 50, 64, 80, 100) or math.gcd(d, 10 ** 28) == d:
            pass
        n, d = n * 10, d
        k += 1
        if (n % d) == 0:
            break
    return k


class Dec:
    """A decimal number for money: exact, keeps being a Dec through + - * / and rounds only when you ask
    (``quantize``) or when text is made. Stands in for ``decimal.Decimal`` in apps."""

    __slots__ = ("n", "d")

    def __init__(self, v=0):
        if isinstance(v, str):
            m = _NUM.match(v)
            if not m or not (m.group(2) or m.group(3)):
                raise ValueError(f"not a decimal number: {v!r}")
            p = _pair(_parse(v))
        elif type(v) is Dec:
            p = (v.n, v.d)
        else:
            p = _pair(v)
            if p is None:
                raise TypeError("a Dec needs a number or text")
        self.n, self.d = p

    @staticmethod
    def _of(n: int, d: int):
        n, d = (n, d) if d > 0 else (-n, -d)
        if d > CAP:
            n, d = _round_half_up(n * CAP, d), CAP
        g = math.gcd(n, d) or 1
        r = object.__new__(Dec)
        r.n, r.d = n // g, d // g
        return r

    def is_finite(self):
        return True

    def normalize(self):
        return self

    def as_integer_ratio(self):
        return self.n, self.d

    def __int__(self):
        return abs(self.n) // self.d * (1 if self.n >= 0 else -1)

    def __bool__(self):
        return self.n != 0

    def __hash__(self):
        return hash((self.n, self.d))

    def __neg__(self):
        return Dec._of(-self.n, self.d)

    def __pos__(self):
        return self

    def __abs__(self):
        return Dec._of(abs(self.n), self.d)

    def quantize(self, exp, rounding=None):
        e = Dec(exp)
        k = _places(e.n, e.d)
        scale = 10 ** k
        mode = rounding or ROUND_HALF_EVEN
        n, d = self.n * scale, self.d
        q, r = divmod(n, d)
        up = {ROUND_HALF_UP: 2 * r >= d if n >= 0 else 2 * r > d,
              ROUND_HALF_EVEN: 2 * r > d or (2 * r == d and q % 2 == 1),
              ROUND_HALF_DOWN: 2 * r > d if n >= 0 else 2 * r >= d,
              ROUND_FLOOR: False, ROUND_CEILING: r != 0,
              ROUND_DOWN: r != 0 and n < 0, ROUND_UP: r != 0 and n >= 0}[mode]
        return Dec._of(q + (1 if up else 0), scale)

    def __str__(self):
        k = _places(self.n, self.d)
        return _digits(self.n, self.d, k) if self.n >= 0 else "-" + _digits(self.n, self.d, k)

    def __repr__(self):
        return f"Dec('{self}')"

    def __format__(self, spec):
        if spec in ("", "s"):
            return str(self)
        m = _SPEC.match(spec)
        if m and m.group(9) == "f" and m.group(8) is None:
            k = max(_places(self.n, self.d), 0)
            return _format(self, spec.replace("f", f".{k}f"))
        return _format(self, spec)

    def _op(self, o, fn):
        if type(o) is Dec:
            p = (o.n, o.d)
        else:
            p = _pair(o)
            if p is None:
                return NotImplemented
        return fn(self.n, self.d, p[0], p[1])

    def __add__(self, o): return self._op(o, lambda a, b, c, d: Dec._of(a * d + c * b, b * d))
    __radd__ = __add__
    def __sub__(self, o): return self._op(o, lambda a, b, c, d: Dec._of(a * d - c * b, b * d))
    def __rsub__(self, o): return self._op(o, lambda a, b, c, d: Dec._of(c * b - a * d, b * d))
    def __mul__(self, o): return self._op(o, lambda a, b, c, d: Dec._of(a * c, b * d))
    __rmul__ = __mul__

    def __truediv__(self, o):
        def f(a, b, c, d):
            if c == 0:
                raise ZeroDivisionError("division by zero")
            return Dec._of(a * d, b * c)
        return self._op(o, f)

    div = __truediv__     # exact division by name: the proof gate refuses calling a dunder

    def __rtruediv__(self, o):
        def f(a, b, c, d):
            if a == 0:
                raise ZeroDivisionError("division by zero")
            return Dec._of(c * b, d * a)
        return self._op(o, f)

    def __floordiv__(self, o): return self._op(o, lambda a, b, c, d: Dec._of((a * d) // (b * c), 1))
    def __mod__(self, o): return self._op(o, lambda a, b, c, d: Dec._of((a * d) % (b * c), b * d))

    def __pow__(self, o):
        p = _pair(o)
        if p is None or p[1] != 1:
            return NotImplemented
        e = p[0]
        return Dec._of(self.n ** e, self.d ** e) if e >= 0 else Dec._of(self.d ** -e, self.n ** -e)

    def _cmp(self, o):
        p = (o.n, o.d) if type(o) is Dec else _pair(o)
        if p is None:
            return None
        a, b = self.n * p[1], p[0] * self.d
        return (a > b) - (a < b)

    def __eq__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c == 0

    def __lt__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c < 0

    def __le__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c <= 0

    def __gt__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c > 0

    def __ge__(self, o):
        c = self._cmp(o)
        return NotImplemented if c is None else c >= 0


# ------------------------------------------------------------------- complex numbers (rounded to 1/CAP) ----
class C:
    """A complex number whose two parts are ints or Q. Products are rounded (see CAP) so iteration stays fast."""

    __slots__ = ("re", "im")

    def __init__(self, re_=0, im=0):
        if isinstance(re_, C):
            re_, im = re_.re, re_.im
        self.re, self.im = num(re_), num(im)

    real = property(lambda s: s.re)
    imag = property(lambda s: s.im)

    def __repr__(self):
        return f"C({self.re}, {self.im})"

    def __abs__(self):
        return hypot(self.re, self.im)

    def __neg__(self):
        return C(-self.re, -self.im)

    def conjugate(self):
        return C(self.re, -self.im)

    def __eq__(self, o):
        o = o if isinstance(o, C) else C(o) if _pair(o) is not None else None
        return NotImplemented if o is None else (self.re == o.re and self.im == o.im)

    def __hash__(self):
        return hash((self.re, self.im))

    def _c(self, o):
        return o if isinstance(o, C) else (C(o) if _pair(o) is not None else None)

    def __add__(self, o):
        o = self._c(o)
        return NotImplemented if o is None else C(self.re + o.re, self.im + o.im)

    __radd__ = __add__

    def __sub__(self, o):
        o = self._c(o)
        return NotImplemented if o is None else C(self.re - o.re, self.im - o.im)

    def __rsub__(self, o):
        o = self._c(o)
        return NotImplemented if o is None else C(o.re - self.re, o.im - self.im)

    def __mul__(self, o):
        o = self._c(o)
        return NotImplemented if o is None else C(self.re * o.re - self.im * o.im, self.re * o.im + self.im * o.re)

    __rmul__ = __mul__

    def __truediv__(self, o):
        o = self._c(o)
        if o is None:
            return NotImplemented
        den = o.re * o.re + o.im * o.im
        return C(qdiv(self.re * o.re + self.im * o.im, den), qdiv(self.im * o.re - self.re * o.im, den))

    div = __truediv__     # exact division by name: the proof gate refuses calling a dunder

    def __rtruediv__(self, o):
        o = self._c(o)
        return NotImplemented if o is None else o.div(self)


def cx(re_=0, im=0):
    """What ``complex(a, b)`` did (and ``1j`` is ``cx(0, 1)``)."""
    return C(re_, im)


def cexp(z):
    z = z if isinstance(z, C) else C(z)
    m = exp(z.re)
    return C(m * cos(z.im), m * sin(z.im))


# ------------------------------------------------------------------------- statistics ----
def mean(xs):
    xs = list(xs)
    if not xs:
        raise ValueError("mean of nothing")
    return qdiv(sum(xs, 0), len(xs))


fmean = mean


def median(xs):
    xs = sorted(xs)
    n = len(xs)
    if not n:
        raise ValueError("median of nothing")
    return xs[n // 2] if n % 2 else qdiv(xs[n // 2 - 1] + xs[n // 2], 2)


def variance(xs):
    xs = list(xs)
    if len(xs) < 2:
        raise ValueError("variance needs two values")
    m = mean(xs)
    return qdiv(sum(((v - m) * (v - m) for v in xs), 0), len(xs) - 1)


def stdev(xs):
    return sqrt(variance(xs))
