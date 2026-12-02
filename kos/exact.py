"""Exact numbers: a fraction or a decimal, whichever one is accurate.

KOS rule: a number that is not whole is held exactly, as a ``Fraction``. It may
be *written* either way, and the way that is accurate is the one used:

* ``7/2`` and ``3.5`` are the same number and both are accurate, so either may
  be written. The same goes for ``1/8`` and ``0.125``: any value whose decimal
  expansion ends (the bottom of the fraction has only 2s and 5s in it).
* ``1/3`` has no exact decimal, so it is written ``1/3``. ``0.333`` is a breach.
* A decimal is never rounded, and a binary float is never trusted for a value
  it cannot hold exactly (``0.1``): ``Fraction(1, 10)`` or ``frac("0.1")``.

``//`` is whole-number division and ``Fraction(a, b)`` is exact division;
``float()`` and ``/`` between numbers are still breaches in KOS code, because
they can quietly lose accuracy. ``kos/rulecheck.py`` scans the source and
``tests/`` fails if a breach is added. Hardware and the standard library hand
back floats (clock readings, socket timeouts); the place that receives one
converts it at once with ``from_hardware``, which is exact (every float *is* a
fraction) and so loses nothing.
"""

from __future__ import annotations

import re
from fractions import Fraction
from typing import Optional, Union

Number = Union[int, Fraction]
_TEXT = re.compile(r"^\s*(-?[0-9]+)\s*(?:/\s*([0-9]+))?\s*$")
_DECIMAL = re.compile(r"^\s*(-?)([0-9]+)\.([0-9]+)\s*$")


class DecimalRefused(ValueError):
    """Raised for anything that is not a whole number, ``a/b`` or an exact decimal."""


def frac(value: Union[int, str, Fraction]) -> Fraction:
    """A ``Fraction`` from an int, a Fraction, or text ``"a"`` / ``"a/b"`` / ``"a.b"``.

    Decimal *text* (``"3.5"``, ``"-0.125"``) is read exactly: ``"0.1"`` is 1/10, not
    the nearest float. Exponents (``"1e3"``), a missing digit (``".5"``, ``"5."``),
    and float *objects* are refused, never rounded: a float goes through
    ``from_hardware``, which says plainly that it came from outside.
    """
    if isinstance(value, bool):
        raise DecimalRefused("a truth value is not a number")
    if isinstance(value, Fraction):
        return value
    if isinstance(value, int):
        return Fraction(value)
    if isinstance(value, str):
        try:
            d = _DECIMAL.match(value)
            if d:
                digits = d.group(3)
                top = int(d.group(2) + digits)
                return Fraction(-top if d.group(1) else top, 10 ** len(digits))
            m = _TEXT.match(value)
            if not m:
                raise DecimalRefused(f"{value!r} is not a whole number, a fraction a/b or a decimal")
            top, bottom = m.group(1), m.group(2)
            if bottom is not None and int(bottom) == 0:
                raise DecimalRefused("a fraction cannot have 0 underneath")
            return Fraction(int(top), int(bottom) if bottom is not None else 1)
        except DecimalRefused:
            raise
        except ValueError:  # Python refuses to turn an absurdly long digit string into an int
            raise DecimalRefused("that number is too long") from None
    raise DecimalRefused(f"{type(value).__name__} is not allowed; use an int, a Fraction, 'a/b' or 'a.b'")


def from_hardware(reading: float) -> Fraction:
    """Take a float the outside world gave us and make it an exact fraction.

    The only place a float may be received. Not finite (nan, inf) is refused.
    """
    try:
        return Fraction(reading)
    except (ValueError, OverflowError, TypeError):
        raise DecimalRefused(f"reading {reading!r} is not a finite number") from None


def show(value: Union[int, str, Fraction]) -> str:
    """The fraction form, which is always accurate: ``3``, ``-7/2``, ``1/3``."""
    f = frac(value)
    return str(f.numerator) if f.denominator == 1 else f"{f.numerator}/{f.denominator}"


def terminates(value: Union[int, str, Fraction]) -> bool:
    """True when the number has an exact decimal: the bottom of ``a/b`` is only 2s and 5s."""
    d = frac(value).denominator
    while d % 2 == 0:
        d //= 2
    while d % 5 == 0:
        d //= 5
    return d == 1


def decimal_text(value: Union[int, str, Fraction]) -> Optional[str]:
    """The exact decimal for a number (``7/2`` -> ``"3.5"``), or ``None`` if it has none (``1/3``).

    Never rounds: a number with no exact decimal gets ``None``, not ``"0.333"``.
    """
    f = frac(value)
    if not terminates(f):
        return None
    d, twos, fives = f.denominator, 0, 0
    while d % 2 == 0:
        d //= 2
        twos += 1
    while d % 5 == 0:
        d //= 5
        fives += 1
    places = max(twos, fives)
    if places == 0:
        return str(f.numerator)
    scaled = abs(f.numerator) * (10 ** places // f.denominator)
    whole, part = divmod(scaled, 10 ** places)
    return f"{'-' if f < 0 else ''}{whole}.{str(part).zfill(places)}"


def show_best(value: Union[int, str, Fraction]) -> str:
    """Whichever form is accurate for a person to read: the decimal when it is exact
    (``3.5``, ``0.125``), the fraction when it is not (``1/3``). Never a rounded decimal."""
    text = decimal_text(value)
    return text if text is not None else show(value)


def div(top: Number, bottom: Number) -> Fraction:
    """Exact division. Dividing by zero is an error, not infinity."""
    b = frac(bottom)
    if b == 0:
        raise DecimalRefused("cannot divide by 0")
    return frac(top) / b
