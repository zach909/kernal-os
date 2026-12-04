"""Reading files: by how full each cell is, and only then 0 or 1.

KOS rule: a file is never read as a stream of zeros and ones. A storage cell
holds an amount of charge, and what is read first is **how full it is**, an exact
fraction from 0 (empty) to 1 (full). Only afterwards is that fill level turned
into a 0 or a 1, here, by one rule:

    fill below 1/2  ->  0
    fill 1/2 or more  ->  1

so a cell that has leaked a little, or was never filled all the way, still reads
the way it was written, and a reading that is not a fill level at all (negative,
above 1, a float, not a number) is an error and never a guess. Eight bits make
a byte, first bit highest, the way the rest of KOS writes bytes.

Everything here is exact (``kos/exact.py``): a level is a ``Fraction``, never a
float. A float handed up by hardware goes through ``levels_from_hardware``.

What this does NOT do, so nobody claims it does: Linux, and the disks it talks
to, hand the OS bytes that the drive's own controller already turned into 0s and
1s. No driver in KOS returns fill levels, so nothing that reads a real disk goes
through this yet (the README gaps table says so). This module is the conversion
layer and the contract a level source must meet; it is tested against a
simulated device, not a real one.

Every failure is the one error ``CellReadError`` with the same text, whatever
went wrong (a bad level, a source that failed, the wrong number of cells), so a
broken source tells an attacker nothing about which check refused it.
"""

from __future__ import annotations

from fractions import Fraction
from typing import Iterable, Iterator, Protocol, Union

from . import exact

EMPTY = Fraction(0)
FULL = Fraction(1)
THRESHOLD = Fraction(1, 2)          # at or above this a cell reads 1
MAX_CELLS = 8 * 16 * 1024 * 1024    # 16 MiB in one read; a source that never ends is refused

Level = Union[int, str, Fraction]   # 0, 1, "3/4", "0.75" or a Fraction; never a float


class CellReadError(Exception):
    """The one error for any failed cell read."""

    def __init__(self) -> None:
        super().__init__("cell read failed")


class LevelSource(Protocol):
    """Anything that can say how full each cell of a file is."""

    def fill_levels(self, name: str) -> Iterable[Level]:
        ...


def level(value: Level) -> Fraction:
    """One fill level as an exact fraction in 0..1, or ``CellReadError``."""
    try:
        f = exact.frac(value)
    except exact.DecimalRefused:
        raise CellReadError() from None
    if f < EMPTY or f > FULL:
        raise CellReadError()
    return f


def to_bit(fill: Level) -> int:
    """The 0 or 1 a cell reads as: 1 when it is at least half full, else 0."""
    return 1 if level(fill) >= THRESHOLD else 0


def read_levels(levels: Iterable[Level], max_cells: int = MAX_CELLS) -> bytes:
    """Fill levels of 8 cells per byte -> bytes. A part-byte at the end is an error."""
    out = bytearray()
    acc = 0
    count = 0
    try:
        for fill in levels:
            count += 1
            if count > max_cells:
                raise CellReadError()
            acc = (acc << 1) | to_bit(fill)
            if count % 8 == 0:
                out.append(acc)
                acc = 0
    except CellReadError:
        raise
    except Exception:  # a failing source or a bad level object: one error, no detail
        raise CellReadError() from None
    if count % 8:
        raise CellReadError()
    return bytes(out)


def read_file(source: LevelSource, name: str, max_cells: int = MAX_CELLS) -> bytes:
    """A file's bytes, read as fill levels from ``source`` and then converted."""
    try:
        levels = source.fill_levels(name)
    except Exception:
        raise CellReadError() from None
    return read_levels(levels, max_cells)


def levels_from_hardware(readings: Iterable[float]) -> Iterator[Fraction]:
    """Fill readings a device returned as floats -> exact fractions (nan and inf refused)."""
    for reading in readings:
        yield exact.from_hardware(reading)
