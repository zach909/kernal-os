"""Source checker for the exact-numbers rule (a fraction or a decimal, whichever is accurate).

Finds, with the ``ast`` module, the places accuracy is lost:

* a decimal literal the float cannot hold exactly. ``0.5``, ``1.5``, ``0.125``,
  ``1.0`` and ``1e3`` are accurate and pass; ``0.1`` and ``3.14`` are not (the
  float is the nearest value, not the number written) and are flagged: write
  ``Fraction(1, 10)`` or ``frac("0.1")``
* a call to ``float(...)``
* true division ``/`` or ``/=`` where an operand is a number literal or a call
  to ``len``/``int``/``sum``/``abs``/``min``/``max``/``round``

It checks the *literal*, not what later arithmetic does with it, and ``a / b``
between two plain names is *not* flagged: it may be a ``Path`` join, and the
checker cannot tell. It is a scan, not a type system. Use ``//`` or ``Fraction``
there; reviewers and the proofs in ``kos/proofs.py`` cover the rest.
"""

from __future__ import annotations

import ast
from fractions import Fraction
from pathlib import Path
from typing import Iterator

_NUMERIC_CALLS = {"len", "int", "sum", "abs", "min", "max", "round"}


def _inexact_literal(source: str, node: ast.Constant) -> bool:
    """True when the float is not exactly the decimal that was written (``0.1``)."""
    text = ast.get_source_segment(source, node)
    if text is None:
        return True
    try:
        return Fraction(text) != Fraction(node.value)
    except (ValueError, OverflowError, ZeroDivisionError):
        return True  # inf, or text that is not a plain decimal: cannot show it is accurate


def _numeric_operand(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (int, float)) and not isinstance(node.value, bool)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id in _NUMERIC_CALLS
    if isinstance(node, ast.UnaryOp):
        return _numeric_operand(node.operand)
    return False


def breaches(source: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line, what)`` for each decimal in ``source``."""
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            if _inexact_literal(source, node):
                yield node.lineno, f"inexact decimal literal {node.value!r} (use Fraction or frac())"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
            yield node.lineno, "float()"
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            if _numeric_operand(node.left) or _numeric_operand(node.right):
                yield node.lineno, "true division / (use // or Fraction)"
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div):
            yield node.lineno, "true division /= (use //= or Fraction)"


def scan_file(path: Path) -> list[tuple[int, str]]:
    try:
        return sorted(breaches(path.read_text(encoding="utf-8")))
    except (SyntaxError, UnicodeDecodeError):
        return []


def scan_tree(root: Path, dirs=("kos", "store", "examples", "suite", "bin")) -> dict[str, int]:
    """Count of breaches per file, only files with at least one."""
    out: dict[str, int] = {}
    for d in dirs:
        base = root / d
        if not base.exists():
            continue
        files = [base] if base.is_file() else sorted(base.rglob("*"))
        for p in files:
            if p.is_file() and (p.suffix == ".py" or (d == "bin" and not p.suffix)):
                n = len(scan_file(p))
                if n:
                    out[str(p.relative_to(root))] = n
    return out
