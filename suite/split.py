#!/usr/bin/env python3
"""Give every catalog app its own folder under ``apps/``, with its own code (rule 6).

    python3 suite/split.py write [NAME ...]   write apps/NAME for each app that passes the proof gate
    python3 suite/split.py check              exit 1 if a folder differs from what `write` would make
    python3 suite/split.py report             one line per app: written, or why it is blocked

How an app is made from the shared engine in ``kos/office``:

1. **Entry.** The app's root screen is the same expression the shared launcher used: the catalog's
   ``BUILD[kind]`` builder, or the ``make`` lambda of a pack entry.
2. **Exact maths.** Every module is rewritten so it needs no float (these apps promise exact answers; the proof
   gate itself has allowed floats since 2026-12-23, and `inexact` below is what holds them to it):
   ``a / b`` -> ``qnum.qdiv``, ``0.25`` -> ``qnum.Q(1, 4)``, ``float(x)`` -> ``qnum.qf(x)``, ``math.sin`` ->
   ``qnum.sin``, ``x ** y`` -> ``qnum.power``, ``time.time()`` -> ``qnum.now()``, ``"%.2f" % x`` ->
   ``qnum.percent``, ``json`` -> ``qnum.jdumps/jloads``. ``qnum.py`` (suite/engine) is copied into the folder.
3. **Tree shake.** Only the top-level definitions the app can reach are kept, from each module, so an app
   carries its own code and not a pack's 3,000 lines.
4. **Flat imports.** ``from .ui import x`` becomes ``from ui import x`` (sibling files in the same folder).
5. **The gate.** Every output file goes through ``kos.proof.violations`` and ``inexact``. An app with any violation left
   (``Decimal``, ``complex``, ``exec``, ``kos.scan`` ...) is *blocked*: no folder is written, and
   ``report`` says why. Nothing is faked to get an app through.

Not carried over: the Ctrl-N assistant box (it would add about 2,000 lines to every app). The shared
``kos/office`` stays as it is, so nothing that works today is removed; the generated folders are copies,
so an engine fix is made there and written again."""

from __future__ import annotations

import ast
import copy
import json
import re
import sys
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import proof  # noqa: E402
from kos.sysapps import manifest  # noqa: E402

OFFICE = ROOT / "kos" / "office"
APPS = ROOT / "apps"
SUITE = Path(__file__).resolve().parent
ENGINE = Path(__file__).resolve().parent / "engine"
WHOLE = frozenset({"gcd", "lcm", "isqrt", "comb", "perm", "factorial", "prod"})     # math that stays whole
STDLIB = proof.STDLIB


class Blocked(Exception):
    pass


INEXACT_NAMES = frozenset({"float", "complex", "Decimal", "Fraction"})
INEXACT_MODULES = frozenset({"decimal", "fractions", "cmath", "statistics"})


def inexact(source: str, filename: str) -> list:
    """Every place generated code still makes a decimal, as ``"file:line: what"``. The proof gate allows
    these; the generated apps do not use them, because the rewrite to ``qnum`` is what makes them exact."""
    out = []
    for node in ast.walk(ast.parse(source)):
        what = ""
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            what = "decimal literal"
        elif isinstance(node, (ast.BinOp, ast.AugAssign)) and isinstance(node.op, ast.Div):
            what = "'/' makes a decimal"
        elif isinstance(node, ast.Name) and node.id in INEXACT_NAMES:
            what = f"'{node.id}' is not exact here"
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "math" \
                and node.attr not in WHOLE:
            what = f"math.{node.attr} is not a whole-number function"
        elif isinstance(node, ast.Import) and any(a.name in INEXACT_MODULES for a in node.names):
            what = "a decimal module"
        elif isinstance(node, ast.ImportFrom) and (node.module in INEXACT_MODULES or (
                node.module == "math" and any(a.name not in WHOLE for a in node.names))):
            what = "a decimal module"
        if what:
            out.append(f"{filename}:{node.lineno}: {what}")
    return out


def gate(source: str, filename: str, local: frozenset) -> list:
    return proof.violations(source.encode(), filename, local) + inexact(source, filename)


# ---------------------------------------------------------------- exact maths ----

def _pages(e) -> bool:
    """A system app with no graphical screens of its own: its manifest still says graphical (kapp.SYSTEM_MODES),
    so the SDK draws its text pages graphically (``App(pages=True)``)."""
    return not getattr(e, "graphical", False) and bool(getattr(e, "services", None) or getattr(e, "system", False))

def qn(attr: str) -> ast.Attribute:
    return ast.Attribute(ast.Name("qnum", ast.Load()), attr, ast.Load())


def qcall(attr: str, *args) -> ast.Call:
    return ast.Call(qn(attr), list(args), [])


class Exactify(ast.NodeTransformer):
    """Rewrite one module so it makes no decimal. Sets ``uses`` when it calls into qnum."""

    def __init__(self):
        self.uses = False
        self.std_imports: set = set()
        self.helpers: list = []          # module-level functions made for __import__("kos.office.X").f(...) calls
        self.dec_alias: dict = {}        # local name -> what it was in the decimal module

    def q(self, attr, *args):
        self.uses = True
        return qcall(attr, *args)

    def visit_Constant(self, node):
        if type(node.value) is complex:
            r, i = Fraction(repr(node.value.real)), Fraction(repr(node.value.imag))
            qs = [self.q("Q", ast.Constant(f.numerator), ast.Constant(f.denominator)) if f.denominator != 1 else ast.Constant(f.numerator)
                  for f in (r, i)]
            return ast.copy_location(self.q("cx", *qs), node)
        if type(node.value) is float:
            try:
                f = Fraction(repr(node.value))
            except ValueError:
                raise Blocked("a float constant that is nan or inf")
            return ast.copy_location(self.q("Q", ast.Constant(f.numerator), ast.Constant(f.denominator)), node)
        return node

    def visit_BinOp(self, node):
        self.generic_visit(node)
        if isinstance(node.op, ast.Div):
            return ast.copy_location(self.q("qdiv", node.left, node.right), node)
        if isinstance(node.op, ast.Pow):
            r = node.right
            if not (isinstance(r, ast.Constant) and type(r.value) is int and r.value >= 0):
                return ast.copy_location(self.q("power", node.left, node.right), node)
        if isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) \
                and re.search(r"%[^%]", node.left.value):
            return ast.copy_location(self.q("percent", node.left, node.right), node)
        return node

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        if isinstance(node.op, ast.Div):
            tgt = copy.deepcopy(node.target)
            for n in ast.walk(tgt):
                if hasattr(n, "ctx"):
                    n.ctx = ast.Load()
            return ast.copy_location(ast.Assign([node.target], self.q("qdiv", tgt, node.value)), node)
        if isinstance(node.op, ast.Pow):
            r = node.value
            if not (isinstance(r, ast.Constant) and type(r.value) is int and r.value >= 0):
                tgt = copy.deepcopy(node.target)
                for n in ast.walk(tgt):
                    if hasattr(n, "ctx"):
                        n.ctx = ast.Load()
                return ast.copy_location(ast.Assign([node.target], self.q("power", tgt, node.value)), node)
        return node

    def visit_Call(self, node):
        f = node.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Call) and isinstance(f.value.func, ast.Name) \
                and f.value.func.id == "__import__" and f.value.args and isinstance(f.value.args[0], ast.Constant) \
                and isinstance(f.value.args[0].value, str) and f.value.args[0].value.startswith("kos.office."):
            m = f.value.args[0].value.split(".")[-1]
            helper = f"_lazy_{m}_{f.attr}"
            if helper not in {h.name for h in self.helpers}:
                self.helpers.append(ast.parse(f"def {helper}(*a, **k):\n    from .{m} import {f.attr}\n    return {f.attr}(*a, **k)\n").body[0])
            node = ast.Call(ast.Name(helper, ast.Load()), node.args, node.keywords)
        self.generic_visit(node)
        f = node.func
        if isinstance(f, ast.Name) and f.id == "complex":
            return ast.copy_location(self.q("cx", *node.args), node)
        if isinstance(f, ast.Name) and f.id == "isinstance" and len(node.args) == 2:
            t = node.args[1]
            if isinstance(t, ast.Name) and t.id == "complex":
                return ast.copy_location(ast.Constant(False), node)          # a number here is never complex
            if isinstance(t, ast.Tuple):
                t.elts = [x for x in t.elts if not (isinstance(x, ast.Name) and x.id == "complex")] or [ast.Name("int", ast.Load())]
        if isinstance(f, ast.Name) and f.id == "float":
            return ast.copy_location(self.q("qf", *node.args), node)
        if isinstance(f, ast.Name) and f.id == "__import__" and node.args and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, str):
            mod = node.args[0].value
            top = mod.split(".")[0]
            if mod.startswith("kos.office."):
                return ast.copy_location(ast.Call(ast.Name("_sibling_" + mod.split(".")[-1], ast.Load()), [], []), node)
            if top in STDLIB:
                self.std_imports.add(top)
                return ast.copy_location(ast.Name(top, ast.Load()), node)
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            base, attr = f.value.id, f.attr
            if base == "time" and attr == "time" and not node.args:
                return ast.copy_location(self.q("now"), node)
            if base == "time" and attr in ("monotonic", "perf_counter", "process_time") and not node.args:
                return ast.copy_location(self.q("mono"), node)
            if base == "time" and attr in ("localtime", "gmtime") and len(node.args) == 1:
                node.args = [self.q("whole", node.args[0])]
            if base == "json" and attr in ("dumps", "loads"):
                node.func = qn("jdumps" if attr == "dumps" else "jloads")
                self.uses = True
        return node

    def visit_Attribute(self, node):
        self.generic_visit(node)
        if isinstance(node.value, ast.Name) and node.value.id == "time" and node.attr in ("time", "monotonic", "perf_counter"):
            self.uses = True
            return ast.copy_location(qn("now" if node.attr == "time" else "mono"), node)
        if isinstance(node.value, ast.Name) and node.value.id == "cmath":
            self.uses = True
            return ast.copy_location(qn("c" + node.attr), node)
        if isinstance(node.value, ast.Name) and node.value.id == "statistics":
            self.uses = True
            return ast.copy_location(qn(node.attr), node)
        if isinstance(node.value, ast.Name) and node.value.id == "decimal":
            self.uses = True
            return ast.copy_location(qn("Dec" if node.attr == "Decimal" else node.attr), node)
        if isinstance(node.value, ast.Name) and node.value.id == "math" and node.attr not in WHOLE:
            self.uses = True
            return ast.copy_location(qn(node.attr), node)
        return node

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            if node.id == "float":
                self.uses = True
                return ast.copy_location(qn("Q"), node)
            if node.id == "Fraction":
                self.uses = True
                return ast.copy_location(qn("Q"), node)
            if node.id == "complex":
                self.uses = True
                return ast.copy_location(qn("C"), node)
            what = self.dec_alias.get(node.id, node.id if node.id in ("Decimal", "InvalidOperation") or node.id.startswith("ROUND_") else None)
            if what == "Decimal":
                self.uses = True
                return ast.copy_location(qn("Dec"), node)
            if what == "InvalidOperation":
                return ast.copy_location(ast.Name("ValueError", ast.Load()), node)
            if what and what.startswith("ROUND_"):
                self.uses = True
                return ast.copy_location(qn(what), node)
        return node

    def visit_Import(self, node):
        if all(a.name in ("cmath", "statistics", "decimal", "fractions") for a in node.names):
            return ast.copy_location(ast.Pass(), node)
        return node

    def visit_ImportFrom(self, node):
        if node.level == 0 and node.module in ("fractions", "statistics"):
            if node.module == "statistics":
                for a in node.names:
                    self.uses = True
                return ast.copy_location(ast.ImportFrom("qnum", [ast.alias(a.name, a.asname) for a in node.names], 0), node)
            return ast.copy_location(ast.Pass(), node)
        if node.level == 0 and node.module == "decimal":
            for a in node.names:
                self.dec_alias[a.asname or a.name] = a.name
            return ast.copy_location(ast.Pass(), node)
        if node.level == 0 and node.module == "math":
            keep = [a for a in node.names if a.name in WHOLE]
            move = [a for a in node.names if a.name not in WHOLE]
            if move:
                self.uses = True
                out = [ast.ImportFrom("qnum", move, 0)]
                if keep:
                    out.insert(0, ast.ImportFrom("math", keep, 0))
                return [ast.copy_location(x, node) for x in out]
        return node


# ----------------------------------------------------------------- the engine ----
def _builtin_names() -> str:
    import builtins
    return repr(sorted(n for n in dir(builtins) if n[0].islower() and not n.startswith("_")))


# Text changes made to a kos/office source before it is read, where a rewrite of the maths cannot do it.
# Each is a regular expression; one that matches nothing stops the generator (so a source change is noticed).
SOURCE_PATCHES = {
    "pack_calc": [(r"\bvars\b", "variables")],                    # a name the gate forbids, used as a plain variable
    "pack_more": [(r"(?m)^from kos\.exact import div$", "from qnum import qdiv as div")],      # exact division is qnum's
    "pack_devvc": [(r"(?m)^import builtins\n", ""),
                   (r"\{n for n in dir\(builtins\) if n\[0\]\.islower\(\) and not n\.startswith\(\"_\"\)\}",
                    "set(" + _builtin_names().replace("\\", "\\\\") + ")")],
}


class Mod:
    """One kos/office module, exactified, with what each top-level statement defines and refers to."""

    def __init__(self, name: str):
        self.name = name
        src = (OFFICE / f"{name}.py").read_text()
        for old, new in SOURCE_PATCHES.get(name, ()):
            src, n = re.subn(old, new, src)
            if not n:
                raise SystemExit(f"{name}: source patch matches nothing: {old[:60]!r}")
        tree = ast.parse(src)
        ex = Exactify()
        tree = ex.visit(tree)
        tree.body += ex.helpers
        ast.fix_missing_locations(tree)
        self.uses_qnum = ex.uses
        self.std_imports = ex.std_imports
        self.body = [s for s in tree.body if not (isinstance(s, ast.Expr) and isinstance(getattr(s, "value", None), ast.Constant)
                                                   and isinstance(s.value.value, str))]
        self.defs: dict = {}                # name -> [stmt index]
        self.sib_names: dict = {}           # local name -> (module, original name | None)
        self.updates: list = []             # (index, keys) of  TABLE.update({...})  at module level
        for i, s in enumerate(self.body):
            for n in self.bound(s):
                self.defs.setdefault(n, []).append(i)
            if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute) \
                    and s.value.func.attr == "update" and isinstance(s.value.func.value, ast.Name) \
                    and s.value.func.value.id in ("TOOLS", "S") and s.value.args and isinstance(s.value.args[0], ast.Dict):
                self.defs.setdefault(f"__update_{i}", []).append(i)
                self.updates.append((i, {k.value for k in s.value.args[0].keys if isinstance(k, ast.Constant)}))
            if isinstance(s, ast.ImportFrom) and s.level == 1:
                for a in s.names:
                    if s.module:
                        self.sib_names[a.asname or a.name] = (s.module, a.name)
                    else:
                        self.sib_names[a.asname or a.name] = (a.name, None)

    @staticmethod
    def bound(s) -> list:
        """Names a top-level statement defines at module level (not a comprehension's or a function's own)."""
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return [s.name]
        if isinstance(s, (ast.Import, ast.ImportFrom)):
            return [(a.asname or a.name.split(".")[0]) for a in s.names]
        out, stack = [], [s]
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                continue
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                out.append(n.name)
                continue
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                out += [(a.asname or a.name.split(".")[0]) for a in n.names]
                continue
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                out.append(n.id)
            if isinstance(n, (ast.Subscript, ast.Attribute)) and isinstance(n.ctx, ast.Store) and isinstance(n.value, ast.Name):
                out.append(n.value.id)                  # TOOLS["x"] = ...  adds to TOOLS
            stack.extend(ast.iter_child_nodes(n))
        if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute) \
                and isinstance(s.value.func.value, ast.Name):
            out.append(s.value.func.value.id)           # TABLE.update(...), TABLE.append(...)
        return out


_MODS: dict = {}
# Big lookup tables that are one statement each. An app keeps only the entries it names (by a string in its
# own arguments or a literal S["x"] in code it keeps); the rest would drag in every other app's code.
PRUNE = {("specs", "S"), ("workbench", "TOOLS")}


def view(m: str, i: int, keys: set):
    """Statement i of module m, with a prunable table cut down to ``keys``."""
    s = mod(m).body[i]
    if isinstance(s, ast.Assign) and keys is not None and len(s.targets) == 1 and isinstance(s.targets[0], ast.Subscript) \
            and isinstance(s.targets[0].value, ast.Name) and (m, s.targets[0].value.id) in PRUNE \
            and isinstance(s.targets[0].slice, ast.Constant) and isinstance(s.targets[0].slice.value, str) \
            and s.targets[0].slice.value not in keys:
        return None
    if isinstance(s, ast.Expr) and keys is not None and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute) \
            and s.value.func.attr == "update" and isinstance(s.value.func.value, ast.Name) \
            and s.value.func.value.id in ("TOOLS", "S") and s.value.args and isinstance(s.value.args[0], ast.Dict):
        s = copy.copy(s)
        call = copy.copy(s.value)
        d = call.args[0]
        pairs = [(k, v) for k, v in zip(d.keys, d.values) if not (isinstance(k, ast.Constant) and isinstance(k.value, str)) or k.value in keys]
        if not pairs:
            return None
        call.args = [ast.Dict([k for k, _ in pairs], [v for _, v in pairs])] + call.args[1:]
        s.value = call
        return s
    if isinstance(s, ast.Assign) and isinstance(s.value, ast.Dict) and keys is not None \
            and any(isinstance(t, ast.Name) and (m, t.id) in PRUNE for t in s.targets):
        s = copy.copy(s)
        pairs = [(k, v) for k, v in zip(s.value.keys, s.value.values)
                 if not (isinstance(k, ast.Constant) and isinstance(k.value, str)) or k.value in keys]
        s.value = ast.Dict([k for k, _ in pairs], [v for _, v in pairs])
    return s


def mod(name: str) -> Mod:
    if name not in _MODS:
        _MODS[name] = Mod(name)
    return _MODS[name]


def refs(node, own: Mod):
    """(plain names used, [(sibling module, attribute)] used through a module alias, sibling modules imported lazily)."""
    names, via, lazy = set(), [], []
    bases = {id(n.value) for n in ast.walk(node) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)}
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            names.add(n.id)
            if n.id.startswith("_sibling_"):
                lazy.append((n.id[len("_sibling_"):], None))
            elif id(n) not in bases and n.id in own.sib_names and own.sib_names[n.id][1] is None:
                lazy.append((own.sib_names[n.id][0], None))          # the module alias used on its own: all of it
        elif isinstance(n, ast.ImportFrom) and n.level == 1:
            for a in n.names:
                lazy.append((n.module, a.name) if n.module else (a.name, None))
        elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
            via.append((n.value.id, n.attr))
    return names, via, lazy


def shake(roots: list, keys=None) -> dict:
    """roots: [(module, name)] -> {module: set of top-level statement indexes to keep}. ``name`` None = the whole module."""
    keep: dict = {}
    todo = list(roots)
    seen = set()

    def need(m, name):
        if (m, name) not in seen:
            seen.add((m, name))
            todo.append((m, name))

    while todo:
        m, name = todo.pop()
        M = mod(m)
        if name is None:
            for n in list(M.defs):
                need(m, n)
            continue
        for i in M.defs.get(name, ()):
            if i in keep.setdefault(m, set()) and (m, name) in seen:
                pass
            s = view(m, i, keys)
            if s is None:
                continue
            keep.setdefault(m, set()).add(i)
            if isinstance(s, (ast.Import, ast.ImportFrom)):
                if isinstance(s, ast.ImportFrom) and s.level == 1:
                    for a in s.names:
                        if (a.asname or a.name) == name and s.module:
                            need(s.module, a.name)
                continue
            names, via, lazy = refs(s, M)
            for sm, sn in lazy:
                need(sm, sn)
            for n in names:
                if n in M.defs:
                    need(m, n)
            for base, attr in via:
                tgt = M.sib_names.get(base)
                if tgt and tgt[1] is None:
                    need(tgt[0], attr)
    return keep


def emit(m: str, idxs: set, kept_names: dict, keys=None, emitted=frozenset()) -> str:
    """Source of one module with only the kept statements, flat imports, and the exact-maths import."""
    M = mod(m)
    body = []
    future = [s for s in M.body if isinstance(s, ast.ImportFrom) and s.module == "__future__"]
    mods_needed = set()
    for i, s in enumerate(M.body):
        if i not in idxs or s in future:
            continue
        s = view(m, i, keys)
        if s is None:
            continue
        s = copy.deepcopy(s)
        if isinstance(s, ast.ImportFrom) and s.level == 1:
            wanted = [a for a in s.names if (a.asname or a.name) in kept_names.get(m, set())]
            if s.module:
                wanted = [a for a in wanted if a.name in kept_names.get(s.module, set())]
                if not wanted:
                    continue
                s = ast.ImportFrom(s.module, wanted, 0)
            else:
                wanted = [a for a in wanted if a.name in emitted]
                if not wanted:
                    continue
                s = ast.Import([ast.alias(a.name, a.asname) for a in wanted])
        body.append(s)

    class Flat(ast.NodeTransformer):
        def visit_ImportFrom(self, node):
            if node.level == 1:
                if node.module:
                    return ast.copy_location(ast.ImportFrom(node.module, node.names, 0), node)
                return ast.copy_location(ast.Import([ast.alias(a.name, a.asname) for a in node.names]), node)
            return node

        def visit_FunctionDef(self, node):
            self.generic_visit(node)
            if not node.body:
                node.body = [ast.Pass()]
            return node
    tree = ast.Module(body=body, type_ignores=[])
    tree = Flat().visit(tree)
    head = []
    if future:
        head.append(ast.ImportFrom("__future__", [ast.alias("annotations")], 0))
    uses = M.uses_qnum
    for s in ast.walk(tree):
        if isinstance(s, ast.Name) and s.id == "qnum":
            uses = True
    if uses:
        head.append(ast.Import([ast.alias("qnum")]))
    for top in sorted(M.std_imports):
        head.append(ast.Import([ast.alias(top)]))
    # lazy sibling helpers made from __import__("kos.office.X")
    for s in ast.walk(tree):
        if isinstance(s, ast.Name) and s.id.startswith("_sibling_"):
            sib = s.id[len("_sibling_"):]
            mods_needed.add(sib)
    for sib in sorted(mods_needed):
        head.append(ast.parse(f"def _sibling_{sib}():\n    import {sib}\n    return {sib}\n").body[0])
    tree.body = head + tree.body
    for s in ast.walk(tree):
        pass
    ast.fix_missing_locations(tree)
    return ast.unparse(tree) + "\n"


# --------------------------------------------------------------------- entries ----
def catalog_builder(kind: str):
    """(expression source, names it uses from catalog.py) for BUILD[kind]."""
    cat = ast.parse((OFFICE / "catalog.py").read_text())
    for s in cat.body:
        if isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "BUILD" for t in s.targets):
            for k, v in zip(s.value.keys, s.value.values):
                if isinstance(k, ast.Constant) and k.value == kind:
                    return v
    raise Blocked(f"no builder for kind {kind!r}")


def pack_make(pack: str, index: int, total: int):
    tree = ast.parse((OFFICE / f"{pack}.py").read_text())
    for s in tree.body:
        is_entries = (isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ENTRIES" for t in s.targets)) \
            or (isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name) and s.target.id == "ENTRIES")
        if is_entries and isinstance(s.value, ast.List):
            els = s.value.elts
            if len(els) != total or not all(isinstance(c, ast.Call) for c in els):
                raise Blocked("entries are not a plain list of app(...) calls")
            call = els[index]
            if not (isinstance(call.func, ast.Name) and call.func.id == "app"):
                return ("call", call)                   # a helper builds the entry: run the same call
            if len(call.args) >= 2:
                return call.args[1]
            for kw in call.keywords:
                if kw.arg == "make":
                    return kw.value
            raise Blocked("no make function")
    raise Blocked("no ENTRIES list")


def free_names(expr) -> set:
    bound = set()
    for n in ast.walk(expr):
        if isinstance(n, ast.Lambda):
            bound |= {a.arg for a in n.args.args}
        if isinstance(n, (ast.comprehension,)):
            for t in ast.walk(n.target):
                if isinstance(t, ast.Name):
                    bound.add(t.id)
    return {n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} - bound


def literal(v):
    try:
        if ast.literal_eval(repr(v)) == v:
            return repr(v)
    except (ValueError, SyntaxError):
        pass
    raise Blocked("entry arguments are not plain data")


ENTRY_FIELDS = ("title", "kind", "scope", "note", "name", "network", "graphical", "owns", "uses", "services", "system")


def all_entries() -> list:
    """(entry, module the builder lives in, builder expression)."""
    from kos.office.catalog import CATALOG
    from kos.office.packs import PACKS
    from kos.office.pack_system import ENTRIES as SYSTEM
    import importlib
    out = []
    for e in CATALOG:
        out.append((e, "catalog", None, 0, 0))
    for p in PACKS + ["pack_system"]:
        ents = importlib.import_module("kos.office." + p).ENTRIES
        for i, e in enumerate(ents):
            out.append((e, p, None, i, len(ents)))
    seen, res = set(), []
    for e, m, _x, i, n in out:
        if e.name not in seen:
            seen.add(e.name)
            res.append((e, m, i, n))
    return res


SHELL = '''"""@NAME@ - a screen that says what the app is for and why it cannot do it.

Generated by suite/split.py from the catalog entry; change the entry, not this file."""

from kos.sdk import App

TITLE = @TITLE@
LINES = @LINES@


def main():
    app = App()
    top = 0
    for ev in app.events():
        if ev["cmd"] == "key":
            k = ev["key"]
            if k == "escape":
                app.exit(0)
                return
            if k == "down" and top < len(LINES) - 1:
                top += 1
            elif k == "up" and top > 0:
                top -= 1
        if ev["cmd"] != "pointer":
            h = app.height if isinstance(app.height, int) and app.height > 8 else 24
            app.screen(TITLE, LINES[top:top + h - 4], status="up/down scroll   Esc leave")
'''


def shell_files(e) -> dict:
    """An app for a catalog entry whose job KOS cannot do (scope "none"): it says so and does nothing else."""
    import textwrap
    w = lambda t: textwrap.wrap(t, 70, initial_indent="  ", subsequent_indent="  ")  # noqa: E731
    lines = [""] + w("This app is a screen only. It does not do its job, and it does not pretend to.")
    lines += [""] + w("App: " + e.title + ".") + [""] + w("Why it cannot: " + (e.note or "no reason recorded."))
    app_py = SHELL.replace("@NAME@", e.name).replace("@TITLE@", repr(e.title)).replace("@LINES@", repr(lines))
    man = manifest(e)
    man["permissions"] = []
    for k in ("services", "network"):
        man.pop(k, None)
    files = {"app.py": app_py, "manifest.json": json.dumps(man, indent=2) + "\n"}
    bad = gate(app_py, "app.py", frozenset({"app"}))
    if bad:
        raise Blocked("; ".join(bad[:3]))
    return files


# Entries that cannot be copied as they are: the same app with the part that needs the OS taken out.
CHANGED = {"endpoint-protection-system": ({"tools": ["dlp"]},
           "Scans pasted content for sensitive data (cards, keys, personal ids). The malware scan stays in the OS's Scanner "
           "app because it needs the OS's scanner rules. It cannot see or protect a computer's files or processes.")}
SPECIAL = SUITE / "special"                  # hand-written apps: Script Editor, Terminal


def build_app(e, home: str, index: int, total: int) -> dict:
    """{file name: text} for one app, or raise Blocked."""
    if e.name in CHANGED:
        e = copy.copy(e)
        e.args, e.note = dict(CHANGED[e.name][0]), CHANGED[e.name][1]
    if (SPECIAL / (e.name + ".py")).is_file():
        text = (SPECIAL / (e.name + ".py")).read_text()
        bad = gate(text, "app.py", frozenset({"app"}))
        if bad:
            raise Blocked("; ".join(bad[:3]))
        man = manifest(e)
        man["permissions"] = ["storage"] if "vault_put" in text else []
        man["description"] = text.split("\n")[0].rstrip(".").split(" - ", 1)[-1][:200] if " - " in text.split("\n")[0] else man["description"]
        for k in ("services", "network", "system"):
            man.pop(k, None)
        return {"app.py": text, "manifest.json": json.dumps(man, indent=2) + "\n"}
    if e.scope == "none":
        return shell_files(e)
    if home == "catalog":
        expr = catalog_builder(e.kind)
        args = literal(e.args)
        home_mod = "catalog"
    else:
        expr = pack_make(home, index, total)
        args = "{}"
        home_mod = home
    whole_call = None
    if isinstance(expr, tuple):
        whole_call, expr = expr[1], expr[1]
    M = mod(home_mod)
    direct = []                              # (module, name) the builder reaches through a module alias

    class Unalias(ast.NodeTransformer):
        def visit_Attribute(self, node):
            self.generic_visit(node)
            if isinstance(node.value, ast.Name) and M.sib_names.get(node.value.id, (None, 1))[1] is None \
                    and node.value.id in M.sib_names:
                direct.append((M.sib_names[node.value.id][0], node.attr))
                return ast.copy_location(ast.Name(node.attr, ast.Load()), node)
            return node
    expr = Unalias().visit(copy.deepcopy(expr))
    used = free_names(expr)
    wanted = sorted(n for n in used if n in M.defs)
    fields = {f: getattr(e, f, None) for f in ENTRY_FIELDS}
    fields = {k: v for k, v in fields.items() if v is not None}
    entry_src = "_Entry(" + ", ".join(f"{k}={literal(v)}" for k, v in fields.items()) + f", args={args})"
    builder_src = ast.unparse(expr)
    if whole_call is not None:
        entry_src = ast.unparse(whole_call)
        builder_src = "lambda host, e: e.args['make'](host, e)"
    main_src = (
        "from kos.sdk import App\n"
        "from ui import AppHost, run\n"
        + (f"from {home_mod} import {', '.join(wanted)}\n" if wanted else "")
        + "".join(f"from {m_} import {n_}\n" for m_, n_ in sorted(set(direct)))
        + "\n\nclass _Entry:\n    def __init__(self, **kw):\n        self.__dict__.update(kw)\n\n\n"
        "def main():\n    host = AppHost(App(" + ("pages=True" if _pages(e) else "") + "))\n"
        f"    e = {entry_src}\n"
        f"    root = ({builder_src})(host, e)\n"
        "    run(host, root)\n")
    # treat app.py as a module: exactify it, find its needs, then shake the engine
    ex = Exactify()
    tree = ex.visit(ast.parse(main_src))
    ast.fix_missing_locations(tree)
    roots = [("ui", "AppHost"), ("ui", "run")] + [(home_mod, n) for n in wanted] + sorted(set(direct))
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
            pass
    keys = {x for x in ast.walk(ast.parse(args, mode="eval")) if isinstance(x, ast.Constant) and isinstance(x.value, str)}
    keys = {x.value for x in keys}
    allmods = [p.stem for p in sorted(OFFICE.glob("*.py")) if p.stem != "__init__"]
    while True:
        extra = [(m_, f"__update_{i_}") for m_ in allmods for i_, ks in mod(m_).updates if ks & keys]
        keep = shake(roots + extra, keys)
        side = sorted({m_ for m_, _ in extra})
        found = set()
        for m, idx in keep.items():
            for i in idx:
                for x in ast.walk(view(m, i, keys) or ast.Pass()):
                    if isinstance(x, ast.Subscript) and isinstance(x.value, ast.Name) and x.value.id in ("S", "TOOLS") \
                            and isinstance(x.slice, ast.Constant) and isinstance(x.slice.value, str):
                        found.add(x.slice.value)
        if found <= keys:
            break
        keys |= found
    for m, idx in keep.items():
        for i in idx:
            for x in ast.walk(mod(m).body[i]):
                if isinstance(x, ast.ImportFrom) and x.level >= 2:
                    raise Blocked(f"needs OS code (kos.{x.module}); an app may import only kos.sdk")
    files = {}
    kept_names = {m: {n for n, ixs in mod(m).defs.items() if set(ixs) & idx} for m, idx in keep.items()}
    for m, idx in sorted(keep.items()):
        files[f"{m}.py"] = emit(m, idx, kept_names, keys, frozenset(keep))
    # app.py: its imports were written flat already
    pre = ([ast.Import([ast.alias("qnum")])] if ex.uses else []) + [ast.Import([ast.alias(m_)]) for m_ in side]
    main_text = ast.unparse(ast.Module(pre + tree.body, []))
    files["app.py"] = main_text + "\n"
    if any("qnum" in t for t in files.values()):
        files["qnum.py"] = (ENGINE / "qnum.py").read_text()
    files["manifest.json"] = json.dumps(manifest(e), indent=2) + "\n"
    for n, t in files.items():
        if n.endswith(".py"):
            for x in ast.walk(ast.parse(t)):
                names = [a.name for a in x.names] if isinstance(x, ast.Import) else [x.module or ""] if isinstance(x, ast.ImportFrom) else []
                for nm in names:
                    if nm.split(".")[0] == "kos" and nm != "kos.sdk":
                        raise Blocked(f"needs OS code ({nm}); an app may import only kos.sdk")
    local = frozenset(n[:-3] for n in files if n.endswith(".py"))
    bad = []
    for n, t in files.items():
        if n.endswith(".py"):
            bad += gate(t, n, local)
    if bad:
        raise Blocked("; ".join(sorted(set(re.sub(r"^[^:]+:\d+: ", "", b) for b in bad))[:6]) + f" ({len(bad)} places)")
    return files


# ---------------------------------------------------------------------- commands ----
def run_all(names=None):
    done, blocked = {}, {}
    for e, home, i, n in all_entries():
        if names and e.name not in names:
            continue
        try:
            done[e.name] = build_app(e, home, i, n)
        except Blocked as ex:
            blocked[e.name] = str(ex)
        except Exception as ex:      # a generator bug is a failure, not a quiet skip
            blocked[e.name] = f"generator error: {type(ex).__name__}: {ex}"
    return done, blocked


def write(names=None):
    done, blocked = run_all(names)
    for name, files in done.items():
        d = APPS / name
        d.mkdir(parents=True, exist_ok=True)
        for old in d.glob("*.py"):
            if old.name not in files:
                old.unlink()
        for n, text in files.items():
            (d / n).write_text(text)
    import shutil
    for name in blocked:                       # an app that used to pass and now does not must not linger
        if (APPS / name / "app.py").is_file() and (APPS / name / "manifest.json").is_file():
            shutil.rmtree(APPS / name)
    print(f"wrote {len(done)} apps, blocked {len(blocked)}")
    return done, blocked


def check(done=None) -> int:
    done = done if done is not None else run_all()[0]
    bad = [f"{a}/{n}" for a, fs in done.items() for n, t in fs.items()
           if not (APPS / a / n).is_file() or (APPS / a / n).read_text() != t]
    print("\n".join(f"differs: {b}" for b in bad) or "ok")
    return 1 if bad else 0


def report() -> None:
    done, blocked = run_all()
    for n in sorted(done):
        print(f"ok       {n}  ({sum(len(t.splitlines()) for f, t in done[n].items() if f.endswith('.py'))} lines)")
    for n, why in sorted(blocked.items()):
        print(f"blocked  {n}: {why}")


def list_md() -> str:
    """docs/CATALOG_APP_LIST.md: every catalog entry, and where its code lives now."""
    done, blocked = run_all()
    rows = all_entries()
    out = ["# Apps in CATALOG.md", "",
           "Generated by `python3 suite/split.py list`. **Home** says where each app's code lives: `apps/NAME` is its own "
           "folder (rule 6); anything else says why it has none.", "",
           f"{len(rows)} entries: {len(done)} have their own folder, "
           f"{sum(1 for e, *_ in rows if e.scope != 'none' and e.name in blocked)} are built but cannot be proven, "
           f"{sum(1 for e, *_ in rows if e.scope == 'none')} of them are screens only (scope `none`: they say what the app is for "
           "and why KOS cannot do it, and do nothing else).", "",
           "| # | Product | App id | Scope | Home |", "|---|---|---|---|---|"]
    for i, (e, *_rest) in enumerate(rows, 1):
        if e.name in done:
            home = f"`apps/{e.name}`" + (" (screen only)" if e.scope == "none" else "")
        elif e.scope == "none":
            home = "not built"
        else:
            home = "blocked: " + blocked.get(e.name, "?").split(" (")[0]
        out.append(f"| {i} | {e.title} | `{e.name}` | {e.scope} | {home} |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "write": write(set(sys.argv[2:]) or None)
    elif cmd == "check": sys.exit(check())
    elif cmd == "report": report()
    elif cmd == "list": (ROOT / "docs" / "CATALOG_APP_LIST.md").write_text(list_md())
    else: raise SystemExit(__doc__)
