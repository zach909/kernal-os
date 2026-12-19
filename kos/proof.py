"""The proof gate: a program that carries no valid proof does not run.

Two rules, enforced here and nowhere else:

1. **No decimals.** Code in an app uses whole numbers only: no float or complex
   literals, no ``float``/``complex``/``Decimal``/``Fraction``, no ``/`` or ``/=``
   (use ``//``), no float-returning ``math`` functions, no clock or random calls
   that return a float.
2. **Nothing runs unproven.** Every ``.kapp`` ships ``proof.json``. At install and
   again at every launch the OS re-derives the proof from the zip's own bytes and
   compares. Any difference, any missing file, any rule broken, any ``.py`` file
   that does not compile, or a native binary (which cannot be checked) means the app
   is refused. The proof is never trusted: it is recomputed. It only names what was
   checked, so a change shows up as a mismatch.

What this is, honestly: a *static check against a fixed rule set, plus a successful
compile*, bound to the exact bytes. It is not a formal proof that an app is secure
or correct. It proves "this code has none of the forbidden constructs and compiles",
and the OS still sandboxes it. See the README gaps table for what it does not cover.

This module uses whole numbers only, by its own rule.
"""

from __future__ import annotations

import ast
import hashlib
import json
import sys

from .kapp import KApp, KAppError

PROOF_FILE = "proof.json"
PERMISSIONS_FILE = "permissions.json"      # kos/capability.py; named here so the boot check imports nothing more
CLAIMS_FILE = "claims.json"         # kos/claims.py: what the app proves about its own functions
VERIFIER = 3                       # bump when the rules change: old proofs then stop being valid
MAX_SOURCE = 4 << 20

# Verifier 2 (2026-12-12) closed ways around verifier 1 that a test now holds shut
# (tests/test_proof.py TestVerifier2Holes): an import alias (``import math as m; m.sqrt``),
# the ``__builtins__`` name, dunder attributes in general (``(1).__truediv__(2)``,
# ``().__class__``), ``getattr`` with a built string, ``sys.modules['builtins'].eval``,
# ``operator.truediv``, ``types.FunctionType`` (code made at run time), ``os.system`` and the
# ``exec*``/``spawn*`` family (code run with no proof behind it), ``x ** -1``, the float
# ``st_mtime`` fields, and a format string that reaches an attribute (``"{0.__globals__}".format(f)``).
# Verifier 3 (2026-12-15) adds claims (kos/claims.py): an app's claims.json is bound into the proof by
# its hash and every claim must hold for every input of its domain, checked at pack, install and launch.
# It also refuses any reach for the claims checker itself (``kos.probe``), which runs in the app's process.
# Still not seen (README gaps table): ``json.loads`` of a number with a point, ``getattr`` with a
# name built at run time, ``x ** n`` with n negative at run time.

# Names that mean a decimal (or code made at run time, which no static check can see).
BANNED_NAMES = frozenset({"float", "complex", "Decimal", "Fraction", "eval", "exec", "compile",
                          "__import__", "breakpoint", "globals", "locals", "vars", "__builtins__",
                          "__loader__", "__spec__", "__build_class__"})
# Attributes that reach out of the language's own guard rails. Every dunder attribute is refused
# unless it is in DUNDER_OK, so this list is the non-dunder ones: frames, code objects, tracebacks.
BANNED_ATTRS = frozenset({"__subclasses__", "__globals__", "__builtins__", "__code__", "__closure__",
                          "__mro__", "__bases__", "__loader__", "__spec__",
                          "f_globals", "f_locals", "f_builtins", "f_back", "f_code", "tb_frame", "tb_next",
                          "gi_frame", "gi_code", "cr_frame", "cr_code", "ag_frame", "ag_code",
                          "co_code", "co_consts", "_getframe", "st_atime", "st_mtime", "st_ctime",
                          "st_birthtime", "format_map"})
# Dunder attributes and names an app may use: the ones that cannot make a decimal or reach code.
DUNDER_OK = frozenset({"__init__", "__name__", "__doc__", "__qualname__", "__module__", "__all__",
                       "__version__", "__file__", "__enter__", "__exit__", "__iter__", "__next__",
                       "__len__", "__repr__", "__str__", "__eq__", "__ne__", "__lt__", "__le__",
                       "__gt__", "__ge__", "__hash__", "__contains__", "__getitem__", "__setitem__",
                       "__delitem__", "__bool__", "__post_init__", "__slots__", "__add__", "__sub__",
                       "__mul__", "__floordiv__", "__mod__", "__neg__", "__abs__", "__int__",
                       "__index__", "__author__", "__main__", "__annotations__", "__dataclass_fields__",
                       "__new__", "__copy__", "__deepcopy__", "__format__", "__del__", "__call__",
                       "__getattr__", "__radd__", "__rmul__", "__rsub__", "__rfloordiv__", "__rmod__",
                       "__pos__", "__invert__", "__and__", "__or__", "__xor__", "__lshift__",
                       "__rshift__", "__pow__", "__divmod__", "__round__", "__trunc__", "__floor__",
                       "__ceil__", "__missing__", "__reversed__", "__sizeof__", "__class_getitem__"})
# ``__dict__`` reaches a module's globals (and so ``__builtins__``) when its owner is a module or a
# function, so it is allowed only as ``self.__dict__`` in a file that never rebinds ``self``.
# Modules that hold decimals, or load code by name, or leave the sandbox's rules behind.
BANNED_MODULES = frozenset({"decimal", "fractions", "cmath", "statistics", "ctypes", "_ctypes",
                            "importlib", "imp", "marshal", "pickle", "shelve", "subprocess",
                            "multiprocessing", "code", "codeop", "runpy", "builtins",
                            "gc", "inspect", "zipimport", "pkgutil", "copyreg", "pty", "_thread",
                            "timeit", "trace", "pdb", "bdb", "cProfile", "profile", "_posixsubprocess",
                            "_xxsubinterpreters", "_interpreters"})
MATH_WHOLE = frozenset({"gcd", "lcm", "isqrt", "comb", "perm", "factorial", "prod"})
FLOAT_CALLS = {"time": frozenset({"time", "monotonic", "perf_counter", "process_time", "thread_time"}),
               "random": frozenset({"random", "uniform", "gauss", "normalvariate", "triangular",
                                    "betavariate", "expovariate", "lognormvariate", "vonmisesvariate",
                                    "paretovariate", "weibullvariate"})}
# Members of allowed modules that make a decimal, run code that carries no proof, or reach the
# interpreter's own tables. Checked through any import alias and through getattr with a literal.
BANNED_MEMBERS = {
    "operator": frozenset({"truediv", "itruediv", "attrgetter", "methodcaller"}),
    "sys": frozenset({"modules", "_getframe", "settrace", "setprofile", "meta_path", "path_hooks",
                      "path_importer_cache", "addaudithook", "breakpointhook", "float_info"}),
    "os": frozenset({"system", "popen", "fork", "forkpty", "execl", "execle", "execlp", "execlpe",
                     "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
                     "spawnv", "spawnve", "spawnvp", "spawnvpe", "posix_spawn", "posix_spawnp",
                     "fexecve", "getloadavg", "times"}),
    "types": frozenset({"FunctionType", "LambdaType", "CodeType", "MethodType", "ModuleType",
                        "BuiltinFunctionType", "FrameType", "TracebackType"}),
    "string": frozenset({"Formatter"}),
    "functools": frozenset({"partialmethod"}),
    "kos": frozenset({"probe"}),       # the claims checker runs in the app's process: hands off
}
DYNAMIC_ATTR = frozenset({"getattr", "setattr", "delattr", "hasattr"})
# getattr/hasattr with a name built at run time is allowed (proxies need it): the check cannot see
# which attribute it reads, so the app's runtime guard (loader._BOOTSTRAP) stands behind it. A
# literal name is checked like ``obj.name``.
DECIMAL_TYPES = ("float", "complex")      # by name: this file may not name the types either
STDLIB = frozenset(sys.stdlib_module_names)
TRUSTED_OS_PACKAGE = "kos"        # OS code the app imports; not covered by the app's proof (a gap)


class ProofError(KAppError):
    """The app has no valid proof. It is not installed and does not run."""


def _dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def _format_reaches_attr(text: str) -> bool:
    """A str.format field such as ``{0.__globals__}`` or ``{x._y}`` reads a hidden attribute by name."""
    depth, field = 0, []
    for ch in text:
        if ch == "{":
            depth, field = depth + 1, []
        elif ch == "}":
            name = "".join(field).split("!")[0].split(":")[0]
            if depth and "._" in name:
                return True
            depth = max(0, depth - 1)
        elif depth:
            field.append(ch)
    return False


def _member_banned(module: str, member: str) -> str:
    """Why ``module.member`` is refused, or ``""``."""
    top = module.split(".")[0]
    if top == "math" and member not in MATH_WHOLE:
        return f"math.{member} is not a whole-number function"
    if member in FLOAT_CALLS.get(top, ()):
        return f"{top}.{member} returns a decimal"
    if member in BANNED_MEMBERS.get(top, ()):
        return f"{top}.{member} is not allowed"
    return ""


def violations(source: bytes, filename: str, local_modules: frozenset = frozenset()) -> list:
    """Every rule the source breaks, as ``"file:line: what"``. Empty means none."""
    if len(source) > MAX_SOURCE:
        return [f"{filename}: source too large to check"]
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError) as e:
        return [f"{filename}: does not compile ({e})"]
    out: list = []

    def bad(node, what: str) -> None:
        out.append(f"{filename}:{getattr(node, 'lineno', 0)}: {what}")

    # Pass 1: every name an import binds, to the module (or module member) it stands for, so an
    # alias (``import math as m``, ``from time import time as now``) is checked like the original.
    modules: dict = {}           # local name -> module path
    members: dict = {}           # local name -> (module, member)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    modules[a.asname] = a.name
                else:
                    modules[a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                if a.name != "*":
                    members[a.asname or a.name] = (node.module, a.name)
                    modules.setdefault(a.asname or a.name, f"{node.module}.{a.name}")

    def module_of(expr) -> str:
        if isinstance(expr, ast.Name):
            if expr.id in members:
                return f"{members[expr.id][0]}.{members[expr.id][1]}"
            return modules.get(expr.id, "")
        if isinstance(expr, ast.Attribute):
            base = module_of(expr.value)
            return f"{base}.{expr.attr}" if base else ""
        return ""

    self_rebound = any(isinstance(n, ast.Name) and n.id == "self" and isinstance(n.ctx, ast.Store)
                       for n in ast.walk(tree))

    def check_attr(node, base_expr, attr: str) -> None:
        if attr in BANNED_ATTRS:
            bad(node, f"attribute '{attr}' is not allowed")
        elif attr == "__dict__":
            if not (isinstance(base_expr, ast.Name) and base_expr.id == "self" and not self_rebound):
                bad(node, "attribute '__dict__' is allowed only as self.__dict__")
        elif _dunder(attr) and attr not in DUNDER_OK:
            bad(node, f"attribute '{attr}' is not allowed")
        mod = module_of(base_expr)
        if mod:
            # ``os.path.x`` is checked as a member of ``os``, ``math.x`` of ``math``.
            why = _member_banned(mod, attr) if "." not in mod else _member_banned(mod.split(".")[0], attr) \
                if mod.split(".")[0] in ("math", "time", "random", "operator", "sys", "os", "types") \
                and mod.split(".")[1:2] != ["path"] else _member_banned(mod, attr)
            if why:
                bad(node, why)

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            if type(node.value).__name__ in DECIMAL_TYPES:
                bad(node, "decimal literal (use whole numbers)")
            elif isinstance(node.value, str) and _format_reaches_attr(node.value):
                bad(node, "a format field that reads an attribute by name is not allowed")
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            bad(node, "'/' makes a decimal (use '//')")
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow) \
                and isinstance(node.right, ast.UnaryOp) and isinstance(node.right.op, ast.USub) \
                and isinstance(node.right.operand, ast.Constant):
            bad(node, "a negative power makes a decimal")
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div):
            bad(node, "'/=' makes a decimal (use '//=')")
        elif isinstance(node, ast.Name):
            if node.id in BANNED_NAMES:
                bad(node, f"'{node.id}' is not allowed")
            elif node.id in members and isinstance(node.ctx, ast.Load):
                why = _member_banned(*members[node.id])
                if why:
                    bad(node, why)
        elif isinstance(node, ast.Attribute):
            check_attr(node, node.value, node.attr)
        elif isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else ""
            if name in DYNAMIC_ATTR:
                lit = node.args[1] if len(node.args) > 1 else None
                if isinstance(lit, ast.Constant) and isinstance(lit.value, str):
                    check_attr(node, node.args[0], lit.value)

            if isinstance(fn, ast.Attribute) and fn.attr == "format" \
                    and not isinstance(fn.value, ast.Constant) and _formatish(fn.value):
                bad(node, "str.format on a string not written out is not allowed (it reads attributes)")
        elif isinstance(node, ast.Import):
            for a in node.names:
                _module(node, a.name, local_modules, out, filename)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                bad(node, "relative imports are not allowed")
            elif node.module:
                _module(node, node.module, local_modules, out, filename)
                for a in node.names:
                    if a.name in BANNED_NAMES or (_dunder(a.name) and a.name not in DUNDER_OK):
                        bad(node, f"'{a.name}' is not allowed")
                    elif a.name == "*" and node.module.split(".")[0] in ("math", "time", "random",
                                                                       *BANNED_MEMBERS):
                        bad(node, f"'from {node.module} import *' hides what is used")
                    else:
                        why = _member_banned(node.module, a.name)
                        if why:
                            bad(node, why)
    return out


def _formatish(expr) -> bool:
    """True for a receiver that is plainly a string built at run time (a str() call, a join, a
    concatenation, an f-string): ``.format`` on those can read attributes the check cannot see."""
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "str":
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "join":
        return True
    return False


def decimal_uses(source: bytes) -> int:
    """How many places in ``source`` make or name a decimal. The OS's own code is held to a
    ratchet on this number (tests/test_proof.py): it may fall, never rise."""
    n = 0
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and type(node.value).__name__ in DECIMAL_TYPES:
            n += 1
        elif isinstance(node, (ast.BinOp, ast.AugAssign)) and isinstance(node.op, ast.Div):
            n += 1
        elif isinstance(node, ast.Name) and node.id in ("float", "complex"):
            n += 1
    return n


def _module(node, name: str, local: frozenset, out: list, filename: str) -> None:
    top = name.split(".")[0]
    line = getattr(node, "lineno", 0)
    if name == "kos.probe" or name.startswith("kos.probe."):
        out.append(f"{filename}:{line}: module 'kos.probe' is not allowed (it checks the app's claims)")
    elif top in BANNED_MODULES:
        out.append(f"{filename}:{line}: module '{top}' is not allowed")
    elif top not in STDLIB and top != TRUSTED_OS_PACKAGE and top not in local:
        out.append(f"{filename}:{line}: module '{top}' is not standard, not the OS's, and not in the app")


def _local_modules(app_names) -> frozenset:
    return frozenset(n.split("/")[0].removesuffix(".py") for n in app_names if n.endswith(".py"))


UNCHECKABLE_SUFFIXES = (".so", ".pyc", ".pyo", ".pyd", ".dll", ".dylib", ".exe")


def _unchecked_code(names_and_heads) -> list:
    """Compiled code cannot be checked by reading it, so a Python app may not carry any: an ELF
    binary (whatever its name) or a compiled-code file would run with no proof behind it."""
    return [f"{n}: compiled code cannot be checked, so it cannot ship in an app"
            for n, head in names_and_heads
            if head.startswith(b"\x7fELF") or n.lower().endswith(UNCHECKABLE_SUFFIXES)]


def _sources(app: KApp) -> dict:
    return {n: app.read(n, limit=MAX_SOURCE + 1) for n in app.names() if n.endswith(".py")}


def derive(app: KApp) -> tuple:
    """``(proof dict, violations)`` computed from the app's own bytes."""
    if app.manifest.runtime != "python":
        return {}, [f"{app.manifest.name}: a native program cannot be checked, so it cannot run"]
    sources = _sources(app)
    if not sources:
        return {}, [f"{app.manifest.name}: no Python source to check"]
    local = _local_modules(sources)
    found: list = _unchecked_code((n, app.read(n, limit=1 << 30)[:4]) for n in app.names())
    files = {}
    for name in sorted(sources):
        data = sources[name]
        found += violations(data, name, local)
        files[name] = hashlib.sha256(data).hexdigest()
    proof = {"format": 1, "verifier": VERIFIER, "files": files}
    if CLAIMS_FILE in app.names():
        from . import claims      # lazy: the boot-time core check (kos-boot) needs only this file
        raw = app.read(claims.CLAIMS_FILE, limit=1 << 20)
        found += claims.static_problems({**sources, claims.CLAIMS_FILE: raw})
        proof["claims"] = claims.digest(raw)
    if PERMISSIONS_FILE in app.names():
        raw = app.read(PERMISSIONS_FILE, limit=1 << 20)
        found += _permission_problems(raw)
        proof["permissions"] = hashlib.sha256(raw).hexdigest()
    return proof, found


def make_proof(files: dict, runtime: str, name: str) -> bytes:
    """The proof.json for a source tree (``files``: relative path -> bytes), or raise
    ProofError saying every rule broken. Used by ``pack``; the OS never trusts the result."""
    if runtime != "python":
        raise ProofError(f"{name}: a native program cannot be checked, so it cannot run")
    sources = {n: d for n, d in files.items() if n.endswith(".py")}
    if not sources:
        raise ProofError(f"{name}: no Python source to check")
    local = _local_modules(sources)
    found: list = _unchecked_code((n, d[:4]) for n, d in files.items())
    for n in sorted(sources):
        found += violations(sources[n], n, local)
    if CLAIMS_FILE in files:
        from . import claims
        found += claims.static_problems(files)
    if PERMISSIONS_FILE in files:
        found += _permission_problems(files[PERMISSIONS_FILE])
    if found:
        raise ProofError(f"{name}: cannot be proven, so it cannot be packed:\n  " + "\n  ".join(found))
    proof = {"format": 1, "verifier": VERIFIER,
             "files": {n: hashlib.sha256(sources[n]).hexdigest() for n in sorted(sources)}}
    if CLAIMS_FILE in files:
        proof["claims"] = hashlib.sha256(files[CLAIMS_FILE]).hexdigest()
    if PERMISSIONS_FILE in files:
        proof["permissions"] = hashlib.sha256(files[PERMISSIONS_FILE]).hexdigest()
    return json.dumps(proof, sort_keys=True, indent=1).encode()


def _permission_problems(raw: bytes) -> list:
    """An app's per-command permission file (kos/capability.py) must be valid to be proven: levels,
    no wildcards, no writing below the app's level. Its bytes are then bound into the proof."""
    from . import capability       # lazy: the boot-time core check needs only this file
    try:
        capability.parse(raw)
    except capability.CapabilityError as e:
        return [f"{PERMISSIONS_FILE}: {e}"]
    return []


def _no_decimal(token: str):
    raise ValueError("decimal in proof")


def require(app: KApp, paths=None) -> None:
    """Refuse (ProofError) unless the app carries a proof that the bytes in hand reproduce, and
    every claim it makes holds for every input (kos/claims.py: this runs the app's code, sandboxed,
    so it comes last, after every static check passed)."""
    name = app.manifest.name
    if PROOF_FILE not in app.names():
        raise ProofError(f"{name}: no {PROOF_FILE}. An app that cannot show a proof does not run")
    try:
        claimed = json.loads(app.read(PROOF_FILE, limit=1 << 20), parse_float=_no_decimal,
                             parse_constant=_no_decimal)
    except (ValueError, KAppError):
        raise ProofError(f"{name}: {PROOF_FILE} is not valid") from None
    derived, found = derive(app)
    if found:
        raise ProofError(f"{name}: failed verification, it does not run:\n  " + "\n  ".join(found))
    if claimed != derived:
        raise ProofError(f"{name}: the proof does not match the code in the app. It does not run")
    if CLAIMS_FILE in app.names():
        from . import claims
        claims.require(app, paths)
