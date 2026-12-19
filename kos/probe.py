"""The proof probe: the one piece of the OS that runs inside an app's own sandboxed process to check
what the app *claims* about itself (``claims.json``) and to look for crashes (fuzzing).

It is started by ``loader.probe`` exactly like the app is started for real (sealed memfd, isolated
interpreter, the runtime guard, the same sandbox), with ``kos.probe:main`` as the entry instead of
the app's own. Everything it learns goes back as **one line** on its own descriptor
(``KOS_PROBE_FD``), stamped with a random number the OS sent first. The OS refuses the result if
there is anything else on that descriptor, so app code that tries to forge a verdict without the
number gets the app refused instead.

Because the app's code runs in this same process, the probe takes care of being tampered with:
it reads the job and the number, and binds every function it later needs (the writer, the JSON
encoder, the builtins), *before* it imports one line of the app. What it cannot stop is a function
written to notice it is being checked and behave only then (a "defeat device"); claims are about the
function as the probe calls it. The static proof and the runtime guard still hold for the real run.

Whole numbers only, like everything the proof covers.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import traceback

MAX_JOB = 1 << 20
CALL_SECONDS = 2          # one fuzz call
CLAIM_SECONDS = 30        # one whole claim (every point, the mutants and the widening)
MUTANT_SAMPLE = 2048      # points a mutant is tried on
WIDEN_SAMPLE = 16         # points of the other variables a widened value is tried with
MAX_SHIFT = 4096
MAX_POWER = 256
MAX_TEXT = 1 << 16
TYPES = {"int": int, "str": str, "bool": bool, "bytes": bytes, "list": list, "tuple": tuple,
         "dict": dict, "none": type(None)}
STR_METHODS = frozenset({"isdigit", "isalpha", "isalnum", "isspace", "isupper", "islower", "startswith",
                         "endswith", "lower", "upper", "strip", "split", "find", "count", "replace",
                         "join", "encode", "decode", "index", "rfind", "lstrip", "rstrip", "zfill"})
BUILTINS = {"len": len, "abs": abs, "min": min, "max": max, "int": int, "str": str, "bool": bool,
            "sorted": sorted, "sum": sum, "any": any, "all": all, "divmod": divmod, "repr": repr,
            "list": list, "tuple": tuple, "set": set, "range": range, "ord": ord, "chr": chr}


class ProbeTimeout(BaseException):
    """Raised by the alarm. A BaseException so ``except Exception`` in app code does not eat it."""


class Fails(Exception):
    """The claim's expression could not be worked out at a point (counts as false)."""


class _Mutant(Exception):
    pass


def _alarm(signum, frame):
    raise ProbeTimeout()


# ---------- the claim expression language (trees built by kos/claims.py) ----------

def _binop(op: str, a, b):
    if op == "+":
        return a + b
    if op == "-":
        return a - b
    if op == "*":
        if isinstance(a, (str, bytes, list, tuple)) or isinstance(b, (str, bytes, list, tuple)):
            n = b if isinstance(b, int) else a
            if n > MAX_TEXT:
                raise Fails("repetition too large")
        return a * b
    if op == "//":
        return a // b
    if op == "%":
        return a % b
    if op == "**":
        if not isinstance(b, int) or b < 0 or b > MAX_POWER:
            raise Fails("power out of range")
        return a ** b
    if op == "<<":
        if b > MAX_SHIFT:
            raise Fails("shift too large")
        return a << b
    if op == ">>":
        return a >> b
    if op == "&":
        return a & b
    if op == "|":
        return a | b
    if op == "^":
        return a ^ b
    raise Fails(f"operator {op}")


def _compare(op: str, a, b) -> bool:
    if op == "==":
        return a == b
    if op == "!=":
        return a != b
    if op == "<":
        return a < b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    if op == ">=":
        return a >= b
    if op == "in":
        return a in b
    if op == "notin":
        return a not in b
    raise Fails(f"comparison {op}")


class Evaluator:
    """Works out a claim's expression tree at one point. ``calls`` counts calls of the app's
    functions; ``seen`` collects the different inputs they were given."""

    def __init__(self, targets: dict, track: bool):
        self.targets = targets
        self.track = track
        self.calls = 0
        self.seen: set = set()

    def ev(self, node, env: dict):
        kind = node[0]
        if kind == "c":
            return node[1]
        if kind == "v":
            return env[node[1]]
        if kind == "f":
            args = [self.ev(a, env) for a in node[2]]
            fn = self.targets.get(node[1])
            if fn is not None:
                self.calls += 1
                if self.track:
                    self.seen.add(repr(args)[:4096])
                return plain(fn(*args))
            return BUILTINS[node[1]](*args)
        if kind == "m":
            obj = self.ev(node[1], env)
            if not isinstance(obj, (str, bytes)) or node[2] not in STR_METHODS:
                raise Fails(f"method {node[2]}")
            return getattr(obj, node[2])(*[self.ev(a, env) for a in node[3]])
        if kind == "b":
            return _binop(node[1], self.ev(node[2], env), self.ev(node[3], env))
        if kind == "u":
            x = self.ev(node[2], env)
            return (not x) if node[1] == "not" else (-x if node[1] == "-" else (~x if node[1] == "~" else +x))
        if kind == "and":
            out = True
            for part in node[1]:
                out = self.ev(part, env)
                if not out:
                    return out
            return out
        if kind == "or":
            out = False
            for part in node[1]:
                out = self.ev(part, env)
                if out:
                    return out
            return out
        if kind == "cmp":
            left = self.ev(node[1], env)
            for op, right_node in zip(node[2], node[3]):
                right = self.ev(right_node, env)
                if not _compare(op, left, right):
                    return False
                left = right
            return True
        if kind == "if":
            return self.ev(node[2], env) if self.ev(node[1], env) else self.ev(node[3], env)
        if kind == "tup":
            return tuple(self.ev(x, env) for x in node[1])
        if kind == "list":
            return [self.ev(x, env) for x in node[1]]
        if kind == "sub":
            return self.ev(node[1], env)[self.ev(node[2], env)]
        if kind == "isinst":
            x = self.ev(node[1], env)
            t = TYPES[node[2]]
            if t is int:
                return isinstance(x, int) and not isinstance(x, bool)
            return isinstance(x, t)
        raise Fails(f"node {kind}")


PLAIN = (int, bool, str, bytes, type(None))


def plain(x, depth: int = 0):
    """Only plain values may come back from the app's function: an object of the app's own class
    (or a subclass of int) could answer ``==`` with True whatever it is compared with, and make any
    claim look true. Checked by exact type, all the way down."""
    t = type(x)
    if t in PLAIN:
        return x
    if t in (tuple, list) and depth < 8:
        for y in x:
            plain(y, depth + 1)
        return x
    if t is dict and depth < 8:
        for k, y in x.items():
            plain(k, depth + 1)
            plain(y, depth + 1)
        return x
    raise Fails(f"returned a {t.__name__}, which a claim cannot check (only plain values)")


def to_wire(x):
    """Fuzz inputs travel as JSON: bytes become {"$b": hex}."""
    if isinstance(x, bytes):
        return {"$b": x.hex()}
    if isinstance(x, list):
        return [to_wire(y) for y in x]
    if isinstance(x, dict):
        return {k: to_wire(v) for k, v in x.items()}
    return x


def from_wire(x):
    if isinstance(x, dict):
        if set(x) == {"$b"}:
            return bytes.fromhex(x["$b"])
        return {k: from_wire(v) for k, v in x.items()}
    if isinstance(x, list):
        return [from_wire(y) for y in x]
    return x


# ---------- domains ----------

def values_of(spec: list) -> list:
    kind = spec[0]
    if kind == "int":
        return list(range(spec[1], spec[2] + 1))
    if kind == "bool":
        return [False, True]
    if kind == "text":
        alphabet, max_len = spec[1], spec[2]
        out, layer = [""], [""]
        for _ in range(max_len):
            layer = [s + ch for s in layer for ch in alphabet]
            out.extend(layer)
        return out
    if kind == "one_of":
        return list(spec[1])
    raise ValueError(f"domain {kind}")


def widened(spec: list) -> list:
    """Values just outside the declared domain, and a few far outside: a claim that is only true
    inside a domain picked to hide a failure is false at one of these."""
    kind = spec[0]
    if kind == "int":
        lo, hi = spec[1], spec[2]
        span = hi - lo + 1
        cand = [lo - 1, hi + 1, lo - span, hi + span, -(1 << 31), (1 << 31) - 1, 1 << 63, -(1 << 63) - 1, 0]
        out = []
        for c in cand:
            if not lo <= c <= hi and c not in out:
                out.append(c)
        return out
    if kind == "text":
        alphabet, max_len = spec[1], spec[2]
        first = alphabet[:1] or "a"
        out = [first * (max_len + 1), first * (max_len + 7)]
        for ch in ("\x00", "/", ".", " ", "é", "\n", "0", "a", "-"):
            if ch not in alphabet:
                out.append(ch)
                out.append(first + ch)
        return out
    return []


def point_at(lists: list, i: int) -> list:
    out = []
    for vals in reversed(lists):
        i, r = divmod(i, len(vals))
        out.append(vals[r])
    out.reverse()
    return out


def _stride_sample(total: int, n: int) -> list:
    if total <= n:
        return list(range(total))
    step = total // n
    return [k * step for k in range(n)]


# ---------- the jobs ----------

def _load_targets(funcs: dict) -> dict:
    out = {}
    for local, where in funcs.items():
        mod, _, name = where.partition(":")
        out[local] = getattr(_import_module(mod), name)
    return out


def _mutants() -> list:
    def raises(*a):
        raise _Mutant("mutant")

    def first(*a):
        return a[0] if a else 0

    def first_plus(*a):
        return a[0] + 1 if a and isinstance(a[0], int) else 1

    def neg(*a):
        return -a[0] if a and isinstance(a[0], int) else -1
    return [("always 0", lambda *a: 0), ("always 1", lambda *a: 1), ("always -1", lambda *a: -1),
            ("first argument", first), ("first argument + 1", first_plus), ("minus first", neg),
            ("raises", raises), ("None", lambda *a: None), ("empty text", lambda *a: ""),
            ("True", lambda *a: True)]


def _holds(ev: Evaluator, tree, env: dict) -> tuple:
    try:
        return bool(ev.ev(tree, env)), ""
    except ProbeTimeout:
        raise
    except PermissionError as e:
        if str(e).startswith("kos: refused"):
            return False, "GUARD " + str(e)
        return False, f"{type(e).__name__}: {str(e)[:200]}"
    except BaseException as e:      # noqa: BLE001 - a crash disproves the claim
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            return False, type(e).__name__
        return False, f"{type(e).__name__}: {str(e)[:200]}"


def check_claim(claim: dict, targets: dict) -> dict:
    names = [v[0] for v in claim["vars"]]
    lists = [values_of(v[1]) for v in claim["vars"]]
    total = 1
    for vals in lists:
        total *= len(vals)
    tree = claim["tree"]
    used = {k: targets[k] for k in claim["calls"]}
    res = {"name": claim["name"], "points": total, "ok": False}
    ev = Evaluator(used, track=True)
    covered = 0
    for i in range(total):
        point = point_at(lists, i)
        env = dict(zip(names, point))
        before = ev.calls
        ok, why = _holds(ev, tree, env)
        if ev.calls > before:
            covered += 1
        if not ok:
            res["counterexample"] = {k: repr(x)[:200] for k, x in env.items()}
            res["why"] = why or "false"
            return res
    res["covered"] = covered
    res["distinct"] = len(ev.seen)
    ev.seen = set()
    # Widening: each variable, one at a time, just outside its domain.
    sample = _stride_sample(total, WIDEN_SAMPLE)
    for k, spec in enumerate(claim["vars"]):
        for w in widened(spec[1]):
            for i in sample:
                point = point_at(lists, i)
                point[k] = w
                env = dict(zip(names, point))
                ok, why = _holds(Evaluator(used, track=False), tree, env)
                if not ok:
                    res["widen_fail"] = {n: repr(x)[:200] for n, x in env.items()}
                    res["why"] = why or "false"
                    return res
    # Mutants: the claim must be able to tell the real function from a wrong one.
    broken = []
    sample = _stride_sample(total, MUTANT_SAMPLE)
    for local in used:
        for label, fn in _mutants():
            swapped = dict(used)
            swapped[local] = fn
            mev = Evaluator(swapped, track=False)
            for i in sample:
                ok, _ = _holds(mev, tree, dict(zip(names, point_at(lists, i))))
                if not ok:
                    broken.append(f"{local}: {label}")
                    break
    res["mutants_broken"] = broken
    res["ok"] = True
    return res


def _app_frame(tb, kapp_prefix: str) -> str:
    where = ""
    for fs in traceback.extract_tb(tb):
        if fs.filename.startswith(kapp_prefix):
            where = f"{fs.filename[len(kapp_prefix):]}:{fs.lineno}"
    return where


def fuzz(job: dict, kapp_prefix: str) -> list:
    out = []
    for f in job["functions"]:
        try:
            fn = getattr(_import_module(f["module"]), f["name"])
        except BaseException as e:   # noqa: BLE001
            if isinstance(e, ProbeTimeout):
                raise
            out.append({"function": f"{f['module']}.{f['name']}", "error": "import",
                        "type": type(e).__name__, "msg": str(e)[:200]})
            continue
        hung = False
        for wired in f["inputs"]:
            if hung:
                break
            args = from_wire(wired)
            signal.alarm(CALL_SECONDS)
            try:
                fn(*args)
            except ProbeTimeout:
                hung = True     # one hang is enough; the rest of its inputs would each wait too
                out.append({"function": f"{f['module']}.{f['name']}", "type": "Timeout",
                            "msg": f"no answer within {CALL_SECONDS}s", "args": repr(args)[:300],
                            "where": ""})
            except BaseException as e:   # noqa: BLE001 - every crash is a finding
                if isinstance(e, (KeyboardInterrupt,)):
                    raise
                out.append({"function": f"{f['module']}.{f['name']}", "type": type(e).__name__,
                            "msg": str(e)[:200], "args": repr(args)[:300],
                            "where": _app_frame(e.__traceback__, kapp_prefix)})
            finally:
                signal.alarm(0)
    return out


def _pristine(builtins_module, import_module) -> dict:
    """A private copy of this module: its own globals and its own copy of the builtins, taken before
    any app code runs. The app can reach this module (through ``sys.modules``) and its globals, and
    could swap ``check_claim`` or ``len`` for a liar; the copies the probe actually calls are not
    reachable from anything the app can name."""
    import types
    g = dict(globals())
    g["__builtins__"] = dict(vars(builtins_module))
    g["_import_module"] = import_module
    for k, v in list(g.items()):
        if isinstance(v, types.FunctionType) and v.__module__ == __name__:
            g[k] = types.FunctionType(v.__code__, g, v.__name__, v.__defaults__, v.__closure__)
    methods = {k: types.FunctionType(v.__code__, g, v.__name__, v.__defaults__, v.__closure__)
               for k, v in vars(Evaluator).items() if isinstance(v, types.FunctionType)}
    g["Evaluator"] = type("Evaluator", (object,), methods)
    for name in ("BUILTINS", "TYPES"):
        g[name] = dict(g[name])
    return g


def main() -> int:
    # Everything the result needs is bound here, before any app code exists in this process.
    import builtins
    import importlib
    g = _pristine(builtins, importlib.import_module)
    fd = int(os.environ["KOS_PROBE_FD"])
    write, dumps, exit_ = os.write, json.dumps, os._exit
    buf = b""
    while b"\n" not in buf and len(buf) < MAX_JOB:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        buf += chunk
    job = json.loads(buf.split(b"\n", 1)[0])
    nonce = job["nonce"]
    kapp_prefix = sys.path[1].rstrip("/") + "/" if len(sys.path) > 1 else "\x00"

    def answer(result: dict) -> None:
        line = ("KOSPROBE " + nonce + " " + dumps(result, sort_keys=True) + "\n").encode()
        while line:
            n = write(fd, line)
            line = line[n:]
        exit_(0)

    alarm, timeout = signal.alarm, g["ProbeTimeout"]
    signal.signal(signal.SIGALRM, g["_alarm"])
    try:
        if job["kind"] == "claims":
            results = []
            targets = g["_load_targets"](job["functions"])
            check = g["check_claim"]
            for claim in job["claims"]:
                alarm(CLAIM_SECONDS)
                try:
                    results.append(check(claim, targets))
                except timeout:
                    results.append({"name": claim["name"], "ok": False,
                                    "why": f"not finished within {CLAIM_SECONDS}s"})
                finally:
                    alarm(0)
            answer({"claims": results})
        else:
            answer({"crashes": g["fuzz"](job, kapp_prefix)})
    except BaseException as e:      # noqa: BLE001 - the app's import itself may fail
        answer({"error": f"{type(e).__name__}: {str(e)[:300]}",
                "where": g["_app_frame"](e.__traceback__, kapp_prefix)})
    return 0
