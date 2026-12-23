"""Claims: what an app proves about its own functions, for every input, never for one example.

An app may ship ``claims.json`` beside its code. Each claim says "for all values of these variables
in these domains, this expression is true", for example::

    {"format": 1,
     "functions": {"add": "mathx:add"},
     "claims": [{"name": "add is commutative",
                 "for_all": {"a": {"int": [-200, 200]}, "b": {"int": [-200, 200]}},
                 "holds": "add(a, b) == add(b, a)"}]}

A claim is part of the proof: ``proof.json`` binds the file's hash, the OS checks every claim at
pack, at install and at every launch, and **if any claim fails, the app does not run.** Nobody's
word is taken for it, the generator's (``kos/proofwriter.py``) and the AI's included: a claim counts
only when this checker, recomputing it from the app's own bytes, says it holds.

How a claim is checked, and why a claim that is "true for one case" is refused
-------------------------------------------------------------------------------
1. **Every point.** The expression is worked out at *every* point of the domain (up to
   ``MAX_POINTS``), inside the app's own sandbox (``kos/probe.py``). That is a proof by exhaustion
   over the declared domain, not a test of a few samples. A domain too big to exhaust is refused, not
   sampled: sampling never counts as proof here.
2. **It has to be about the app.** The expression must call one of the app's functions with
   arguments that depend on the variables; a claim that calls nothing, or calls with constants only
   (``add(2, 3) == 5``), is an example, not a claim, and is refused before anything runs.
3. **Every variable has a real domain.** At least two values each; a variable that is never used is
   refused.
4. **It must cover its own domain.** The app's function must actually be called at at least half
   the points (``a != 5 or f(a) == 25`` calls it at one point in thousands: refused), and must see
   at least half as many different inputs as the largest variable's domain has values
   (``f(a % 10)`` over 1000 values of ``a`` is ten cases: refused).
5. **No domain picked to hide a failure.** The claim is also tried just outside each variable's
   range and at far values (``lo - 1``, ``hi + 1``, ``2**31``, ``2**63``, longer text, characters
   outside the alphabet). If it is false there, the range was hiding a failure and the claim is
   refused; a real condition must be written into the claim itself (``b == 0 or ...``).
6. **It must be able to fail.** The app's function is swapped for wrong ones (always 0, always 1,
   returns its first argument, raises, returns None, ...). If no wrong function makes the claim
   false, the claim says nothing about the function (``add(a, b) == add(a, b) or True``) and is
   refused. (``f(a) == f(a)`` does pass this: it is broken by a function that raises, so it really
   says "f never fails and always gives the same answer on this domain".)
7. **Plain values only.** A function may only return ints, bools, text, bytes, None and lists,
   tuples and dicts of those (checked by exact type), so an object that answers ``==`` with True
   whatever it is compared with cannot fake a claim.

What this does not prove: anything outside the declared domain except the widened points; that the
domain is the one the app really meets; a function that detects it is being checked and behaves only
then. It is a check by exhaustion over finite domains, plus rules against narrow claims, not a
theorem prover.

Whole numbers only.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os

from .kapp import KApp
from .probe import BUILTINS, STR_METHODS, TYPES     # the same names the probe evaluates

CLAIMS_FILE = "claims.json"
FORMAT = 1
MAX_CLAIMS = 64
MAX_POINTS = 200_000         # per claim
MAX_TOTAL = 1_000_000         # per app
MAX_EXPR = 2000
MAX_TEXT_ALPHABET = 64
MAX_TEXT_LEN = 12
MAX_ONE_OF = 4096
INT_LIMIT = 1 << 64

BIN_OPS = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "**",
           ast.LShift: "<<", ast.RShift: ">>", ast.BitAnd: "&", ast.BitOr: "|", ast.BitXor: "^"}
CMP_OPS = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
           ast.In: "in", ast.NotIn: "notin"}
UNARY = {ast.Not: "not", ast.USub: "-", ast.UAdd: "+", ast.Invert: "~"}


class ClaimError(ValueError):
    pass


def _no_float(token: str):
    raise ValueError("decimal")


# ---------- reading claims.json (no code runs here) ----------

def _domain(name: str, spec) -> tuple:
    """``(normalized spec, number of values)``."""
    if spec == "bool":
        return ["bool"], 2
    if not isinstance(spec, dict) or len(spec) != 1:
        raise ClaimError(f"variable '{name}': a domain is \"bool\", {{\"int\": [lo, hi]}}, "
                         "{\"text\": {\"alphabet\": ..., \"max_len\": n}} or {\"one_of\": [...]}")
    kind, val = next(iter(spec.items()))
    if kind == "int":
        if not (isinstance(val, list) and len(val) == 2 and all(type(x) is int for x in val)):
            raise ClaimError(f"variable '{name}': int domain is [lo, hi] with whole numbers")
        lo, hi = val
        if not -INT_LIMIT <= lo < hi <= INT_LIMIT:
            raise ClaimError(f"variable '{name}': needs lo < hi (one value is one case, not a claim)")
        return ["int", lo, hi], hi - lo + 1
    if kind == "text":
        if not isinstance(val, dict) or set(val) != {"alphabet", "max_len"}:
            raise ClaimError(f"variable '{name}': text domain is {{\"alphabet\": \"...\", \"max_len\": n}}")
        alphabet, max_len = val["alphabet"], val["max_len"]
        if not isinstance(alphabet, str) or not 1 <= len(alphabet) <= MAX_TEXT_ALPHABET or \
                len(set(alphabet)) != len(alphabet) or type(max_len) is not int or \
                not 1 <= max_len <= MAX_TEXT_LEN:
            raise ClaimError(f"variable '{name}': text alphabet 1-{MAX_TEXT_ALPHABET} different "
                             f"characters, max_len 1-{MAX_TEXT_LEN}")
        count, layer = 1, 1
        for _ in range(max_len):
            layer *= len(alphabet)
            count += layer
            if count > MAX_POINTS:
                break
        return ["text", alphabet, max_len], count
    if kind == "one_of":
        if not isinstance(val, list) or not 2 <= len(val) <= MAX_ONE_OF:
            raise ClaimError(f"variable '{name}': one_of needs 2 to {MAX_ONE_OF} values")
        plain = []
        for x in val:
            if type(x) not in (int, str, bool) and x is not None:
                raise ClaimError(f"variable '{name}': one_of values are whole numbers, text, true/false or null")
            plain.append(x)
        if len({json.dumps(x) for x in plain}) != len(plain):
            raise ClaimError(f"variable '{name}': one_of values must be different")
        return ["one_of", plain], len(plain)
    raise ClaimError(f"variable '{name}': unknown domain '{kind}'")


class _Tree:
    """Turns the ``holds`` text into the probe's tree, refusing anything outside the language."""

    def __init__(self, variables: set, functions: dict):
        self.variables = variables
        self.functions = functions
        self.calls: set = set()
        self.var_calls = 0           # calls of the app's functions whose arguments use a variable

    def build(self, node):
        if isinstance(node, ast.Expression):
            return self.build(node.body)
        if isinstance(node, ast.Constant):
            v = node.value
            if type(v) not in (int, str, bool, bytes) and v is not None:
                raise ClaimError("only whole numbers, text, bytes, True/False/None may be written")
            if type(v) is int and abs(v) > INT_LIMIT:
                raise ClaimError("number too large")
            return ["c", v]
        if isinstance(node, ast.Name):
            if node.id in self.variables:
                return ["v", node.id]
            raise ClaimError(f"'{node.id}' is not a variable of this claim")
        if isinstance(node, ast.Call):
            if node.keywords or any(isinstance(a, ast.Starred) for a in node.args):
                raise ClaimError("calls take plain positional arguments")
            if isinstance(node.func, ast.Name):
                fname = node.func.id
                if fname == "isinstance":
                    if len(node.args) != 2 or not isinstance(node.args[1], ast.Name) or \
                            node.args[1].id not in TYPES:
                        raise ClaimError(f"isinstance(x, T) with T one of {', '.join(sorted(TYPES))}")
                    return ["isinst", self.build(node.args[0]), node.args[1].id]
                args = [self.build(a) for a in node.args]
                if fname in self.functions:
                    self.calls.add(fname)
                    if any(isinstance(n, ast.Name) and n.id in self.variables
                           for a in node.args for n in ast.walk(a)):
                        self.var_calls += 1
                    return ["f", fname, args]
                if fname in BUILTINS:
                    return ["f", fname, args]
                raise ClaimError(f"'{fname}' is not one of the claim's functions or an allowed builtin")
            if isinstance(node.func, ast.Attribute) and node.func.attr in STR_METHODS:
                return ["m", self.build(node.func.value), node.func.attr, [self.build(a) for a in node.args]]
            raise ClaimError("only the claim's functions, allowed builtins and text methods may be called")
        if isinstance(node, ast.BinOp):
            op = BIN_OPS.get(type(node.op))
            if op is None:
                raise ClaimError("'/' and '@' are not allowed (whole numbers: use '//')")
            return ["b", op, self.build(node.left), self.build(node.right)]
        if isinstance(node, ast.UnaryOp):
            return ["u", UNARY[type(node.op)], self.build(node.operand)]
        if isinstance(node, ast.BoolOp):
            return ["and" if isinstance(node.op, ast.And) else "or", [self.build(v) for v in node.values]]
        if isinstance(node, ast.Compare):
            ops = []
            for op in node.ops:
                if type(op) not in CMP_OPS:
                    raise ClaimError("'is' and 'is not' are not allowed (use ==)")
                ops.append(CMP_OPS[type(op)])
            return ["cmp", self.build(node.left), ops, [self.build(c) for c in node.comparators]]
        if isinstance(node, ast.IfExp):
            return ["if", self.build(node.test), self.build(node.body), self.build(node.orelse)]
        if isinstance(node, ast.Tuple):
            return ["tup", [self.build(e) for e in node.elts]]
        if isinstance(node, ast.List):
            return ["list", [self.build(e) for e in node.elts]]
        if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice):
            return ["sub", self.build(node.value), self.build(node.slice)]
        raise ClaimError(f"'{type(node).__name__}' is not part of the claim language")


def _check_function_ref(local: str, where) -> str:
    if not isinstance(local, str) or not local.isidentifier() or local in BUILTINS or \
            local == "isinstance":
        raise ClaimError(f"function name '{local}' is not allowed")
    if not isinstance(where, str) or where.count(":") != 1:
        raise ClaimError(f"function '{local}' must be \"module:function\"")
    mod, fn = where.split(":")
    if not fn.isidentifier() or fn.startswith("__") or \
            not all(p.isidentifier() for p in mod.split(".")) or mod.split(".")[0] == "kos":
        raise ClaimError(f"function '{local}': \"{where}\" is not a function of the app")
    return where


def parse(raw: bytes, modules: frozenset = frozenset()) -> list:
    """The claims in ``claims.json`` as the probe's jobs, or ClaimError with every reason. Static
    only: nothing of the app runs here."""
    try:
        doc = json.loads(raw, parse_float=_no_float, parse_constant=_no_float)
    except ValueError as e:
        raise ClaimError(f"{CLAIMS_FILE} is not valid JSON with whole numbers ({e})") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("claims"), list):
        raise ClaimError(f"{CLAIMS_FILE} needs \"format\": {FORMAT} and a list of \"claims\"")
    unknown = set(doc) - {"format", "functions", "claims"}
    if unknown:
        raise ClaimError(f"{CLAIMS_FILE}: unknown keys {sorted(unknown)}")
    if not 1 <= len(doc["claims"]) <= MAX_CLAIMS:
        raise ClaimError(f"{CLAIMS_FILE}: 1 to {MAX_CLAIMS} claims")
    shared = doc.get("functions", {})
    if not isinstance(shared, dict):
        raise ClaimError("\"functions\" maps a name to \"module:function\"")
    out, problems, names, total = [], [], set(), 0
    for i, c in enumerate(doc["claims"]):
        label = c.get("name") if isinstance(c, dict) and isinstance(c.get("name"), str) else f"claim {i + 1}"
        try:
            out.append(_one(c, shared, modules))
            if label in names:
                raise ClaimError("two claims have this name")
            names.add(label)
            total += out[-1]["points"]
        except ClaimError as e:
            problems.append(f"{label}: {e}")
    if total > MAX_TOTAL:
        problems.append(f"the claims have {total} points together; at most {MAX_TOTAL} can be checked "
                        "at every launch")
    if problems:
        raise ClaimError("\n".join(problems))
    return out


def _one(c, shared: dict, modules: frozenset) -> dict:
    if not isinstance(c, dict) or set(c) - {"name", "for_all", "holds", "functions", "why"}:
        raise ClaimError("a claim has name, for_all, holds (and optionally functions, why)")
    name, for_all, holds = c.get("name"), c.get("for_all"), c.get("holds")
    if not isinstance(name, str) or not 1 <= len(name) <= 200:
        raise ClaimError("needs a name")
    if not isinstance(for_all, dict) or not for_all:
        raise ClaimError("needs at least one variable in for_all: a statement with no variable is "
                         "one case, not a claim")
    if not isinstance(holds, str) or not 1 <= len(holds) <= MAX_EXPR:
        raise ClaimError("needs a 'holds' expression")
    functions = dict(shared)
    if "functions" in c:
        if not isinstance(c["functions"], dict):
            raise ClaimError("\"functions\" maps a name to \"module:function\"")
        functions.update(c["functions"])
    for local, where in functions.items():
        _check_function_ref(local, where)
        if modules and where.split(":")[0].split(".")[0] not in modules:
            raise ClaimError(f"function '{local}': module '{where.split(':')[0]}' is not in the app")
    variables, points, biggest = [], 1, 0
    for var, spec in for_all.items():
        if not isinstance(var, str) or not var.isidentifier() or var in functions or var in BUILTINS:
            raise ClaimError(f"'{var}' cannot be a variable name")
        norm, n = _domain(var, spec)
        variables.append([var, norm])
        points *= n
        biggest = max(biggest, n)
        if points > MAX_POINTS:
            raise ClaimError(f"the domain has more than {MAX_POINTS} points. A domain too big to check "
                             "point by point is not sampled (a sample is not a proof): make it smaller")
    try:
        expr = ast.parse(holds, mode="eval")
    except SyntaxError as e:
        raise ClaimError(f"'holds' is not an expression ({e.msg})") from None
    tree = _Tree({v[0] for v in variables}, functions)
    built = tree.build(expr)
    used = {n.id for n in ast.walk(expr) if isinstance(n, ast.Name)}
    unused = [v[0] for v in variables if v[0] not in used]
    if unused:
        raise ClaimError(f"variable(s) {', '.join(unused)} never used: the claim does not range over them")
    if not tree.calls:
        raise ClaimError("calls none of the app's functions: it says nothing about the app")
    if not tree.var_calls:
        raise ClaimError("calls the app's functions only with fixed values: that is one example, "
                         "not a claim about every input")
    return {"name": name, "vars": variables, "tree": built, "calls": sorted(tree.calls),
            "functions": {k: functions[k] for k in sorted(tree.calls)}, "points": points,
            "biggest": biggest}


def static_problems(app_files: dict) -> list:
    """For ``proof.derive``/``make_proof``: why ``claims.json`` cannot even be read, as violations."""
    raw = app_files.get(CLAIMS_FILE)
    if raw is None:
        return []
    modules = frozenset(n.split("/")[0].removesuffix(".py") for n in app_files if n.endswith(".py"))
    try:
        parse(raw, modules)
    except ClaimError as e:
        return [f"{CLAIMS_FILE}: {line}" for line in str(e).split("\n")]
    return []


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


# ---------- checking (runs the probe in the app's sandbox) ----------

def _judge(claim: dict, r: dict) -> str:
    """Why a claim the probe worked out does not count, or ``""``. The probe's own numbers are
    re-checked here against what the OS computed itself."""
    if r.get("name") != claim["name"]:
        return "the check answered for a different claim"
    if not r.get("ok"):
        if "counterexample" in r:
            ce = ", ".join(f"{k}={v}" for k, v in sorted(r["counterexample"].items()))
            return f"false at {ce} ({r.get('why', 'false')})"
        if "widen_fail" in r:
            ce = ", ".join(f"{k}={v}" for k, v in sorted(r["widen_fail"].items()))
            return (f"true in its declared range but false just outside it, at {ce} "
                    f"({r.get('why', 'false')}): the range hides a failure. Write the condition the "
                    "claim needs into 'holds' instead")
        return r.get("why", "could not be checked")
    if r.get("points") != claim["points"]:
        return "the check did not visit every point"
    covered, distinct, points = r.get("covered", 0), r.get("distinct", 0), claim["points"]
    if type(covered) is not int or type(distinct) is not int:
        return "the check's answer is not valid"
    if covered * 2 < points:
        return (f"the app's function is called at only {covered} of {points} points: the claim skips "
                "most of its own inputs, so it is about a few cases, not all of them")
    if distinct * 2 < min(claim["biggest"], points):
        return (f"the app's function sees only {distinct} different inputs although a variable has "
                f"{claim['biggest']} values: the claim is about a few cases, not all of them")
    broken = r.get("mutants_broken", [])
    for fn in claim["calls"]:
        if not any(isinstance(b, str) and b.startswith(fn + ":") for b in broken):
            return (f"no wrong version of {fn}() makes it false (it stays true if {fn} always "
                    "returns 0, its first argument, None, ...): it says nothing about the function")
    return ""


def problems(app: KApp, paths=None, policy=None) -> list:
    """``[{claim, why}]`` for every claim that does not hold in general. Empty: all hold."""
    raw = app.read(CLAIMS_FILE, limit=1 << 20)
    modules = frozenset(n.split("/")[0].removesuffix(".py") for n in app.names() if n.endswith(".py"))
    try:
        claims = parse(raw, modules)
    except ClaimError as e:
        return [{"claim": CLAIMS_FILE, "why": str(e)}]
    from . import loader
    from .sandbox import SandboxPolicy
    policy = policy or SandboxPolicy(weak=os.environ.get("KOS_DEV_WEAK_SANDBOX") == "1")
    functions = {}
    for c in claims:
        functions.update(c["functions"])
    job = {"kind": "claims", "functions": functions,
           "claims": [{k: c[k] for k in ("name", "vars", "tree", "calls")} for c in claims]}
    try:
        res = loader.probe(app, job, policy, timeout=min(900, 30 + 35 * len(claims)))
    except loader.ProbeError as e:
        if e.forged:
            from . import breach
            breach.forged_probe(paths, app, str(e))
            return [{"claim": "(all)", "why": f"VIRUS: {e}. Trying to fake a proof is trying to break it"}]
        return [{"claim": "(all)", "why": str(e)}]
    if res.get("breach"):
        from . import breach
        parsed = breach.parse_line(res["breach"].split("\n", 1)[0].encode())
        if parsed:
            breach.handle(paths, app.manifest.name, parsed[0], parsed[1], app)
        return [{"claim": "(all)", "why": "VIRUS: the runtime guard caught the app breaking the proof "
                                          "while its claims were checked: " + res["breach"][:200]}]
    if "error" in res:
        return [{"claim": "(all)", "why": f"the app failed while loading: {res['error']}"}]
    results = res.get("claims")
    if not isinstance(results, list) or len(results) != len(claims):
        return [{"claim": "(all)", "why": "the check did not answer for every claim"}]
    out = []
    for c, r in zip(claims, results):
        why = _judge(c, r if isinstance(r, dict) else {})
        if why:
            out.append({"claim": c["name"], "why": why})
    return out


def require(app: KApp, paths=None, policy=None) -> None:
    """Refuse (ProofError) unless every claim holds in general. No claims file: nothing to check."""
    from .proof import ProofError
    if CLAIMS_FILE not in app.names():
        return
    bad = problems(app, paths, policy)
    if bad:
        raise ProofError(f"{app.manifest.name}: a claim in {CLAIMS_FILE} does not hold for every input, "
                         "so the app does not run:\n  " + "\n  ".join(f"{b['claim']}: {b['why']}" for b in bad))
