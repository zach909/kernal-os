"""Hunting for holes in an app: what it can and cannot find, and how bad each one is (1 to 10).

``kos prove scan APP`` runs four kinds of check and reports every finding with a severity:

1. **The proof rules** (``kos/proof.py``): anything that keeps the app from running at all.
2. **Static checks for known kinds of hole** (this file, ``STATIC_RULES``): path traversal into the
   file system, ``tarfile`` extraction without a filter (CVE-2007-4559), SQL built from text,
   secrets written into the code, weak hashes and non-secret randomness used for secrets, regular
   expressions that can take exponential time, loops with no way out, memory sized by an input,
   ``assert`` used as a security check, errors swallowed whole.
3. **The app's own claims** (``claims.json``, ``kos/claims.py``): each must hold for every input
   in its domain, not for one example.
4. **Fuzzing** (``kos/probe.py``): every top-level function is called with edge-case inputs
   (zero, negative, huge numbers; empty, very long, NUL, ``../`` and non-ASCII text) inside the
   app's own sandbox, and every crash, hang, memory blow-up and runtime-guard refusal is a finding.
   A guard refusal means the proof missed something: it is handled as a breach (``kos/breach.py``).

What "catching zero-days" honestly means here: it finds *unknown bugs of known kinds* in the app's
code (a crash nobody had seen, a traversal nobody had noticed). It cannot promise that an app has
none, it does not look inside the interpreter or the kernel, and static checks give false alarms
and miss things. The 1 to 10 score is a fixed, written-down formula (``score``), close in spirit to
CVSS (impact, how reachable, whether a defence was already beaten), not a CVSS calculator.

Whole numbers only.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import asdict, dataclass, field

# What an attacker would get, on a 1-6 scale (the biggest part of the score).
IMPACT = {"native": 6, "run": 6, "code": 5, "guard": 5, "path": 5, "sql": 5, "inside": 4,
          "module": 4, "secret": 4, "dos": 3, "crypto": 3, "crash": 2, "proof": 1, "claim": 2,
          "quality": 1}
# How the finding was seen: in a running app (3), with a real input that triggers it (2), or only in
# the code, which may not be reachable (1).
REACH = {"runtime": 3, "fuzz": 2, "static": 1, "claim": 1}
LABELS = ((9, "critical"), (7, "high"), (4, "medium"), (1, "low"))


def score(kind: str, seen: str, proof_beaten: bool = False, contained: bool = False) -> int:
    """Severity from 1 to 10: impact + reach, +1 when a defence the OS relies on was beaten (the
    proof or the guard said it could not happen), -1 when a later layer still stopped it."""
    n = IMPACT.get(kind, 2) + REACH.get(seen, 1)
    if proof_beaten:
        n += 1
    if contained:
        n -= 1
    return max(1, min(10, n))


def label(severity: int) -> str:
    for floor, name in LABELS:
        if severity >= floor:
            return name
    return "low"


@dataclass
class Finding:
    rule: str
    title: str
    app: str
    kind: str
    seen: str
    severity: int
    file: str = ""
    line: int = 0
    detail: str = ""
    evidence: str = ""
    fix: str = ""
    why_score: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        return label(self.severity)

    @property
    def fingerprint(self) -> str:
        """Stable across runs and versions: the same hole gives the same number, so a report is not
        filed twice."""
        key = "|".join((self.app, self.rule, self.file, self.extra.get("function", ""),
                        self.extra.get("type", "")))
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def where(self) -> str:
        return f"{self.file}:{self.line}" if self.file and self.line else (self.file or "-")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["label"] = self.label
        d["fingerprint"] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        keys = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in d.items() if k in keys})


def make(rule, title, app, kind, seen, file="", line=0, detail="", evidence="", fix="",
         proof_beaten=False, contained=False, extra=None) -> Finding:
    sev = score(kind, seen, proof_beaten, contained)
    why = (f"impact {IMPACT.get(kind, 2)} ({kind}) + reach {REACH.get(seen, 1)} ({seen})"
           + (" + 1 (a defence the OS relies on was beaten)" if proof_beaten else "")
           + (" - 1 (a later layer still stopped it)" if contained else "") + f" = {sev}")
    return Finding(rule, title, app, kind, seen, sev, file, line, detail, evidence, fix, why, extra or {})


# ---------- breaches (kos/breach.py) ----------

CHECKER_FIX = {
    "code": "Proposed fix to the proof checker (kos/proof.py): the static check let through a way to "
            "reach the compiler. Refuse getattr/setattr/hasattr whose attribute name is not written "
            "out, in the statement shape below, or move them to an allow-list (roadmap P2).",
    "run": "Proposed fix to the proof checker: the static check let through a way to start a program. "
           "Find the module member this statement reaches and add it to BANNED_MEMBERS.",
    "native": "Proposed fix to the proof checker: the static check let through a way to native code. "
              "Find how the statement below reached ctypes and ban that path in kos/proof.py.",
    "guard": "Proposed fix to the proof checker: the statement below tried to change or blind the "
             "runtime guard. Ban the attribute or name it uses in kos/proof.py.",
    "inside": "Proposed fix to the proof checker: the statement below reached frames or code objects. "
              "Add the attribute it uses to BANNED_ATTRS.",
    "module": "Proposed fix to the proof checker: the statement below imported a banned module without "
              "an import statement the check could see. Ban the call it used.",
}


def checker_fix(event: str, code: str) -> str:
    from .breach import GUARD_EVENTS
    kind = GUARD_EVENTS.get(event, ("guard", ""))[0]
    text = CHECKER_FIX.get(kind, CHECKER_FIX["guard"])
    return text + (f" Statement: `{code[:160]}`." if code else "")


def breach_finding(app: str, event: str, kind: str, meaning: str, where: str, code: str,
                   seen: str = "runtime") -> Finding:
    file_, _, line = where.rpartition(":")
    return make("proof-breach", f"Virus: app code tried to break its proof ({meaning})", app, kind, seen,
                file=file_ or where, line=int(line) if line.isdigit() else 0,
                detail=f"The proof said this app cannot {meaning}; the runtime guard caught it trying "
                       f"('{event}'). The guard refused it and the sandbox was still in place.",
                evidence=code, proof_beaten=True, contained=True, extra={"type": event})


# ---------- static rules ----------

_PATH_CALLS = frozenset({"open", "read_text", "write_text", "read_bytes", "write_bytes", "unlink",
                         "remove", "rmtree", "rmdir", "rename", "replace", "copy", "copyfile", "move",
                         "listdir", "scandir", "mkdir", "makedirs", "chmod", "symlink"})
_PATH_GUARDS = ("..", "resolve", "is_relative_to", "commonpath", "realpath", "normpath", "basename",
                "abspath", "relative_to", "secure_filename", "safe_path", "_safe", "check_name")
_SECRET_NAME = re.compile(r"(pass(word|wd)?|secret|token|api_?key|private_?key|credential)", re.I)
_KEYISH = re.compile(r"(token|password|passwd|secret|key|salt|nonce|otp|session|csrf)", re.I)
_WEAK_HASH = frozenset({"md5", "sha1"})
_RANDOM = frozenset({"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits",
                     "shuffle"})
_REDOS = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]|\(\.\*\)[+*]|\((\w)\|\1\)[+*]")


def _params(fn) -> set:
    a = fn.args
    return {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)} | \
        ({a.vararg.arg} if a.vararg else set()) | ({a.kwarg.arg} if a.kwarg else set())


def _names_in(node) -> set:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _tainted(fn) -> set:
    """Parameters, and names assigned from expressions that use them (one simple pass)."""
    t = set(_params(fn)) - {"self", "cls"}
    for _ in range(3):
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and _names_in(node.value) & t:
                for target in node.targets:
                    t |= _names_in(target)
            elif isinstance(node, (ast.AugAssign, ast.AnnAssign)) and node.value is not None \
                    and _names_in(node.value) & t:
                t |= _names_in(node.target)
    return t


def _call_name(call) -> str:
    f = call.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ""


def _dotted(expr) -> str:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        base = _dotted(expr.value)
        return f"{base}.{expr.attr}" if base else expr.attr
    return ""


def _functions(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def _src(source: str, node) -> str:
    try:
        return (ast.get_source_segment(source, node) or "")[:200]
    except Exception:       # noqa: BLE001
        return ""


def static_findings(app: str, name: str, data: bytes) -> list:
    """Every static finding in one file."""
    try:
        source = data.decode("utf-8")
        tree = ast.parse(source)
    except (SyntaxError, ValueError, UnicodeDecodeError):
        return []
    out: list = []

    def add(rule, title, kind, node, detail, fix, fn=""):
        out.append(make(rule, title, app, kind, "static", name, getattr(node, "lineno", 0), detail,
                        _src(source, node), fix, extra={"function": f"{fn}:{getattr(node, 'lineno', 0)}"}))

    for fn in _functions(tree):
        tainted = _tainted(fn)
        body_text = ast.unparse(fn)
        guarded = any(g in body_text for g in _PATH_GUARDS)
        has_exit = any(isinstance(n, (ast.Break, ast.Return, ast.Raise)) for n in ast.walk(fn))
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                cname = _call_name(node)
                dotted = _dotted(node.func)
                arg_names = set()
                for a in [*node.args, *[k.value for k in node.keywords]]:
                    arg_names |= _names_in(a)
                base_names = _names_in(node.func.value) if isinstance(node.func, ast.Attribute) else set()
                if cname in _PATH_CALLS and (arg_names | base_names) & tainted and not guarded \
                        and not dotted.startswith(("sdk.", "kos.", "tarfile.", "zipfile.", "gzip.", "bz2.", "lzma.")):
                    add("path-traversal", "File path built from an input with no check for '..'",
                        "path", node, f"{fn.name}() passes an argument it was given to {cname}() and never "
                        "checks that the path stays inside its folder; '../../x' reaches other files "
                        "(the sandbox still limits which ones).",
                        "Resolve the path and refuse it unless it is inside the folder: "
                        "p = (base.joinpath(name)).resolve(); if not p.is_relative_to(base.resolve()): raise "
                        "ValueError('outside')", fn.name)
                if cname == "extractall" and "tar" in body_text and \
                        not any(k.arg == "filter" for k in node.keywords):
                    add("tar-traversal", "tarfile.extractall without a filter (CVE-2007-4559)", "path",
                        node, "A tar file can hold '../' names and links; extractall without "
                        "filter='data' writes outside the folder.",
                        "Pass filter='data': tar.extractall(path, filter='data')", fn.name)
                if cname in ("execute", "executemany", "executescript") and node.args and \
                        isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)) and \
                        _names_in(node.args[0]):
                    add("sql-injection", "SQL built from text instead of parameters", "sql", node,
                        "The query is made with an f-string, + or %, so a value with a quote in it "
                        "changes the query.", "Use placeholders: cur.execute('... WHERE a = ?', (value,))",
                        fn.name)
                if dotted.startswith("hashlib.") and cname in _WEAK_HASH or \
                        (dotted == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant)
                         and str(node.args[0].value).lower() in _WEAK_HASH):
                    add("weak-hash", "MD5/SHA-1 (broken for security)", "crypto", node,
                        "Collisions can be made for MD5 and SHA-1. Fine for a checksum nobody attacks; "
                        "wrong for passwords, signatures or integrity.", "Use hashlib.sha256 (or "
                        "hashlib.scrypt for passwords).", fn.name)
                if dotted.startswith("random.") and cname in _RANDOM and \
                        (_KEYISH.search(fn.name) or _KEYISH.search(body_text.split("\n", 1)[0])):
                    add("weak-random", "'random' used to make a secret", "crypto", node,
                        "The random module is predictable: anyone who sees a few outputs can work out "
                        "the next ones.", "Use the secrets module: secrets.token_hex(), "
                        "secrets.choice(), secrets.randbelow().", fn.name)
                if cname == "mktemp" and dotted.startswith("tempfile"):
                    add("mktemp", "tempfile.mktemp (race: another process can take the name)", "path",
                        node, "Between choosing the name and opening it, someone else can create it.",
                        "Use tempfile.mkstemp() or NamedTemporaryFile().", fn.name)
                if dotted.startswith(("re.", "regex.")) and node.args and \
                        isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) \
                        and _REDOS.search(node.args[0].value):
                    add("redos", "Regular expression that can take exponential time", "dos", node,
                        "A nested repeat like (a+)+ backtracks exponentially on a long input that "
                        "almost matches.", "Remove the nested repeat, or cap the input length before "
                        "matching.", fn.name)
                if cname in ("bytearray", "bytes") and node.args and _names_in(node.args[0]) & tainted \
                        and "min(" not in body_text:
                    add("alloc-by-input", "Memory sized by an input with no limit", "dos", node,
                        "An input of 10**12 asks for a terabyte.", "Cap it first: n = min(n, LIMIT).",
                        fn.name)
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
                sides = (node.left, node.right)
                if any(isinstance(s, (ast.List, ast.Constant)) and isinstance(getattr(s, "value", ""),
                                                                              (str, bytes, list))
                       or isinstance(s, ast.List) for s in sides) and \
                        any(_names_in(s) & tainted for s in sides) and "min(" not in body_text:
                    add("alloc-by-input", "Memory sized by an input with no limit", "dos", node,
                        "Repeating a string or list by an input of 10**12 asks for that much memory.",
                        "Cap it first: n = min(n, LIMIT).", fn.name)
            elif isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and \
                    node.test.value is True:
                inner = any(isinstance(n, (ast.Break, ast.Return, ast.Raise)) for n in ast.walk(node))
                if not inner and not has_exit:
                    add("endless-loop", "'while True' with no way out", "dos", node,
                        "Nothing in the loop ends it.", "Add a break or a limit on the number of turns.",
                        fn.name)
            elif isinstance(node, ast.Assert):
                if re.search(r"(auth|permi|allow|admin|owner|login|access)", fn.name + _src(source, node),
                             re.I):
                    add("assert-check", "Security check made with assert", "quality", node,
                        "assert is removed when Python runs with -O, and the check with it.",
                        "Use if not ...: raise PermissionError(...).", fn.name)
            elif isinstance(node, ast.ExceptHandler):
                broad = node.type is None or (isinstance(node.type, ast.Name)
                                              and node.type.id in ("BaseException",))
                if broad and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    add("swallow", "Every error swallowed, including the ones that mean an attack",
                        "quality", node, "except: pass hides failures (and KeyboardInterrupt, SystemExit).",
                        "Catch the exceptions you expect, and log the rest.", fn.name)
        # A function that calls itself, with nothing in its parameters that bounds the depth.
        if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == fn.name
               for n in ast.walk(fn)) and not re.search(r"(depth|level|limit|max_)", " ".join(_params(fn))):
            add("recursion", "Recursion with no depth limit", "dos", fn,
                "Deeply nested input can exhaust the stack (RecursionError).",
                "Pass a depth and refuse past a limit, or use a loop with an explicit stack.", fn.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and \
                isinstance(node.value.value, str) and len(node.value.value) >= 8 and \
                " " not in node.value.value:
            for t in node.targets:
                if isinstance(t, ast.Name) and _SECRET_NAME.search(t.id) and not t.id.isupper() or \
                        isinstance(t, ast.Name) and _SECRET_NAME.search(t.id) and \
                        re.search(r"[0-9]", node.value.value) and re.search(r"[A-Za-z]", node.value.value):
                    out.append(make("hardcoded-secret", "A secret written into the code", app, "secret",
                                    "static", name, node.lineno, "Anyone with the app file can read it.",
                                    t.id + " = '***'", "Ask the OS for it (the Credential Manager) or "
                                    "make the owner enter it.", extra={"function": t.id}))
    return out


# ---------- fuzzing ----------

FUZZ_VALUES = {
    "int": [0, 1, -1, 2, 7, 255, 256, -256, 65536, (1 << 31) - 1, -(1 << 31), 1 << 63, -(1 << 63) - 1,
            10 ** 20],
    "str": ["", "a", "0", "-1", " ", "\n", "\x00", "../../../etc/passwd", "/etc/passwd", "é✓",
            "A" * 4096, "{}", "%s%s%n", "'\"<>&;", "9" * 50, "(((((((((((((((((((((((((((((("],
    "bytes": [b"", b"\x00", b"\xff" * 16, b"A" * 4096, "é".encode()],
    "bool": [False, True],
    "list": [[], [0], [-1, 0, 1], list(range(1000)), [""]],
    "dict": [{}, {"a": 1}, {"": None}],
    "any": [0, -1, "", "a", None, [], 1 << 63, "../x", "A" * 4096],
}
SKIP_NAMES = re.compile(r"^(main|run|loop|serve|start|listen|forever|wait|mainloop|repl)(_|$)")
MAX_CALLS_PER_FUNCTION = 60
MAX_FUNCTIONS = 200
# Exceptions that mean the function said no to the input on purpose, or that the sandbox said no.
REJECTIONS = frozenset({"ValueError", "FileNotFoundError", "PermissionError", "IsADirectoryError",
                        "NotADirectoryError", "OSError", "UnicodeDecodeError", "UnicodeEncodeError",
                        "ConnectionError", "BrokenPipeError", "ConnectionRefusedError", "KeyError"})
CRASH_KIND = {"Timeout": "dos", "MemoryError": "dos", "RecursionError": "dos"}


def _kind_of(ann, default) -> str:
    name = _dotted(ann) if ann is not None else ""
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        name = ann.value
    name = name.split("[")[0].split(".")[-1].lower()
    if name in ("int", "str", "bytes", "bool", "list", "dict"):
        return name
    if default is not None and isinstance(default, ast.Constant):
        t = type(default.value).__name__
        if t in ("int", "str", "bytes", "bool"):
            return t
    return "any"


def fuzz_targets(sources: dict) -> list:
    """Top-level functions to call, with the inputs to call them with."""
    out = []
    for name, data in sorted(sources.items()):
        try:
            tree = ast.parse(data)
        except (SyntaxError, ValueError):
            continue
        module = name[:-3].replace("/", ".")
        if module.endswith(".__init__"):
            module = module[: -len(".__init__")]
        for fn in tree.body:
            if not isinstance(fn, ast.FunctionDef) or SKIP_NAMES.match(fn.name) or fn.args.vararg \
                    or fn.args.kwarg or fn.args.kwonlyargs:
                continue
            params = [*fn.args.posonlyargs, *fn.args.args]
            if not params or len(params) > 4:
                continue
            defaults = [None] * (len(params) - len(fn.args.defaults)) + list(fn.args.defaults)
            kinds = [_kind_of(p.annotation, d) for p, d in zip(params, defaults)]
            out.append({"module": module, "name": fn.name, "kinds": kinds,
                        "annotated": [p.annotation is not None for p in params],
                        "inputs": _inputs(kinds), "file": name, "line": fn.lineno})
            if len(out) >= MAX_FUNCTIONS:
                return out
    return out


def _inputs(kinds: list) -> list:
    lists = [FUZZ_VALUES[k] for k in kinds]
    base = [vals[0] for vals in lists]
    seen, out = set(), []

    def push(args):
        key = repr(args)
        if key not in seen and len(out) < MAX_CALLS_PER_FUNCTION:
            seen.add(key)
            out.append(args)
    for k, vals in enumerate(lists):
        for v in vals:
            args = list(base)
            args[k] = v
            push(args)
    for i in range(max(len(v) for v in lists)):
        push([vals[i % len(vals)] for vals in lists])
    return out


def fuzz_findings(app: str, targets: list, crashes: list) -> list:
    by_name = {f"{t['module']}.{t['name']}": t for t in targets}
    out, seen = [], set()
    for c in crashes:
        t = by_name.get(c.get("function", ""), {})
        typ = c.get("type", "")
        if c.get("error") == "import":
            continue
        if typ in REJECTIONS:
            continue
        if typ == "TypeError" and not all(t.get("annotated") or [False]):
            continue        # we guessed the argument types; a TypeError is our guess, not a bug
        msg = c.get("msg", "")
        if typ == "PermissionError" or msg.startswith("kos: refused"):
            continue        # handled as a breach by the caller
        key = (c.get("function"), typ)
        if key in seen:
            continue
        seen.add(key)
        kind = CRASH_KIND.get(typ, "crash")
        where = c.get("where", "")
        file_, _, line = where.rpartition(":")
        title = {"Timeout": "Hangs on an input (denial of service)",
                 "MemoryError": "Runs out of memory on an input (denial of service)",
                 "RecursionError": "Recursion overflow on an input (denial of service)"}.get(
            typ, f"Crashes with {typ} on an input")
        out.append(make("fuzz-" + typ.lower(), title, app, kind, "fuzz",
                        file_ or t.get("file", ""), int(line) if line.isdigit() else t.get("line", 0),
                        f"{c.get('function')}{c.get('args', '()').replace('[', '(', 1)[:-1]}) raised "
                        f"{typ}: {msg}"[:400],
                        f"{c.get('function')} with {c.get('args', '')}"[:400],
                        "Check the input before using it, or catch this error where it is expected.",
                        extra={"function": c.get("function", ""), "type": typ, "args": c.get("args", "")}))
    return out


# ---------- the whole scan ----------

def scan(app, paths=None, fuzz: bool = True, policy=None) -> list:
    """Every finding for one app, worst first."""
    from . import claims, proof
    name = app.manifest.name
    sources = {n: app.read(n) for n in app.names() if n.endswith(".py")}
    out: list = []
    local = proof._local_modules(sources)
    rule_breaks = []
    for n in sorted(sources):
        for v in proof.violations(sources[n], n, local):
            rule_breaks.append(v)
            file_, line, what = (v.split(":", 2) + ["", ""])[:3]
            out.append(make("proof-rule", f"Breaks a proof rule: {what.strip()}", name, "proof", "static",
                            file_, int(line) if line.isdigit() else 0, v,
                            fix="Run 'kos prove fix' to see the rewrite, or change the code by hand. "
                                "Until it is fixed the app does not run."))
    for n in sorted(sources):
        out.extend(static_findings(name, n, sources[n]))
    if paths is not None:
        from . import breach
        for f, line, sig in breach.matches_learned(sources, breach.learned(paths)):
            out.append(make("learned-bypass", "Same shape as a proof bypass caught before", name, "code",
                            "static", f, line, f"learned signature {sig}", fix="Remove the statement.",
                            proof_beaten=True))
    if claims.CLAIMS_FILE in app.names():
        for problem in claims.problems(app, paths, policy):
            out.append(make("claim", f"Claim does not hold in general: {problem['claim']}", name, "claim",
                            "claim", claims.CLAIMS_FILE, 0, problem["why"],
                            fix="Fix the function, or state the condition the claim needs inside it."))
    if fuzz and not rule_breaks:
        out.extend(run_fuzz(app, sources, paths, policy))
    elif fuzz:
        out.append(make("fuzz-skipped", "Not fuzzed: unproven code does not run, not even to be checked",
                        name, "quality", "static"))
    out.sort(key=lambda f: (-f.severity, f.file, f.line))
    return out


def run_fuzz(app, sources: dict, paths=None, policy=None) -> list:
    from . import breach, loader
    from .sandbox import SandboxPolicy
    import os
    name = app.manifest.name
    targets = fuzz_targets(sources)
    if not targets:
        return []
    policy = policy or SandboxPolicy(weak=os.environ.get("KOS_DEV_WEAK_SANDBOX") == "1")
    calls = sum(len(t["inputs"]) for t in targets)
    from .probe import to_wire
    job = {"kind": "fuzz", "functions": [{"module": t["module"], "name": t["name"],
                                          "inputs": to_wire(t["inputs"])} for t in targets]}
    try:
        res = loader.probe(app, job, policy, timeout=min(900, 60 + calls // 4))
    except loader.ProbeError as e:
        if e.forged:
            inc = breach.forged_probe(paths, app, str(e))
            return [Finding.from_dict(inc["finding"])]
        return [make("fuzz-failed", f"Fuzzing did not finish: {e}", name, "dos", "fuzz")]
    out = fuzz_findings(name, targets, res.get("crashes", []))
    if "error" in res:
        out.append(make("fuzz-import", "The app fails while loading", name, "crash", "fuzz",
                        detail=res["error"], extra={"function": "<import>", "type": res["error"][:40]}))
    if res.get("breach"):
        parsed = breach.parse_line(res["breach"].split("\n", 1)[0].encode())
        if parsed:
            inc = breach.handle(paths, name, parsed[0], parsed[1], app)
            out.append(Finding.from_dict(inc["finding"]))
    return out
