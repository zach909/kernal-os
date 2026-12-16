"""The proof writer: drafts an app's ``claims.json``, with or without the AI, and keeps only what the
independent checker accepts.

Nothing it writes is trusted. Every claim it drafts goes through exactly the checks an app's own
claims go through at every launch (``kos/claims.py``): it must hold at every point of its domain,
cover its domain, survive the widening, and be broken by wrong versions of the function. A claim that
fails any of them is dropped and listed with the reason. The checker does not know or care who wrote
a claim.

Without the AI, claims come from templates applied to each top-level function whose inputs are
whole numbers, text or true/false (from annotations or defaults): it never fails and always gives
the same answer on its domain; it returns a whole number / text; it is never negative; it is
idempotent, symmetric, odd or even, monotonic; with two inputs, commutative, associative, and has
0 or 1 as an identity. Domains are sized to stay checkable at every launch, and widened to include
the numbers the function itself compares with (so a special case like ``if n == 700`` is inside
the domain, not just outside it).

With the AI (``--ai``), the local model (``kos ai``, ``kos model``) is also asked to propose claims
for each function, as JSON; its proposals are checked the same way, never taken on its word.

Whole numbers only.
"""

from __future__ import annotations

import ast
import json

from . import claims, vulnscan
from .kapp import KApp

MAX_CANDIDATES = 64
RANGES = {1: (-1000, 1000), 2: (-48, 48), 3: (-12, 12)}


def _constants(fn) -> list:
    return sorted({n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and type(n.value) is int
                   and abs(n.value) <= claims.MAX_POINTS})


def _strings(fn) -> str:
    chars = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            for ch in n.value:
                if ch not in chars and ch.isprintable() and len(chars) < 4:
                    chars.append(ch)
    for ch in "a0 /.":
        if ch not in chars:
            chars.append(ch)
    return "".join(chars[:8])


def _int_domain(nvars: int, consts: list) -> dict:
    lo, hi = RANGES[nvars]
    if nvars == 1 and consts:
        lo = min(lo, consts[0] - 2)
        hi = max(hi, consts[-1] + 2)
        if hi - lo + 1 > claims.MAX_POINTS // 4:
            lo, hi = RANGES[1]
    return {"int": [lo, hi]}


def templates(module: str, fn) -> list:
    """Candidate claims for one function (not checked yet)."""
    params = [*fn.args.posonlyargs, *fn.args.args]
    defaults = [None] * (len(params) - len(fn.args.defaults)) + list(fn.args.defaults)
    kinds = [vulnscan._kind_of(p.annotation, d) for p, d in zip(params, defaults)]
    if not params or len(params) > 3 or any(k not in ("int", "str", "bool") for k in kinds):
        return []
    f = fn.name
    ret = vulnscan._kind_of(fn.returns, None) if fn.returns is not None else ""
    consts = _constants(fn)
    letters = "abc"
    out = []

    def dom(kind, nvars):
        if kind == "int":
            return _int_domain(nvars, consts)
        if kind == "bool":
            return "bool"
        return {"text": {"alphabet": _strings(fn), "max_len": 3 if nvars == 1 else 2}}

    def add(name, for_all, holds):
        out.append({"name": f"{module}.{f}: {name}", "for_all": for_all, "holds": holds,
                    "functions": {f: f"{module}:{f}"}})
    n = len(params)
    vs = letters[:n]
    for_all = {v: dom(k, n) for v, k in zip(vs, kinds)}
    call = f"{f}({', '.join(vs)})"
    add("never fails and always gives the same answer", for_all, f"{call} == {call}")
    if ret in ("int", "str", "bool"):
        add(f"returns {ret}", for_all, f"isinstance({call}, {ret})")
    if n == 1 and kinds[0] == "int":
        d = {"a": dom("int", 1)}
        add("never negative", d, f"{f}(a) >= 0")
        add("idempotent", d, f"{f}({f}(a)) == {f}(a)")
        add("even (f(-a) == f(a))", d, f"{f}(-a) == {f}(a)")
        add("odd (f(-a) == -f(a))", d, f"{f}(-a) == -{f}(a)")
        add("never decreases", {"a": dom("int", 2), "b": dom("int", 2)}, f"a > b or {f}(a) <= {f}(b)")
        add("never increases", {"a": dom("int", 2), "b": dom("int", 2)}, f"a > b or {f}(a) >= {f}(b)")
    if n == 1 and kinds[0] == "str":
        d = {"a": dom("str", 1)}
        add("idempotent", d, f"{f}({f}(a)) == {f}(a)")
        add("never longer than its input", d, f"len({f}(a)) <= len(a)")
    if n == 2 and kinds[0] == kinds[1]:
        add("commutative", for_all, f"{f}(a, b) == {f}(b, a)")
        if kinds[0] == "int":
            add("associative", {v: dom("int", 3) for v in "abc"}, f"{f}({f}(a, b), c) == {f}(a, {f}(b, c))")
            d1 = {"a": dom("int", 1)}
            for e in (0, 1):
                add(f"{e} is a right identity", d1, f"{f}(a, {e}) == a")
                add(f"{e} is a left identity", d1, f"{f}({e}, a) == a")
    return out


def candidates(sources: dict) -> list:
    out = []
    for name, data in sorted(sources.items()):
        try:
            tree = ast.parse(data)
        except (SyntaxError, ValueError):
            continue
        module = name[:-3].replace("/", ".")
        for fn in tree.body:
            if isinstance(fn, ast.FunctionDef) and not vulnscan.SKIP_NAMES.match(fn.name) \
                    and not fn.name.startswith("_"):
                out.extend(templates(module, fn))
    return out


AI_QUESTION = (
    "Propose properties that hold for EVERY input of this Python function, not examples. Answer with "
    "only a JSON list. Each item: {\"name\": short text, \"for_all\": {var: {\"int\": [lo, hi]} or "
    "\"bool\" or {\"text\": {\"alphabet\": chars, \"max_len\": n}}}, \"holds\": a Python expression using "
    "the variables and calling %s(...)}. Whole numbers only: no '/', no decimals. Keep each domain under "
    "200000 points. If a property needs a condition, write it in 'holds' (for example 'b == 0 or ...'); "
    "do not shrink the domain to hide a failure.")


def ai_candidates(sources: dict, ask) -> list:
    """Claims the AI proposes, per function. ``ask(question, context) -> str``. Never trusted."""
    out = []
    for name, data in sorted(sources.items()):
        try:
            tree = ast.parse(data)
            text = data.decode("utf-8")
        except (SyntaxError, ValueError, UnicodeDecodeError):
            continue
        module = name[:-3].replace("/", ".")
        for fn in tree.body:
            if not isinstance(fn, ast.FunctionDef) or fn.name.startswith("_") or \
                    vulnscan.SKIP_NAMES.match(fn.name):
                continue
            src = ast.get_source_segment(text, fn) or ""
            try:
                answer = ask(AI_QUESTION % fn.name, src[:6000])
            except Exception:       # noqa: BLE001 - no AI, no AI claims; the rest still runs
                continue
            for c in _json_list(answer):
                if isinstance(c, dict) and {"name", "for_all", "holds"} <= set(c):
                    out.append({"name": f"{module}.{fn.name}: {str(c['name'])[:120]} (AI)",
                                "for_all": c["for_all"], "holds": c["holds"],
                                "functions": {fn.name: f"{module}:{fn.name}"}})
    return out


def _json_list(text: str) -> list:
    start, end = text.find("["), text.rfind("]")
    if start < 0 or end <= start:
        return []
    try:
        v = json.loads(text[start:end + 1], parse_float=claims._no_float, parse_constant=claims._no_float)
    except ValueError:
        return []
    return v if isinstance(v, list) else []


def _existing(app: KApp) -> list:
    if claims.CLAIMS_FILE not in app.names():
        return []
    try:
        doc = json.loads(app.read(claims.CLAIMS_FILE))
    except ValueError:
        return []
    shared = doc.get("functions", {}) if isinstance(doc.get("functions"), dict) else {}
    out = []
    for c in doc.get("claims", []):
        if isinstance(c, dict):
            c = dict(c)
            c["functions"] = {**shared, **c.get("functions", {})}
            out.append(c)
    return out


def write_claims(app: KApp, files_from, ask=None, policy=None) -> dict:
    """Draft, check, keep. ``files_from(contents) -> KApp`` rebuilds the app with a trial claims.json.
    Returns ``{"kept": [...], "dropped": [(name, why)], "doc": claims.json dict}``."""
    sources = {n: app.read(n) for n in app.names() if n.endswith(".py")}
    existing = _existing(app)
    drafts = candidates(sources) + (ai_candidates(sources, ask) if ask else [])
    seen = {c["name"] for c in existing}
    drafts = [c for c in drafts if c["name"] not in seen][:MAX_CANDIDATES]
    modules = frozenset(n.split("/")[0].removesuffix(".py") for n in sources)
    dropped, ok_static = [], []
    for c in drafts:
        try:
            claims.parse(json.dumps({"format": 1, "claims": [c]}).encode(), modules)
            ok_static.append(c)
        except claims.ClaimError as e:
            dropped.append((c["name"], str(e).split(": ", 1)[-1]))
    kept = []
    # Check in batches that fit the per-app budget; each batch is judged by the real checker.
    batch, points = [], 0
    batches = []
    for c in ok_static:
        n = claims.parse(json.dumps({"format": 1, "claims": [c]}).encode(), modules)[0]["points"]
        if batch and (points + n > claims.MAX_TOTAL or len(batch) >= claims.MAX_CLAIMS):
            batches.append(batch)
            batch, points = [], 0
        batch.append(c)
        points += n
    if batch:
        batches.append(batch)
    for b in batches:
        trial = files_from({claims.CLAIMS_FILE: json.dumps({"format": 1, "claims": b}).encode()})
        bad = {p["claim"]: p["why"] for p in claims.problems(trial, None, policy)}
        if "(all)" in bad:
            dropped.extend((c["name"], bad["(all)"]) for c in b)
            continue
        for c in b:
            if c["name"] in bad:
                dropped.append((c["name"], bad[c["name"]]))
            else:
                kept.append(c)
    # Keep the claims the app already had (they are checked at every launch anyway), then the new,
    # as long as everything together still fits what can be checked at every launch.
    def points(c) -> int:
        try:
            return claims.parse(json.dumps({"format": 1, "claims": [c]}).encode(), modules)[0]["points"]
        except claims.ClaimError:
            return 0
    final = list(existing)
    total = sum(points(c) for c in existing)
    for c in kept[:]:
        n = points(c)
        if len(final) >= claims.MAX_CLAIMS or total + n > claims.MAX_TOTAL:
            kept.remove(c)
            dropped.append((c["name"], "over the per-app budget of claims checked at every launch"))
            continue
        final.append(c)
        total += n
    doc = {"format": 1, "claims": final}
    return {"kept": kept, "dropped": dropped, "doc": doc}
