"""The fixer: rewrites what the proof and the scanner found, and keeps a rewrite only if it is proven
to be better.

Two sources of fixes:

* **Mechanical rewrites** (no AI), for patterns with one right answer or one close answer:
  ``a / b`` -> ``a // b``; ``x /= y`` -> ``x //= y``; ``2.0`` -> ``2``; ``float(x)`` -> ``int(x)``;
  ``math.floor(a / b)`` -> ``a // b``; ``math.sqrt(n)`` -> ``math.isqrt(n)``;
  ``time.time()`` -> ``time.time_ns() // 1_000_000_000`` (and ``monotonic``, ``perf_counter``);
  ``hashlib.md5/sha1`` -> ``hashlib.sha256``; ``tar.extractall(p)`` -> ``tar.extractall(p,
  filter="data")``; ``random.choice/randint/getrandbits`` used for a secret -> ``secrets``.
  Each says whether it keeps the meaning exactly or changes it (``review``), because ``/`` and
  ``//`` differ on 7 / 2, and a rewrite that changes meaning silently would be a bug of its own.
* **The AI** (``--ai``), for everything else (a crash the fuzzer found, a path traversal, SQL built
  from text): the local model is asked for a corrected version of the one function. Its answer is
  only a proposal.

Every fix, from either source, is **verified before it is offered**: the rewritten app must compile,
break no proof rule it did not already break, keep every claim true (``kos/claims.py``), and the
finding it is meant to fix must be gone when the same check runs again (for a crash: the same input
no longer crashes it). A fix that fails any of that is dropped and listed with the reason. Fixes are
shown as a diff; files change only with ``--apply`` and the password.

Whole numbers only.
"""

from __future__ import annotations

import ast
import difflib
import re
from dataclasses import dataclass

from . import proof, vulnscan


@dataclass
class Edit:
    file: str
    line: int
    col: int
    end_line: int
    end_col: int
    new: str
    why: str
    exact: bool            # True: same meaning; False: changes meaning, review it
    imports: tuple = ()


def _seg(lines: list, e: Edit) -> str:
    if e.line == e.end_line:
        return lines[e.line - 1][e.col:e.end_col]
    parts = [lines[e.line - 1][e.col:]] + lines[e.line:e.end_line - 1] + [lines[e.end_line - 1][:e.end_col]]
    return "\n".join(parts)


def _src(text: str, node) -> str:
    return ast.get_source_segment(text, node) or ""


def _edit(file, node, new, why, exact, imports=()) -> Edit:
    return Edit(file, node.lineno, node.col_offset, node.end_lineno, node.end_col_offset, new, why, exact,
                tuple(imports))


def _wrap(text: str) -> str:
    return text if re.fullmatch(r"[\w.]+(\(.*\))?", text) else f"({text})"


TIME_NS = {"time": "time_ns", "monotonic": "monotonic_ns", "perf_counter": "perf_counter_ns",
           "process_time": "process_time_ns", "thread_time": "thread_time_ns"}
SECRET_RANDOM = {"choice": "secrets.choice({0})", "getrandbits": "secrets.randbits({0})",
                 "randbelow": "secrets.randbelow({0})"}


def mechanical(name: str, data: bytes) -> list:
    """Every mechanical edit for one file (not applied, not verified yet)."""
    try:
        text = data.decode("utf-8")
        tree = ast.parse(text)
    except (SyntaxError, ValueError, UnicodeDecodeError):
        return []
    out: list = []
    taken: list = []

    def free(node) -> bool:
        span = (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
        for s in taken:
            if not (span[2:] <= s[:2] or s[2:] <= span[:2]):
                return False
        taken.append(span)
        return True

    secret_fns = set()
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and vulnscan._KEYISH.search(fn.name):
            secret_fns |= {id(n) for n in ast.walk(fn)}
    # Outer patterns first so they win over the inner ones they contain.
    nodes = sorted(ast.walk(tree), key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0),
                                                  -(getattr(n, "end_lineno", 0) or 0),
                                                  -(getattr(n, "end_col_offset", 0) or 0)))
    for node in nodes:
        if isinstance(node, ast.Call):
            dotted = vulnscan._dotted(node.func)
            if dotted in ("math.floor", "math.trunc", "int") and len(node.args) == 1 and \
                    isinstance(node.args[0], ast.BinOp) and isinstance(node.args[0].op, ast.Div) and free(node):
                b = node.args[0]
                exact = dotted == "math.floor"
                out.append(_edit(name, node, f"{_wrap(_src(text, b.left))} // {_wrap(_src(text, b.right))}",
                                 f"{dotted}(a / b) is a // b" + ("" if exact else " (same when a and b "
                                                                               "have the same sign)"), exact))
                continue
            if dotted == "math.sqrt" and len(node.args) == 1 and free(node):
                out.append(_edit(name, node, f"math.isqrt({_src(text, node.args[0])})",
                                 "math.isqrt is the whole-number square root (rounded down)", False))
                continue
            if dotted.startswith("time.") and dotted[5:] in TIME_NS and not node.args and free(node):
                out.append(_edit(name, node, f"time.{TIME_NS[dotted[5:]]}() // 1_000_000_000",
                                 "whole seconds from the nanosecond clock (the fraction is dropped)", False))
                continue
            if dotted == "float" and len(node.args) == 1 and free(node):
                out.append(_edit(name, node, f"int({_src(text, node.args[0])})",
                                 "a whole number instead of a decimal (the fraction is dropped)", False))
                continue
            if dotted in ("hashlib.md5", "hashlib.sha1") and free(node):
                args = ", ".join(_src(text, a) for a in node.args)
                out.append(_edit(name, node, f"hashlib.sha256({args})",
                                 "SHA-256 instead of a broken hash (stored hashes change)", False))
                continue
            if vulnscan._call_name(node) == "extractall" and "tar" in text and \
                    not any(k.arg == "filter" for k in node.keywords) and free(node):
                inner = _src(text, node)
                out.append(_edit(name, node, inner[:-1] + (", " if node.args or node.keywords else "")
                                 + "filter=\"data\")", "the 'data' filter refuses '../' names and links",
                                 True))
                continue
            if dotted.startswith("random.") and id(node) in secret_fns and free(node):
                attr = dotted[7:]
                args = [_src(text, a) for a in node.args]
                if attr == "randint" and len(args) == 2:
                    new = f"secrets.randbelow({args[1]} - {_wrap(args[0])} + 1) + {_wrap(args[0])}"
                elif attr == "randrange" and len(args) == 1:
                    new = f"secrets.randbelow({args[0]})"
                elif attr in SECRET_RANDOM and len(args) == 1:
                    new = SECRET_RANDOM[attr].format(args[0])
                else:
                    taken.pop()
                    continue
                out.append(_edit(name, node, new, "the secrets module cannot be predicted", True, ("secrets",)))
                continue
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and free(node):
            out.append(_edit(name, node, f"{_wrap(_src(text, node.left))} // {_wrap(_src(text, node.right))}",
                             "'//' keeps whole numbers ('/' makes a decimal; 7 / 2 is 3.5, 7 // 2 is 3)", False))
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div) and free(node):
            out.append(_edit(name, node, f"{_src(text, node.target)} //= {_src(text, node.value)}",
                             "'//=' keeps whole numbers", False))
        elif isinstance(node, ast.Constant) and type(node.value).__name__ == "float" and free(node):
            if node.value.is_integer():       # False for nan and infinity too
                out.append(_edit(name, node, str(int(node.value)), "the same whole number, written "
                                 "without a point", True))
            else:
                taken.pop()
    return out


def apply_edits(data: bytes, edits: list) -> bytes:
    lines = data.decode("utf-8").split("\n")
    for e in sorted(edits, key=lambda e: (e.line, e.col), reverse=True):
        if e.line == e.end_line:
            ln = lines[e.line - 1]
            lines[e.line - 1] = ln[:e.col] + e.new + ln[e.end_col:]
        else:
            first, last = lines[e.line - 1], lines[e.end_line - 1]
            lines[e.line - 1:e.end_line] = [first[:e.col] + e.new + last[e.end_col:]]
    text = "\n".join(lines)
    needed = sorted({m for e in edits for m in e.imports})
    for mod in needed:
        if not re.search(rf"^import {mod}\b", text, re.M):
            text = _add_import(text, mod)
    return text.encode("utf-8")


def _add_import(text: str, mod: str) -> str:
    tree = ast.parse(text)
    at = 0
    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(getattr(node, "value", None), ast.Constant) and at == 0 \
                and isinstance(node.value.value, str):
            at = node.end_lineno
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            at = node.end_lineno
    lines = text.split("\n")
    lines.insert(at, f"import {mod}")
    return "\n".join(lines)


def diff(name: str, old: bytes, new: bytes) -> str:
    return "".join(difflib.unified_diff(old.decode().splitlines(True), new.decode().splitlines(True),
                                        f"a/{name}", f"b/{name}"))


# ---------- verification ----------

def _rule_count(files: dict) -> int:
    sources = {n: d for n, d in files.items() if n.endswith(".py")}
    local = proof._local_modules(sources)
    return sum(len(proof.violations(d, n, local)) for n, d in sources.items())


def verify(before: dict, after: dict, build, finding=None, policy=None) -> str:
    """Why ``after`` is not a proven improvement on ``before``, or ``""``.
    ``build(files) -> KApp`` packs a trial app (no proof needed for the checks that come first)."""
    from . import claims
    for n, d in after.items():
        if n.endswith(".py"):
            try:
                ast.parse(d)
            except SyntaxError as e:
                return f"{n} does not compile after the fix ({e.msg})"
    b, a = _rule_count(before), _rule_count(after)
    if a > b:
        return f"the fix adds proof-rule breaks ({b} before, {a} after)"
    if finding is not None and finding.rule.startswith("proof-rule") and a >= b:
        return "the proof-rule break is still there"
    if a == 0 and claims.CLAIMS_FILE in after:
        trial = build(after)
        bad = claims.problems(trial, None, policy)
        if bad:
            return "a claim no longer holds: " + "; ".join(f"{p['claim']}: {p['why']}" for p in bad)[:400]
    if finding is not None and not finding.rule.startswith("proof-rule"):
        if finding.rule.startswith("fuzz-"):
            if a:
                return "cannot re-run the crash: the code does not pass the proof"
            if _still_crashes(build(after), finding, policy):
                return "the same input still crashes it"
        else:
            name = finding.file
            if name in after:
                again = [f for f in vulnscan.static_findings(finding.app, name, after[name])
                         if f.rule == finding.rule]
                if len(again) >= len([f for f in vulnscan.static_findings(finding.app, name, before[name])
                                      if f.rule == finding.rule]):
                    return "the finding is still there"
    return ""


def _still_crashes(app, finding, policy=None) -> bool:
    from . import loader
    import os
    from .sandbox import SandboxPolicy
    fn = finding.extra.get("function", "")
    mod, _, fname = fn.rpartition(".")
    args = finding.extra.get("args", "")
    try:
        value = ast.literal_eval(args)
    except (ValueError, SyntaxError):
        return True
    policy = policy or SandboxPolicy(weak=os.environ.get("KOS_DEV_WEAK_SANDBOX") == "1")
    try:
        from .probe import to_wire
        res = loader.probe(app, {"kind": "fuzz", "functions": [{"module": mod, "name": fname,
                                                                "inputs": to_wire([list(value)])}]},
                           policy, timeout=60)
    except loader.ProbeError:
        return True
    return any(c.get("type") == finding.extra.get("type") for c in res.get("crashes", [])) or "error" in res


def _improves(before: dict, after: dict, name: str) -> str:
    """A mechanical fix must remove a proof-rule break or a static finding, or it is not kept."""
    if _rule_count(after) < _rule_count(before):
        return ""
    count = lambda files: len(vulnscan.static_findings("", name, files[name]))     # noqa: E731
    if count(after) < count(before):
        return ""
    return "it removes nothing the checks can see"


# ---------- the AI ----------

AI_FIX = ("Fix this Python function. Problem: {problem}. Keep its name, its parameters and what it does "
          "for good inputs. Whole numbers only: no '/', no float, no decimals. Do not call eval, exec, "
          "os.system, subprocess, getattr with a built name, or anything outside the standard library. "
          "Answer with only the corrected function in one ```python block.")


def _function_at(tree, line: int):
    best = None
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.lineno <= line <= fn.end_lineno:
            if best is None or fn.lineno > best.lineno:
                best = fn
    return best


def ai_edit(name: str, data: bytes, finding, ask) -> Edit | None:
    """The AI's replacement for the function that holds ``finding``, as an Edit, or None."""
    text = data.decode("utf-8")
    tree = ast.parse(text)
    line = finding.line
    if not line and finding.extra.get("function"):
        fname = finding.extra["function"].rpartition(".")[2]
        for fn in tree.body:
            if isinstance(fn, ast.FunctionDef) and fn.name == fname:
                line = fn.lineno
    fn = _function_at(tree, line) if line else None
    if fn is None:
        return None
    if fn.decorator_list:
        start = fn.decorator_list[0]
        start_line, start_col = start.lineno, fn.col_offset
    else:
        start_line, start_col = fn.lineno, fn.col_offset
    answer = ask(AI_FIX.format(problem=f"{finding.title}. {finding.detail}"[:600]), _src(text, fn)[:8000])
    m = re.search(r"```(?:python)?\n(.*?)```", answer, re.S)
    code = (m.group(1) if m else answer).strip("\n")
    try:
        new_tree = ast.parse(code)
    except SyntaxError:
        return None
    new_fns = [n for n in new_tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    if len(new_fns) != 1 or new_fns[0].name != fn.name or len(new_tree.body) != 1:
        return None
    indent = " " * start_col
    body = "\n".join((indent + ln if ln.strip() else ln) for ln in code.split("\n"))
    return Edit(name, start_line, 0, fn.end_lineno, len(text.split("\n")[fn.end_lineno - 1]), body,
                "the AI's rewrite of the function (verified, but read it)", False)


# ---------- the whole fixer ----------

def plan(files: dict, findings: list, build, ask=None, policy=None) -> dict:
    """Proposed, verified fixes: ``{"files": new files, "applied": [(Edit, finding|None)],
    "dropped": [(what, why)], "diff": text}``."""
    current = dict(files)
    applied, dropped = [], []
    # 1. Mechanical edits, one at a time, each kept only if it verifies.
    for name in sorted(n for n in files if n.endswith(".py")):
        for e in mechanical(name, current[name]):
            trial = dict(current)
            # re-locate: an earlier edit may have moved text, so recompute on the current bytes
            fresh = [x for x in mechanical(name, current[name]) if x.why == e.why and x.new == e.new]
            if not fresh:
                continue
            trial[name] = apply_edits(current[name], [fresh[0]])
            why = verify(current, trial, build, None, policy) or _improves(current, trial, name)
            if why:
                dropped.append((f"{name}:{e.line} {e.why}", why))
            else:
                current = trial
                applied.append((fresh[0], None))
    # 2. The AI, for each finding that is still there and has no mechanical fix.
    if ask is not None:
        for f in findings:
            if f.rule in ("proof-breach", "learned-bypass", "fuzz-skipped", "claim") or not f.file:
                continue
            if f.file not in current:
                continue
            try:
                e = ai_edit(f.file, current[f.file], f, ask)
            except Exception as ex:       # noqa: BLE001 - no AI answer is not an error of the fixer
                dropped.append((f"{f.where()} {f.title}", f"no AI fix ({type(ex).__name__})"))
                continue
            if e is None:
                dropped.append((f"{f.where()} {f.title}", "the AI's answer was not one function with the same name"))
                continue
            trial = dict(current)
            trial[f.file] = apply_edits(current[f.file], [e])
            why = verify(current, trial, build, f, policy)
            if why:
                dropped.append((f"{f.where()} {f.title}", why))
            else:
                current = trial
                applied.append((e, f))
    text = "".join(diff(n, files[n], current[n]) for n in sorted(files) if current[n] != files[n])
    return {"files": current, "applied": applied, "dropped": dropped, "diff": text}
