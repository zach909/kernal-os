#!/usr/bin/env python3
"""Move catalog apps out of the shared ``kos/office`` engine into their own ``apps/NAME`` folder.

    python3 suite/split.py write      write apps/NAME for every app in PLAN
    python3 suite/split.py check      exit 1 if a folder differs from what `write` would make

Rule 6 (everything is separate): an app's code lives in its own folder and is not imported from a shared
place. So each folder gets its own *copy* of the engine files it needs, made from ``kos/office`` here, with
three changes and no others: relative imports become sibling imports, the test-only ``FakeHost`` is dropped,
and each ``PATCHES`` entry (an exact old -> new text that must occur once) makes the code pass the proof gate
(whole numbers only). The old shared code stays untouched, so nothing that works today is removed.

Not carried over (listed in the README gaps table): the Ctrl-N assistant box, which would pull about 2,000
more lines (finder, workbench, tools, sheet, search, llm) into every app."""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos.office.catalog import BY_NAME  # noqa: E402
from kos.sysapps import manifest  # noqa: E402

OFFICE = ROOT / "kos" / "office"
APPS = ROOT / "apps"

PATCHES = {
    "ui.py": [
        ("def bar(value: float, maximum: float, width: int = 30",
         "def bar(value: int, maximum: int, width: int = 30"),
        ("round(width * value / maximum)", "(2 * width * value + maximum) // (2 * maximum)"),
    ],
    "quiz.py": [
        ("from __future__ import annotations\n\nimport re\n",
         "from __future__ import annotations\n\nimport re\nfrom math import gcd\n"),
        ("average {sum(s[0] for s in sc) / len(sc):.1f}", "average {ratio(sum(s[0] for s in sc), len(sc))}"),
        ("average {sum(vals) / len(vals):.2f} of", "average {ratio(sum(vals), len(vals))} of"),
        ("class Take(Screen):",
         'def ratio(n: int, d: int) -> str:\n    """n/d in lowest terms, \'7/2\' not \'3.5\' (no decimals)."""\n'
         "    g = gcd(n, d) or 1\n    return str(n // g) if d // g == 1 else f\"{n // g}/{d // g}\"\n\n\nclass Take(Screen):"),
    ],
}

LAUNCHER = '''from kos.sdk import App

from ui import AppHost, run
from {module} import {cls}


def main():
    host = AppHost(App())
    run(host, {cls}(host, {title!r}, {mode!r}))
'''

# app id -> (engine files, launcher module, class, mode)
PLAN = {
    "quiz-creator": (("ui.py", "quiz.py"), "quiz", "QuizApp", "quiz"),
    "survey-builder": (("ui.py", "quiz.py"), "quiz", "QuizApp", "survey"),
    "educational-assessment-tool": (("ui.py", "quiz.py"), "quiz", "QuizApp", "quiz"),
}


def vendored(name: str) -> str:
    """The engine file as one app carries it."""
    src = (OFFICE / name).read_text()
    src = re.sub(r"^from \.(\w+) import", r"from \1 import", src, flags=re.M)
    tree = ast.parse(src)
    lines = src.split("\n")
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "FakeHost":
            for i in range(node.lineno - 1, node.end_lineno):
                lines[i] = None
    src = "\n".join(x for x in lines if x is not None)
    for old, new in PATCHES.get(name, ()):
        if src.count(old) != 1:
            raise SystemExit(f"{name}: patch does not apply exactly once: {old[:50]!r}")
        src = src.replace(old, new)
    return src


def files_for(app: str) -> dict:
    engine, module, cls, mode = PLAN[app]
    e = BY_NAME[app]
    out = {"manifest.json": json.dumps(manifest(e), indent=2) + "\n",
           "app.py": LAUNCHER.format(module=module, cls=cls, title=e.title, mode=mode)}
    for f in engine:
        out[f] = vendored(f)
    return out


def write() -> None:
    for app in PLAN:
        d = APPS / app
        d.mkdir(parents=True, exist_ok=True)
        for n, text in files_for(app).items():
            (d / n).write_text(text)
        print("wrote", d.relative_to(ROOT))


def check() -> int:
    bad = [f"{a}/{n}" for a in PLAN for n, t in files_for(a).items()
           if not (APPS / a / n).is_file() or (APPS / a / n).read_text() != t]
    print("\n".join(f"differs: {b}" for b in bad) or "ok")
    return 1 if bad else 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "write": write()
    elif cmd == "check": sys.exit(check())
    else: raise SystemExit(__doc__)
