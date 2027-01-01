"""The system proof: the whole OS, not only apps, must pass a proof before it may be sealed.

Run on every push by ``.github/workflows/proof.yml``, and by ``make -C store/core/boot seal``:

    python3 -m kos.coreproof check              # prove everything; exit 1 with every finding
    python3 -m kos.coreproof check --core [--root DIR]
                                                # prove the sealed core (kos/, bin/) only: what kos-boot
                                                # runs on the device itself before it starts the core
    python3 -m kos.coreproof seal OUT [--python /abs/python3]
                                                # prove, then write OUT/CORE.sha256 + OUT/CORE.proof.json
                                                # (no --python: core only; kos-boot refuses it until the
                                                # image builder adds its own interpreter pin)

What is proved, and how strictly, depends on what the code is:

* **Apps** (every folder with a ``manifest.json`` under ``apps/``, ``store/apps/``, ``examples/``):
  the full app proof (``kos/proof.py``, verifier 2), the same one the OS recomputes at install and
  at every launch. Not one app may fail.
* **The OS's own code** (``kos/``, ``bin/``, ``suite/``, ``clients/``, ``packaging/``) cannot meet the
  app rules: it is what starts programs, calls the kernel and builds the sandbox. It meets the
  **core rules** instead:
    1. every file compiles;
    2. never: ``os.system``, ``os.popen``, ``shell=True``, ``pickle``, ``marshal``, ``shelve``, or
       ``__import__`` of a name that is not written out;
    3. ``eval``/``exec``/``compile`` and the power modules (``subprocess``, ``ctypes``, ``importlib``,
       ``runpy``, ``code``, ``codeop``) only in the files listed in ``CAPABILITIES`` below, each with
       the reason it needs that power. A new use fails until someone adds a line here, in review;
    4. no new decimal: the count per file may not rise above ``kos/nodecimal_baseline.json``.

Nothing is trusted because it was checked somewhere else. The GitHub workflow runs this check as an
early warning only. On the device, apps are proved at install and at every launch (``kos/proof.py``),
and ``kos-boot`` runs ``check --core`` on the device over the exact core it is about to start, at every
boot, after the hashes match: a core that does not pass does not start, whoever sealed it. What still
has to be trusted is said plainly in ``docs/PROOF_BEFORE_RUN.md``: this checker itself, the
interpreter that runs it, ``kos-boot``, and the CPU and firmware under all of them.

Uses whole numbers only, by the rules it checks.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import sys
from pathlib import Path

from . import proof

CORE_RULES = 1                  # bump when the core rules change
ROOT = Path(__file__).resolve().parent.parent
APP_DIRS = ("apps", "store/apps", "examples")
CORE_DIRS = ("kos", "bin", "suite", "clients", "packaging")
SEALED_DIRS = ("kos", "bin")    # what kos-boot checks at every boot
NEVER_MODULES = frozenset({"pickle", "marshal", "shelve", "_pickle"})
POWER = frozenset({"subprocess", "ctypes", "importlib", "runpy", "code", "codeop", "eval", "exec", "compile"})

# Which OS file may use which power, and why. Keep it short: every line is trust.
CAPABILITIES = {
    "kos/corelaunch.py": ({"subprocess"}, "starts kos-core (compiled), which sandboxes itself and becomes the app"),
    "kos/coreadmin.py": ({"subprocess"}, "starts kos-core admin, audit and throttle (compiled): admin sessions, the log, the wait"),
    "kos/corecheck.py": ({"subprocess"}, "asks kos-core (compiled) whether an app's seal is right"),
    "kos/corekeys.py": ({"subprocess"}, "starts kos-core keys (compiled), which reads the password and keeps the master key"),
    "kos/corehelper.py": ({"subprocess"}, "starts kos-core (compiled), which reads apps' messages and keys and draws, in strict seccomp"),
    "kos/loader.py": ({"subprocess"}, "starts an app, sandboxed, from its sealed memfd"),
    "kos/coderun.py": ({"subprocess", "compile"}, "syntax-checks a typed line, then runs it as a sandboxed app"),
    "kos/cells.py": ({"subprocess"}, "starts a kernel cell (QEMU/KVM)"),
    "kos/localmodel.py": ({"subprocess"}, "starts llama-server for the assistant's model on 127.0.0.1"),
    "kos/chip.py": ({"subprocess"}, "runs a chip tool the owner installed, with a time limit"),
    "kos/fwflash.py": ({"subprocess"}, "firmware tools, after the bundle signature check"),
    "kos/init.py": ({"subprocess", "ctypes"}, "PID 1: starts the shell; mount/reboot system calls"),
    "kos/debupgrade.py": ({"subprocess"}, "Debian-to-KOS upgrade runs dpkg/cryptsetup, admin password"),
    "kos/debshim.py": ({"subprocess"}, "runs a converted Debian program inside the sandbox"),
    "kos/norestart.py": ({"subprocess"}, "starts a background watcher app"),
    "kos/usb.py": ({"subprocess"}, "writes a boot stick with the system's own tools"),
    "kos/broker.py": ({"subprocess"}, "starts the session process for kos open"),
    "kos/session.py": ({"subprocess"}, "starts the app process for a session"),
    "kos/localmodel.py": ({"subprocess"}, "starts the local model server (llama-server) on loopback"),
    "kos/secret.py": ({"ctypes"}, "mlock and zeroing of key memory"),
    "kos/watch.py": ({"ctypes"}, "fanotify/inotify system calls"),
    "kos/sandbox.py": ({"ctypes"}, "Landlock and seccomp system calls"),
    "kos/kernel.py": ({"ctypes"}, "prctl and the KOS kernel module"),
    "kos/sysapps.py": ({"importlib"}, "loads a kos.office pack by its fixed name"),
    "kos/probe.py": ({"importlib"}, "imports the app's own modules, by the names its claims.json gives, "
                                    "inside the app's sandboxed process, to check its claims"),
    "kos/office/packs.py": ({"importlib"}, "loads a kos.office pack by its fixed name"),
    "kos/office/launch.py": ({"importlib"}, "loads a kos.office pack by its fixed name"),
    "kos/office/extras.py": ({"exec", "compile"}, "runs the owner's script inside the app's sandbox"),
    "suite/split.py": ({"importlib"}, "build tool: reads the pack tables"),
    "suite/verify.py": ({"importlib"}, "build tool: imports a generated app to test it"),
    "packaging/build_deb.py": ({"subprocess"}, "build tool: git and dpkg-deb"),
    "clients/kosync/kosync/apps.py": ({"subprocess"}, "the sync client on another computer runs its own tools"),
}


def _files(root: Path, dirs) -> list:
    out = []
    for d in dirs:
        base = root.joinpath(d)
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.is_symlink() or "__pycache__" in p.parts:
                continue
            if p.suffix == ".py" or (d == "bin" and not p.suffix):
                out.append(p)
    return out


def core_findings(source: bytes, rel: str) -> list:
    """Every core rule ``source`` breaks, as ``"file:line: what"``."""
    try:
        tree = ast.parse(source, filename=rel)
    except (SyntaxError, ValueError) as e:
        return [f"{rel}: does not compile ({e})"]
    allowed = CAPABILITIES.get(rel, (set(), ""))[0]
    out = []

    def bad(node, what):
        out.append(f"{rel}:{getattr(node, 'lineno', 0)}: {what}")

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            for name in names:
                top = name.split(".")[0]
                if top in NEVER_MODULES:
                    bad(node, f"module '{top}' is never allowed in the OS")
                elif top in POWER and top not in allowed:
                    bad(node, f"'{top}' is not in this file's capabilities (kos/coreproof.py CAPABILITIES)")
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in ("eval", "exec", "compile") and fn.id not in allowed:
                bad(node, f"{fn.id}() is not in this file's capabilities")
            elif isinstance(fn, ast.Name) and fn.id == "__import__" and not (
                    node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                bad(node, "__import__ of a name that is not written out")
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "os" \
                    and fn.attr in ("system", "popen"):
                bad(node, f"os.{fn.attr} is never allowed (it runs a shell)")
            for k in node.keywords:
                if k.arg == "shell" and not (isinstance(k.value, ast.Constant) and k.value.value is False):
                    bad(node, "shell= is never allowed")
    return out


def _app_folders(root: Path) -> list:
    out = []
    for d in APP_DIRS:
        base = root.joinpath(d)
        if base.exists():
            out += sorted(m.parent for m in base.rglob("manifest.json") if "__pycache__" not in m.parts)
    return out


def app_findings(folder: Path) -> list:
    """The app proof for one app folder, exactly as ``kos pack`` makes it."""
    try:
        manifest = json.loads(folder.joinpath("manifest.json").read_text(),
                              parse_float=_no_decimal, parse_constant=_no_decimal)
    except ValueError as e:
        return [f"{folder}: manifest.json is not valid ({e})"]
    files = {str(p.relative_to(folder)): p.read_bytes() for p in sorted(folder.rglob("*"))
             if p.is_file() and "__pycache__" not in p.parts and p.name not in ("manifest.json", proof.PROOF_FILE)}
    if not any(n.endswith(".py") for n in files) and manifest.get("runtime") != "python":
        return [f"{folder}: a native program cannot be checked, so it cannot run"]
    try:
        proof.make_proof(files, manifest.get("runtime", "python"), manifest.get("name", str(folder)))
    except proof.ProofError as e:
        return [f"{folder}: {e}"]
    return []


def _no_decimal(token):
    raise ValueError("decimal in manifest")


def check(root: Path = ROOT, *, every_capability_file: bool = True) -> dict:
    """Prove the whole tree. ``{"findings": [...], "apps": n, "core_files": n}``."""
    findings = []
    folders = _app_folders(root)
    for f in folders:
        findings += app_findings(f)
    core = _files(root, CORE_DIRS)
    baseline = json.loads(root.joinpath("kos", "nodecimal_baseline.json").read_text())
    for p in core:
        rel = str(p.relative_to(root))
        data = p.read_bytes()
        found = core_findings(data, rel)
        findings += found
        if not found and rel.startswith("kos/"):
            n = proof.decimal_uses(data)
            if n > baseline.get(rel, 0):
                findings.append(f"{rel}: {n} decimal uses, allowed {baseline.get(rel, 0)} (kos/nodecimal_baseline.json)")
    for rel in CAPABILITIES if every_capability_file else ():
        if not root.joinpath(rel).exists():
            findings.append(f"{rel}: listed in CAPABILITIES but missing (remove the line)")
    return {"findings": findings, "apps": len(folders), "core_files": len(core)}


def seal(out: Path, python: str = "", root: Path = ROOT, *, every_capability_file: bool = True) -> dict:
    """Prove everything; only then write ``CORE.sha256`` (what kos-boot checks) and ``CORE.proof.json``."""
    report = check(root, every_capability_file=every_capability_file)
    if report["findings"]:
        raise SystemExit("not sealed: the proof failed\n  " + "\n  ".join(report["findings"]))
    if python and not python.startswith("/"):
        raise SystemExit("not sealed: --python must be an absolute path")
    lines = []
    for d in SEALED_DIRS:                      # every regular file, as kos-boot walks them
        for p in sorted(root.joinpath(d).rglob("*")):
            if p.is_file() and not p.is_symlink() and "__pycache__" not in p.parts:
                lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root)}")
    lines.sort(key=lambda line: line[66:].encode())
    if python:
        interp = Path(os.path.realpath(python)).read_bytes()
        lines.append(f"{hashlib.sha256(interp).hexdigest()}  @interpreter")
    manifest = ("\n".join(lines) + "\n").encode()
    out.mkdir(parents=True, exist_ok=True)
    out.joinpath("CORE.sha256").write_bytes(manifest)
    record = {"format": 1, "core_rules": CORE_RULES, "app_verifier": proof.VERIFIER,
              "apps_proven": report["apps"], "core_files_checked": report["core_files"],
              "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
              "commit": os.environ.get("GITHUB_SHA", "")}
    out.joinpath("CORE.proof.json").write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    return record


def check_core(root: Path = ROOT) -> dict:
    """The core rules and the decimals baseline over what kos-boot seals (``kos/``, ``bin/``) and
    nothing else: the part of the system proof the device can and does re-run on itself at boot."""
    findings = []
    core = _files(root, SEALED_DIRS)
    baseline = json.loads(root.joinpath("kos", "nodecimal_baseline.json").read_text())
    for p in core:
        rel = str(p.relative_to(root))
        data = p.read_bytes()
        found = core_findings(data, rel)
        findings += found
        if not found and rel.startswith("kos/") and proof.decimal_uses(data) > baseline.get(rel, 0):
            findings.append(f"{rel}: more decimal uses than kos/nodecimal_baseline.json allows")
    return {"findings": findings, "apps": 0, "core_files": len(core)}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:2] == ["check", "--core"]:
        root = Path(argv[3]) if argv[2:3] == ["--root"] and len(argv) == 4 else ROOT
        r = check_core(root)
        for f in r["findings"]:
            print(f)
        print(f"{'FAILED' if r['findings'] else 'proved'}: core, {r['core_files']} files, "
              f"{len(r['findings'])} findings")
        return 1 if r["findings"] else 0
    if argv[:1] == ["check"]:
        r = check()
        for f in r["findings"]:
            print(f)
        print(f"{'FAILED' if r['findings'] else 'proved'}: {r['apps']} apps, {r['core_files']} OS files, "
              f"{len(r['findings'])} findings")
        return 1 if r["findings"] else 0
    if argv[:1] == ["seal"] and (len(argv) == 2 or (len(argv) == 4 and argv[2] == "--python")):
        rec = seal(Path(argv[1]), argv[3] if len(argv) == 4 else "")
        print(f"sealed: {rec['apps_proven']} apps and {rec['core_files_checked']} OS files proved; "
              f"manifest {rec['manifest_sha256'][:16]}")
        return 0
    print(__doc__.split("\n\n")[1])
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
