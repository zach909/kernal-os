"""``kos routine``: chain named commands into one command.

    kos routine add "start my workday" --step "open graphical calendar" --step "open mail" --step "backup list"
    kos routine run "start my workday" [--keep-going] [--dry-run]
    kos routine list                      your routines and their steps
    kos routine remove "start my workday"

A routine is a name and a list of KOS commands - the same words you would type after ``kos``. Running it runs
those commands one after another, in order, exactly as if you had typed each one.

Each step keeps its own permission
----------------------------------
A routine is NOT a way to do several things on one password. Every step goes through the command it names,
so it asks for the password typed for *that* command's own action (``app.open`` for an app, ``backup.list``
for the backup list, ...), is written to the audit log under that action, and is refused when that command
would be refused by hand. A routine can never do more than you could do by typing its steps yourself. To
run steps without a password prompt, issue an autonomy grant for them in advance (``kos autonomy``): the
routine does not change that rule, it only saves the typing.

So "start my workday" with three steps asks for the password four times: once to open your sealed list of
routines (``routine.run``), then once per step, each prompt naming what it is for.

What a step may be
------------------
* One KOS command, checked against the real command parser when the routine is saved (a typo is refused then,
  not halfway through the routine).
* Not ``routine`` itself (no routine inside a routine, so none can loop), and not a command that changes the
  password, the trust anchors or the whole system: ``setup``, ``passwd``, ``adminslot``, ``chip``,
  ``debian``, ``snapshot restore``. Those you type yourself, every time. Interactive shells (``line``,
  ``explore``, ``attach``) are refused too: a routine could never get past them.
* At most ``MAX_STEPS`` steps of ``MAX_STEP_LEN`` characters; a name is up to ``MAX_NAME`` printable
  characters.

Running stops at the first step that fails (``--keep-going`` runs the rest anyway and reports each).
``--dry-run`` shows the steps without running any.

Stored sealed (rule 8): ``<state>/routines.bin`` is ``crypto.seal``-ed under a purpose subkey of the data key;
a wrong key, a flipped byte or a swapped file is the one uniform error ``cannot decrypt``.

Relation to Studio (apps/studio): Studio finds the steps you keep repeating from the audit log and keeps its
own routines inside the app, where it can only open apps. ``kos routine`` is the OS command you write
yourself, and a step can be any command the command line has.

The Shortcuts app (apps/shortcuts) calls a routine a script: it lists, writes and removes them through the
``shortcuts`` services, and starts one from the app or from a key. The desktop runs it, between two apps, in
exactly the way ``kos routine run`` does: the password to start it, then each step's own.
"""

from __future__ import annotations

import contextlib
import io
import json
import shlex
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

from . import crypto
from .auth import Authority
from .paths import Paths, atomic_write

PURPOSE = "routines"
MAX_ROUTINES = 100
MAX_STEPS = 20
MAX_STEP_LEN = 300
MAX_NAME = 60
FORMAT = 1

# Never a step: the routine command itself, interactive shells, and anything that changes the password, the
# trust anchors or the whole system.
FORBIDDEN = frozenset({"routine", "setup", "passwd", "adminslot", "chip", "debian", "line", "explore", "attach"})
FORBIDDEN_SUB = frozenset({("snapshot", "restore")})


class RoutineError(Exception):
    pass


def _show(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)


def check_name(name) -> str:
    name = (name or "").strip() if isinstance(name, str) else ""
    if not name or len(name) > MAX_NAME or not name.isprintable():
        raise RoutineError(f"a routine name is 1 to {MAX_NAME} printable characters")
    return name


def _parses(argv: list[str]) -> bool:
    from .cli import build_parser
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            build_parser().parse_args(argv)
    except SystemExit:
        return False
    return True


def check_step(step) -> list[str]:
    """One step, as typed (``"open graphical calendar"``), to its argv. Refuses anything not allowed."""
    if not isinstance(step, str) or not step.strip() or len(step) > MAX_STEP_LEN or not step.isprintable():
        raise RoutineError(f"a step is one command of up to {MAX_STEP_LEN} printable characters")
    try:
        argv = shlex.split(step)
    except ValueError:
        raise RoutineError(f"step '{_show(step)}': unbalanced quotes") from None
    if argv and argv[0] == "kos":
        argv = argv[1:]
    if not argv:
        raise RoutineError("a step is one command")
    from .cli import COMMANDS
    cmd = argv[0]
    if cmd not in COMMANDS:
        raise RoutineError(f"step '{_show(step)}': there is no command called '{_show(cmd)}' (kos help lists them)")
    if cmd in FORBIDDEN or (len(argv) > 1 and (cmd, argv[1]) in FORBIDDEN_SUB):
        what = cmd if cmd in FORBIDDEN else f"{cmd} {argv[1]}"
        raise RoutineError(f"'{what}' can not be a step of a routine: type it yourself")
    if not _parses(argv):
        raise RoutineError(f"step '{_show(step)}' is not a valid command (kos help {cmd} shows how to use it)")
    return argv


# ------------------------------------------------------------------------------------------ storage ----
def _load(paths: Paths, dek) -> dict:
    f = paths.routines_file
    if not f.exists():
        return {"format": FORMAT, "routines": {}}
    try:
        doc = json.loads(crypto.open_(dek, PURPOSE, f.read_bytes()))
    except (OSError, ValueError, crypto.CryptoError):
        raise crypto.CryptoError() from None
    if not _valid(doc):
        raise crypto.CryptoError()
    return doc


def _valid(doc) -> bool:
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("routines"), dict):
        return False
    for name, r in doc["routines"].items():
        if not isinstance(name, str) or not isinstance(r, dict) or not isinstance(r.get("steps"), list):
            return False
        if not all(isinstance(a, list) and a and all(isinstance(w, str) for w in a) for a in r["steps"]):
            return False
    return True


def _save(paths: Paths, dek, doc: dict) -> None:
    paths.state.mkdir(parents=True, exist_ok=True)
    atomic_write(paths.routines_file, crypto.seal(dek, PURPOSE, json.dumps(doc, sort_keys=True).encode()))


@contextmanager
def _opened(paths: Paths, grant, create: bool = False) -> Iterator[bytearray]:
    dek = crypto.dek_for(paths, grant, create=create)
    try:
        yield dek
    finally:
        crypto.wipe(dek)


@dataclass(frozen=True)
class Routine:
    name: str
    steps: tuple                 # of argv tuples

    def lines(self) -> list[str]:
        return [f"kos {shlex.join(a)}" for a in self.steps]


def _routine(name: str, r: dict) -> Routine:
    return Routine(name, tuple(tuple(a) for a in r["steps"]))


# --------------------------------------------------------------------------------------------- verbs ----
def catalog(paths: Paths, grant) -> list[Routine]:
    """Every routine, inside a password-granted block (the Shortcuts app lists them with the keys)."""
    if not paths.routines_file.exists():
        return []
    with _opened(paths, grant) as dek:
        return [_routine(n, r) for n, r in sorted(_load(paths, dek)["routines"].items())]


def add(paths: Paths, authority: Authority, name: str, steps: list[str], replace: bool = False,
        then: Optional[Callable] = None) -> Routine:
    """Save a routine. ``then(grant)`` runs last, under the same password (to list them again)."""
    name = check_name(name)
    if not steps:
        raise RoutineError("a routine needs at least one --step")
    if len(steps) > MAX_STEPS:
        raise RoutineError(f"a routine has at most {MAX_STEPS} steps")
    argvs = [check_step(s) for s in steps]                 # every refusal before the password
    with authority.authorize("routine.add", name, shown=f"{len(argvs)} step(s)") as grant, _opened(paths, grant, create=True) as dek:
        doc = _load(paths, dek)
        if name in doc["routines"] and not replace:
            raise RoutineError(f"there is already a routine called '{_show(name)}' (add --replace to change it)")
        if name not in doc["routines"] and len(doc["routines"]) >= MAX_ROUTINES:
            raise RoutineError(f"at most {MAX_ROUTINES} routines")
        doc["routines"][name] = {"steps": argvs}
        _save(paths, dek, doc)
        if then is not None:
            then(grant)
        return _routine(name, doc["routines"][name])


def listing(paths: Paths, authority: Authority) -> list[Routine]:
    with authority.authorize("routine.list") as grant:
        return catalog(paths, grant)


def remove(paths: Paths, authority: Authority, name: str, then: Optional[Callable] = None) -> None:
    name = check_name(name)
    with authority.authorize("routine.remove", name) as grant:
        if not paths.routines_file.exists():
            raise RoutineError(f"no routine called '{_show(name)}'")
        with _opened(paths, grant) as dek:
            doc = _load(paths, dek)
            if doc["routines"].pop(name, None) is None:
                raise RoutineError(f"no routine called '{_show(name)}'")
            _save(paths, dek, doc)
        if then is not None:
            then(grant)


def get(paths: Paths, authority: Authority, name: str) -> Routine:
    """Open the sealed list for ``routine.run`` and return one routine. The grant ends here: it opens the
    list, it never runs a step."""
    name = check_name(name)
    with authority.authorize("routine.run", name) as grant:
        if not paths.routines_file.exists():
            raise RoutineError(f"no routine called '{_show(name)}'")
        with _opened(paths, grant) as dek:
            r = _load(paths, dek)["routines"].get(name)
    if r is None:
        raise RoutineError(f"no routine called '{_show(name)}'")
    return _routine(name, r)


@dataclass
class RunReport:
    name: str
    results: list               # (step line, exit code or None when not run)

    @property
    def ok(self) -> bool:
        return all(code == 0 for _, code in self.results)

    def summary(self) -> str:
        done = sum(1 for _, c in self.results if c == 0)
        failed = [(l, c) for l, c in self.results if c not in (0, None)]
        skipped = sum(1 for _, c in self.results if c is None)
        s = f"routine '{_show(self.name)}': {done} of {len(self.results)} step(s) done"
        if failed:
            s += "; failed: " + ", ".join(f"{_show(l)} (exit {c})" for l, c in failed)
        if skipped:
            s += f"; {skipped} not run"
        return s


def run(routine: Routine, runner: Callable[[list[str]], int], *, keep_going: bool = False,
        say: Callable[[str], None] = print) -> RunReport:
    """Run each step through ``runner`` (the command line itself), so each asks its own password. Every
    step is checked again first: a routine saved before a rule changed can not slip a forbidden step past it."""
    report = RunReport(routine.name, [])
    stopped = False
    total = len(routine.steps)
    for i, argv in enumerate(routine.steps, 1):
        line = "kos " + shlex.join(argv)
        if stopped:
            report.results.append((line, None))
            continue
        say(f"[{i}/{total}] {_show(line)}")
        try:
            check_step(shlex.join(argv))
            code = runner(list(argv))
        except RoutineError as e:
            say(f"  refused: {e}")
            code = 2
        code = code if isinstance(code, int) else 1
        report.results.append((line, code))
        if code != 0 and not keep_going:
            stopped = True
    return report


# --------------------------------------------------------------------------------------- command line ----
def add_parser(sub) -> None:
    s = sub.add_parser("routine", help="chain commands into one: add | run | list | remove (each step keeps its own password)")
    rs = s.add_subparsers(dest="rtn_cmd")
    a = rs.add_parser("add", help="save a routine: a name and its steps (password)")
    a.add_argument("name")
    a.add_argument("--step", action="append", default=[], help="one command, as you would type it after 'kos' (repeat)")
    a.add_argument("--replace", action="store_true", help="change a routine that already exists")
    r = rs.add_parser("run", help="run a routine: each step asks for its own command's password")
    r.add_argument("name")
    r.add_argument("--keep-going", action="store_true", help="run the rest when a step fails")
    r.add_argument("--dry-run", action="store_true", help="show the steps, run none")
    rs.add_parser("list", help="your routines and their steps (password)")
    r = rs.add_parser("remove", help="delete a routine (password)")
    r.add_argument("name")


def cmd_routine(args, paths: Paths, authority: Authority, runner: Optional[Callable[[list[str]], int]] = None) -> int:
    action = args.rtn_cmd or "list"
    if action == "add":
        r = add(paths, authority, args.name, args.step, replace=args.replace)
        print(f"saved routine '{_show(r.name)}' ({len(r.steps)} step(s)); run it with: kos routine run {shlex.quote(r.name)}")
        return 0
    if action == "list":
        rs = listing(paths, authority)
        for r in rs:
            print(f"  {_show(r.name)}")
            for line in r.lines():
                print(f"      {_show(line)}")
        print(f"{len(rs)} routine(s)" if rs else "no routines yet (kos routine add NAME --step COMMAND ...)")
        return 0
    if action == "remove":
        remove(paths, authority, args.name)
        print(f"removed routine '{_show(args.name)}'")
        return 0
    if action == "run":
        r = get(paths, authority, args.name)
        if args.dry_run:
            for i, line in enumerate(r.lines(), 1):
                print(f"[{i}/{len(r.steps)}] {_show(line)}")
            print("dry run: nothing was run")
            return 0
        if runner is None:
            from .cli import _execute_line
            runner = _execute_line
        report = run(r, runner, keep_going=args.keep_going)
        print(report.summary())
        return 0 if report.ok else 1
    raise RoutineError(f"unknown routine action {action!r}")
