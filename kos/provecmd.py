"""`kos prove`: write proofs, check them, hunt for holes, fix them, report them.

    kos prove check PATH              the full proof of an app folder or .kapp: the rules, the claims
                                      (each must hold for every input), with file:line and a fix hint
    kos prove write PATH [--ai] [--save]
                                      draft claims.json; only claims the checker accepts are kept
    kos prove scan PATH [--no-fuzz] [--json] [--queue]
                                      every finding, worst first, each with a 1-10 severity
    kos prove fix PATH [--ai] [--apply]
                                      verified fixes as a diff; --apply writes them (password)
    kos prove report [--repo OWNER/NAME] [--send] [--token-file F] [--all]
                                      the queued zero-day reports; --send files them on GitHub (password)
    kos prove incidents               runtime breaches: what was stopped, quarantined and learned
    kos prove release APP             let a quarantined app run again (password)

PATH is an app folder (with manifest.json) or a .kapp file. Reading and checking need no password:
they change nothing and send nothing. Writing files, releasing an app and sending reports each ask
for the password, for that one action. The AI is used only with --ai, and only as a source of
proposals: what it writes is checked like anything else (kos/proofwriter.py, kos/prooffix.py).

Whole numbers only.
"""

from __future__ import annotations

import io
import json
import os
import stat
import zipfile
from pathlib import Path

from . import breach, claims, proof, vulnscan, zeroreport
from .kapp import MANIFEST, KApp, KAppError, Manifest


def add_parser(sub) -> None:
    s = sub.add_parser("prove", help="write, check and fix proofs; hunt for and report holes: "
                                     "check | write | scan | fix | report | incidents | release")
    ps = s.add_subparsers(dest="prove_cmd", required=True)
    c = ps.add_parser("check", help="the full proof of an app (rules + claims), with every error")
    c.add_argument("path")
    w = ps.add_parser("write", help="draft claims.json; keeps only what the checker accepts")
    w.add_argument("path")
    w.add_argument("--ai", action="store_true", help="also ask the AI for claims (checked the same way)")
    w.add_argument("--save", action="store_true", help="write claims.json into the folder (password)")
    sc = ps.add_parser("scan", help="every finding, worst first, with a 1-10 severity")
    sc.add_argument("path")
    sc.add_argument("--no-fuzz", action="store_true", help="static checks only (runs nothing)")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--queue", action="store_true", help="queue findings of severity 4+ for 'kos prove report'")
    f = ps.add_parser("fix", help="verified fixes as a diff")
    f.add_argument("path")
    f.add_argument("--ai", action="store_true", help="also ask the AI to fix what has no mechanical fix")
    f.add_argument("--apply", action="store_true", help="write the fixes into the folder (password)")
    r = ps.add_parser("report", help="the queued zero-day reports; --send files them on GitHub")
    r.add_argument("--repo", help="the repository reports go to, OWNER/NAME (password)")
    r.add_argument("--send", action="store_true", help="file every queued report (password)")
    r.add_argument("--token-file", default="", help="a file (mode 600) holding the GitHub token")
    r.add_argument("--all", action="store_true", help="also list reports already sent")
    ps.add_parser("incidents", help="runtime breaches: stopped, quarantined, learned")
    rel = ps.add_parser("release", help="let a quarantined app run again (password)")
    rel.add_argument("app")


# ---------- loading what to check ----------

def _folder_files(src: Path) -> dict:
    files = {}
    for root, dirs, names in os.walk(src):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__" and not d.startswith("."))
        for n in sorted(names):
            p = Path(root).joinpath(n)
            if n.startswith(".") or n.endswith(".pyc") or p.is_symlink():
                continue
            files[p.relative_to(src).as_posix()] = p.read_bytes()
    return files


def build(files: dict) -> KApp:
    """An app in memory from its files, with a proof if the code can have one (and none if not: the
    checks then report why, and nothing of it runs)."""
    contents = {k: v for k, v in files.items() if k != proof.PROOF_FILE}
    m = Manifest.parse(contents.get(MANIFEST, b"")[:64 << 10])
    try:
        contents[proof.PROOF_FILE] = proof.make_proof(contents, m.runtime, m.name)
    except proof.ProofError:
        pass
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for rel in sorted(contents):
            zi = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(zi, contents[rel])
    return KApp(buf.getvalue())


def load(path: str) -> tuple:
    """``(KApp, files, folder or None)``."""
    p = Path(path)
    if p.is_dir():
        files = _folder_files(p)
        if MANIFEST not in files:
            raise KAppError(f"{p} has no {MANIFEST}")
        return build(files), files, p
    app = KApp.from_file(p)
    return app, {n: app.read(n) for n in app.names()}, None


def _ask_ai(paths, authority):
    """``ask(question, context) -> text`` through the one AI endpoint the owner set (kos ai)."""
    from . import ai
    ep = ai.load(paths)

    def ask(question: str, context: str) -> str:
        q, c, s = ai.prepare(question, context, "kos prove")
        with authority.authorize("ai.ask", f"kos prove -> {ep.host}") as grant:
            opened = ai.with_key(paths, grant, ep)
            try:
                lines = ai.send(opened, q, c, s)
                ai.log(paths, "kos-prove", ep.host, "allowed")
            except ai.AIError:
                ai.log(paths, "kos-prove", ep.host, "failed")
                raise
        return "\n".join(lines)
    return ask


# ---------- the commands ----------

def check(args, paths, out=print) -> int:
    app, files, _ = load(args.path)
    name = app.manifest.name
    try:
        breach.refuse_if_blocked(paths, app)
        derived, found = proof.derive(app)
    except KAppError as e:          # a ProofError, or the VirusFoundError for an app that tried to break it
        out(f"{'VIRUS' if 'proof-breach' in str(e) else 'REFUSED'} {e}")
        return 3 if "proof-breach" in str(e) else 1
    if found:
        out(f"REFUSED {name}: {len(found)} proof rule(s) broken, so it does not run:")
        for v in found:
            out(f"  {v}")
        hints = {(e.file, e.line): e for n in files if n.endswith(".py") for e in _mech(n, files[n])}
        shown = set()
        for v in found:
            file_, line, _ = (v.split(":", 2) + ["", ""])[:3]
            e = hints.get((file_, int(line) if line.isdigit() else 0))
            if e and (file_, line) not in shown:
                shown.add((file_, line))
                out(f"  fix {file_}:{line}: {e.new}   ({e.why}{'' if e.exact else '; review'})")
        out("  'kos prove fix PATH' shows every fix it can verify")
        return 1
    if claims.CLAIMS_FILE in app.names():
        bad = claims.problems(app, paths)
        if bad:
            out(f"REFUSED {name}: a claim does not hold for every input, so the app does not run:")
            for b in bad:
                out(f"  {b['claim']}: {b['why']}")
            return 1
        n = len(json.loads(app.read(claims.CLAIMS_FILE))["claims"])
        out(f"PROVEN {name}: rules (verifier {proof.VERIFIER}) and {n} claim(s), each for every input "
            "of its domain")
    else:
        out(f"PROVEN {name}: rules (verifier {proof.VERIFIER}). It makes no claims about its functions: "
            f"'kos prove write {args.path}' drafts some")
    return 0


def _mech(name, data):
    from .prooffix import mechanical
    return mechanical(name, data)


def write(args, paths, authority_factory, out=print) -> int:
    from . import proofwriter
    app, files, folder = load(args.path)
    if proof.derive(app)[1]:
        out("the code breaks proof rules, so nothing of it runs, not even to check claims: "
            "'kos prove check' lists them, 'kos prove fix' fixes what it can")
        return 1
    ask = _ask_ai(paths, authority_factory()) if args.ai else None
    res = proofwriter.write_claims(app, lambda extra: build({**files, **extra}), ask)
    for c in res["kept"]:
        out(f"  kept   {c['name']}: for all {', '.join(c['for_all'])}: {c['holds']}")
    for name, why in res["dropped"]:
        out(f"  dropped {name}: {why}")
    if not res["doc"]["claims"]:
        out("no claim survived the checker; nothing to write")
        return 1
    text = json.dumps(res["doc"], indent=1) + "\n"
    if not args.save:
        out(f"\n{len(res['kept'])} new claim(s) hold. Add --save to write {claims.CLAIMS_FILE}.")
        return 0
    if folder is None:
        out("--save needs an app folder, not a .kapp")
        return 1
    # The whole file, existing claims and new, is checked once more exactly as the launch will.
    final = build({**files, claims.CLAIMS_FILE: text.encode()})
    bad = claims.problems(final, paths)
    if bad:
        out("not written: the combined claims do not hold: " + "; ".join(b["why"] for b in bad))
        return 1
    target = folder.joinpath(claims.CLAIMS_FILE)
    with authority_factory().authorize("proof.write", str(target)):
        target.write_text(text)
    out(f"wrote {target}")
    return 0


def scan(args, paths, out=print) -> int:
    app, _, _ = load(args.path)
    found = vulnscan.scan(app, paths, fuzz=not args.no_fuzz)
    if args.json:
        out(json.dumps([f.to_dict() for f in found], indent=1))
    else:
        if not found:
            out(f"{app.manifest.name}: nothing found (which is not a proof that there is nothing)")
        for f in found:
            out(f"[{f.severity:>2}/10 {f.label:<8}] {f.title}  ({f.where()})")
            if f.detail:
                out(f"            {f.detail[:300]}")
            if f.fix:
                out(f"            fix: {f.fix[:300]}")
    if args.queue:
        n = 0
        for f in found:
            if f.severity >= 4 and f.rule != "proof-breach":      # breaches queue themselves
                zeroreport.queue(paths, f, "kos prove scan")
                n += 1
        if not args.json:
            out(f"queued {n} report(s): 'kos prove report --send' files them")
    return 1 if any(f.severity >= 7 for f in found) else 0


def fix(args, paths, authority_factory, out=print) -> int:
    from . import prooffix
    app, files, folder = load(args.path)
    findings = vulnscan.scan(app, paths, fuzz=True)
    ask = _ask_ai(paths, authority_factory()) if args.ai else None
    res = prooffix.plan(files, findings, build, ask)
    for e, f in res["applied"]:
        out(f"  fix {e.file}:{e.line}: {e.why}{'' if e.exact else '  [changes meaning: review]'}")
    for what, why in res["dropped"]:
        out(f"  not fixed {what}: {why}")
    if not res["diff"]:
        out("no verified fix")
        return 1 if findings else 0
    out(res["diff"])
    if not args.apply:
        out("Add --apply to write these fixes (each was verified: compiles, no new rule break, every "
            "claim still holds, the finding is gone).")
        return 0
    if folder is None:
        out("--apply needs an app folder, not a .kapp")
        return 1
    changed = [n for n in files if res["files"][n] != files[n]]
    with authority_factory().authorize("proof.fix", f"{len(changed)} file(s) in {folder}"):
        for n in changed:
            target = folder.joinpath(n)
            if target.read_bytes() != files[n]:
                raise KAppError(f"{target} changed while the fixes were checked; nothing more written")
            target.write_bytes(res["files"][n])
    out(f"wrote {len(changed)} file(s)")
    return 0


def report(args, paths, authority_factory, out=print) -> int:
    if args.repo:
        with authority_factory().authorize("proof.report", f"set the repository to {args.repo}"):
            zeroreport.set_repo(paths, args.repo)
        out(f"reports go to {args.repo}")
    rows = zeroreport.pending(paths, include_sent=args.all)
    for d in rows:
        f = d["finding"]
        sent = f"  sent: {d['sent']}" if d.get("sent") else ""
        out(f"[{f['severity']:>2}/10 {f['label']:<8}] {f['title']} in {f['app']} ({d['source']}){sent}")
    if not rows:
        out("no queued reports")
    if args.send:
        tok = zeroreport.token(args.token_file)
        zeroreport.send_all(paths, authority_factory(), tok, out=out)
    elif rows and not args.all:
        target = zeroreport.repo(paths) or "(no repository set: --repo OWNER/NAME)"
        out(f"{len(rows)} waiting. 'kos prove report --send' files them on {target}; severity 7+ "
            "goes to a private security advisory, with a public issue that leaves the details out.")
    return 0


def incidents(args, paths, out=print) -> int:
    for name, d in sorted(breach.viruses(paths).items()):
        out(f"VIRUS: {name}: {d['reason']}")
    rows = breach.incidents(paths)
    for r in rows[-50:]:
        f = r.get("finding", {})
        out(f"{r['app']}: {r['event']} at {r['where'] or '?'}  [{f.get('severity', '?')}/10 "
            f"{f.get('label', '')}]{'  learned ' + r['signature'][:12] if r.get('signature') else ''}")
    q = breach.quarantined(paths)
    for name, d in sorted(q.items()):
        out(f"quarantined: {name}: {d['reason']}")
    if not rows and not q:
        out("no breaches")
    return 0


def release(args, paths, authority_factory, out=print) -> int:
    if args.app not in breach.quarantined(paths) and args.app not in breach.viruses(paths):
        out(f"{args.app} is not quarantined or declared a virus")
        return 1
    with authority_factory().authorize("proof.release", args.app):
        breach.release(paths, args.app)
    out(f"{args.app} released: no longer declared a virus. Statements the OS learned from it stay "
        "refused in every app, and its quarantined copy stays where it is: install it again to use it.")
    return 0


def run(args, paths, authority_factory) -> int:
    what = args.prove_cmd
    try:
        if what == "check":
            return check(args, paths)
        if what == "write":
            return write(args, paths, authority_factory)
        if what == "scan":
            return scan(args, paths)
        if what == "fix":
            return fix(args, paths, authority_factory)
        if what == "report":
            return report(args, paths, authority_factory)
        if what == "incidents":
            return incidents(args, paths)
        return release(args, paths, authority_factory)
    except (zeroreport.ReportError, claims.ClaimError) as e:
        print(f"error: {e}")
        return 1
