"""The OS side of ``service`` calls: what an app gets when it asks (see servicespec.py).

Apps cannot read the audit log, run the security check, list a directory, touch the firewall
or install anything. They ask, and this file answers - after four checks that no handler can
skip, because ``ServiceHost.call`` runs them before the handler is even looked up:

1. the call is one of the specs in ``servicespec.SPECS`` with exactly its arguments (the
   protocol already checked; checked again here, because this is the door);
2. the app's manifest asked for the service's group (``service:GROUP``), and the owner
   permitted it to run with that manifest (kos/permit.py pins the declared permissions);
3. the password for the action is typed in the OS's own prompt, now, for this call - a
   handler that shows or changes private state calls ``authorize`` before it reads anything;
4. whatever the handler returns is scrubbed: every string loses its control and bidi
   characters (an app cannot be handed a way to move the owner's cursor), and the reply is
   size-limited.

This is where the OS's own commands live now. ``kos audit``, ``kos security``, ``kos ls``,
``kos scan``, ``kos cell`` and the rest are apps (kos/office/pack_system.py) that call these;
the command line only launches them. What is still in the core, and why, is in the README.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from . import firewall, kernel
from .auth import AUDIT_KEY_LABEL, AuditLog, AuthError, Authority, AuthorizationDenied
from .kapp import KApp, KAppError
from .paths import Paths
from .permit import PermitError, PermitStore
from .protocol import escape_text
from .servicespec import SPECS, SpecError
from .store import AppStore, TamperedError
from .vfs import VFSError, resolve_mixed

MAX_REPLY = 700_000
MAX_ENTRIES = 500
MAX_STR = 400_000          # per string; MAX_REPLY bounds the whole answer


class ServiceError(Exception):
    """A refusal with a reason the app may show."""


@dataclass
class Ctx:
    paths: Paths
    authority: Authority
    caller: str
    go: Optional[tuple] = None      # where the desktop goes once the app has its answer (a script to start)
    held: dict = field(default_factory=dict)    # what a handler keeps between two calls of the same running app


HANDLERS: dict[str, Callable[..., dict]] = {}


def service(name: str):
    if name not in SPECS:
        raise AssertionError(f"{name} has no spec in servicespec.py")

    def register(fn):
        HANDLERS[name] = fn
        return fn
    return register


def scrub(v: Any, limit: int = MAX_STR) -> Any:
    """Make everything in a reply safe to print: control characters become visible \\xNN."""
    if isinstance(v, str):
        return escape_text(v, limit)
    if isinstance(v, dict):
        return {escape_text(str(k), 100): scrub(x, limit) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [scrub(x, limit) for x in v]
    if isinstance(v, (bool, int)) or v is None:     # a decimal is not data the OS hands out: it becomes text below
        return v
    return escape_text(str(v), limit)


# ---- the authorization log ---------------------------------------------------------------------

@service("audit.tail")
def _audit_tail(ctx: Ctx, n: int) -> dict:
    with ctx.authority.authorize("audit.read"):
        rows = AuditLog(ctx.paths).tail(n)
    return {"entries": [{"t": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["t"])),
                         "outcome": e["outcome"], "action": e["action"], "target": e["target"]} for e in rows]}


@service("audit.verify")
def _audit_verify(ctx: Ctx) -> dict:
    with ctx.authority.authorize("audit.verify") as grant:
        rep = AuditLog(ctx.paths).verify(grant.key(AUDIT_KEY_LABEL))
    return {"ok": rep.ok, "entries": rep.entries, "chained": rep.chained, "anchored": rep.anchored,
            "legacy": rep.legacy, "trimmed": bool(rep.trimmed), "bad_line": rep.bad_line or 0,
            "problem": rep.problem or ""}


@service("activity.feed")
def _activity(ctx: Ctx, n: int) -> dict:
    from .activity import build_feed
    with ctx.authority.authorize("activity.read"):
        items = build_feed(ctx.paths, limit=n)
    return {"items": [{"t": time.strftime("%H:%M:%S", time.localtime(i.t)), "live": i.live, "text": i.text}
                      for i in items]}


# ---- the OS checking itself ---------------------------------------------------------------------

@service("security.check")
def _security(ctx: Ctx) -> dict:
    from .secure import FAIL, WARN, run_checks
    with ctx.authority.authorize("security.check"):
        checks = run_checks(ctx.paths)
    return {"checks": [{"level": c.level, "name": c.name, "detail": c.detail} for c in checks],
            "failed": sum(c.level == FAIL for c in checks), "warned": sum(c.level == WARN for c in checks)}


@service("system.report")
def _system(ctx: Ctx) -> dict:
    from . import firmware
    from .auth import PasswordStore
    from .sandbox import report
    with ctx.authority.authorize("system.read"):
        r = report()
        fw = firmware.probe()
    return {**{k: v for k, v in r.items() if k != "kos_kernel"}, "kos_kernel": r["kos_kernel"],
            "firmware": {"ok": fw.ok, "blocking": [f.name for f in fw.blocking], "reason": fw.reason() or ""},
            "password_configured": PasswordStore(ctx.paths).exists()}


@service("system.facts")
def _system_facts(ctx: Ctx, topic: str) -> dict:
    from . import sysinfo
    with ctx.authority.authorize("system.read", topic) as grant:
        return {"topic": topic, "facts": sysinfo.read(topic, paths=ctx.paths, grant=grant)}


@service("system.firmware")
def _firmware(ctx: Ctx, plan: bool) -> dict:
    from . import firmware
    with ctx.authority.authorize("system.read"):
        v = firmware.probe()
        out: dict = {"policy": v.policy, "lines": v.lines(), "ok": v.ok, "reason": v.reason() or "",
                     "protections": [{"name": n, "status": s, "note": t} for n, s, t in firmware.protections()]}
        if plan:
            items = firmware.plan(verdict=v)
            out["platform"] = firmware.platform_firmware()
            out["plan"] = [{"name": i.name, "state": i.state, "open": i.open_replacement, "advice": i.advice}
                           for i in items]
            out["summary"] = firmware.plan_summary(items)
    return out


# ---- looking after the disk ---------------------------------------------------------------------

@service("maintenance.owed")
def _owed(ctx: Ctx) -> dict:
    from .requires import Ledger
    with ctx.authority.authorize("system.read"):
        owed = Ledger(ctx.paths).owed()
    return {"owed": [{"target": e["target"], "trigger": e["trigger"], "pending": list(e["pending"])} for e in owed]}


@service("maintenance.settle")
def _settle(ctx: Ctx) -> dict:
    from .admin import settle
    return {"lines": settle(ctx.paths, ctx.authority)}


@service("maintenance.optimize")
def _optimize(ctx: Ctx) -> dict:
    from .optimize import optimize
    return {"summary": optimize(ctx.paths, ctx.authority).summary()}


# ---- files --------------------------------------------------------------------------------------

@service("files.list")
def _files_list(ctx: Ctx, path: str) -> dict:
    with ctx.authority.authorize("file.view", os.path.abspath(path)):
        vfs, last = resolve_mixed(path)
        if last:
            vfs.cd(last)
        entries = vfs.list()
    return {"path": vfs.pwd(), "truncated": len(entries) > MAX_ENTRIES,
            "entries": [{"name": e.name, "dir": bool(e.is_dir), "zip": bool(e.is_archive)}
                        for e in entries[:MAX_ENTRIES]]}


@service("files.read")
def _files_read(ctx: Ctx, path: str, limit: int) -> dict:
    with ctx.authority.authorize("file.view", os.path.abspath(path)):
        vfs, last = resolve_mixed(path)
        if not last:
            raise ServiceError("that is a directory, not a file")
        data = vfs.read_bytes(last)
    head = data[:limit]
    binary = b"\x00" in head
    text = head.decode("utf-8", errors="replace").replace("\t", "    ")
    # A control character in a string is made visible (see scrub), and a line ending is one: so the lines, too.
    return {"size": len(data), "shown": len(head), "binary": binary, "text": text, "lines": text.splitlines()}


@service("files.text")
def _files_text(ctx: Ctx, path: str, at: int, back: bool, codes: bool) -> dict:
    from . import textfile
    try:
        real, shown = _named(path)
        with ctx.authority.authorize("file.view", shown):
            part = textfile.PART
            while True:
                out = {"path": real, **textfile.read_part(real, at, back, codes, part)}
                if part <= textfile.SMALLEST or len(json.dumps(scrub(out))) <= MAX_REPLY - 1000:
                    return out
                part //= 2          # mostly characters that take several to write: send less of the file at once
    except textfile.TextFileError as e:
        raise ServiceError(str(e)) from None


def _named(path: str) -> tuple[str, str]:
    """(the real file, how the password prompt names it). A link's prompt says where it leads; the words in it come
    from the disk, so they are made safe first."""
    from . import textfile
    real = textfile.real_path(path)
    named = os.path.abspath(os.path.expanduser(path))
    return real, escape_text(real if real == named else f"{real} (that is where {named} leads)")


def _fitting(n: int, answer: Callable[[int], dict]) -> dict:
    """The longest answer that may be sent: ``answer(n)`` gives at most n rows."""
    while True:
        out = answer(n)
        if n <= 1 or len(json.dumps(scrub(out))) <= MAX_REPLY - 1000:
            return out
        n //= 2


@service("files.hash")
def _files_hash(ctx: Ctx, path: str) -> dict:
    from . import filebytes, textfile
    try:
        real, shown = _named(path)
        with ctx.authority.authorize("file.view", shown):
            return {"path": real, **filebytes.digest(real)}
    except (textfile.TextFileError, filebytes.BytesError) as e:
        raise ServiceError(str(e)) from None


@service("files.bytes")
def _files_bytes(ctx: Ctx, path: str, at: int, n: int) -> dict:
    from . import filebytes, textfile
    try:
        real, shown = _named(path)
        with ctx.authority.authorize("file.view", shown):
            return {"path": real, **filebytes.part(real, at, n)}
    except textfile.TextFileError as e:
        raise ServiceError(str(e)) from None


@service("files.same")
def _files_same(ctx: Ctx, path: str) -> dict:
    from . import filebytes, textfile
    try:
        real, shown = _named(path)
        with ctx.authority.authorize("file.view", shown + " (every file in it, to compare them)"):
            out = filebytes.same(real)
    except (textfile.TextFileError, filebytes.BytesError) as e:
        raise ServiceError(str(e)) from None
    return _fitting(len(out["groups"]), lambda n: {**out, "groups": out["groups"][:n]})


# ---- disks and running programs --------------------------------------------------------------------

@service("disks.list")
def _disks_list(ctx: Ctx) -> dict:
    from . import diskuse
    with ctx.authority.authorize("system.read", "disks"):
        return {"disks": diskuse.disks()}


@service("disks.usage")
def _disks_usage(ctx: Ctx, path: str, again: bool) -> dict:
    """One password counts a whole tree. The folders in it are then answered from that count, in this running app
    only: the prompt said the whole tree, and asking again for each folder would teach the owner to stop reading."""
    from . import diskuse, textfile
    held = ctx.held.get("disk")
    if again or held is None or not held.holds(path):
        try:
            real, shown = _named(path)
            with ctx.authority.authorize("file.view", shown + " (names and sizes in the whole tree)"):
                held = diskuse.Tree(real)
        except (textfile.TextFileError, diskuse.DiskError) as e:
            raise ServiceError(str(e)) from None
        ctx.held["disk"], path = held, real
    out = held.rows(path)
    return _fitting(len(out["rows"]), lambda n: {**out, "rows": out["rows"][:n]})


@service("programs.list")
def _programs_list(ctx: Ctx) -> dict:
    from . import programs
    with ctx.authority.authorize("programs.read"):
        return programs.read()


@service("programs.stop")
def _programs_stop(ctx: Ctx, pid: int, started: int, force: bool) -> dict:
    from . import programs
    try:
        with programs.Held(pid, started) as p:          # held before the owner is asked: the name in the prompt is
            shown = f"{escape_text(p.name)} (program {pid}{', without letting it save' if force else ''})"
            with ctx.authority.authorize("programs.stop", shown):       # the program that is stopped
                return {"name": p.name, "ended": p.stop(force)}
    except programs.ProgramsError as e:
        raise ServiceError(str(e)) from None


@service("picture.list")
def _picture_list(ctx: Ctx, path: str) -> dict:
    from . import picfile
    try:
        real, shown = _named(path)
    except picfile.PictureFileError as e:
        raise ServiceError(str(e)) from None
    with ctx.authority.authorize("file.view", shown):
        return picfile.folder(real)


@service("picture.open")
def _picture_open(ctx: Ctx, path: str, at: int) -> dict:
    """A photo takes several answers. The first asks the password for this one file and reads all of it; the others
    come from what was read then, for the same path and in this running app only, and end with the last part."""
    from base64 import b64encode
    from . import picfile
    if not at:
        ctx.held.pop("picture", None)
        try:
            real, shown = _named(path)
            with ctx.authority.authorize("file.view", shown):
                what, data = picfile.read(real)
        except picfile.PictureFileError as e:
            raise ServiceError(str(e)) from None
        ctx.held["picture"] = (path, real, what, data)
    held = ctx.held.get("picture")
    if held is None or held[0] != path or at >= len(held[3]):
        raise ServiceError("ask for the start of the picture first")
    _, real, what, data = held
    end = min(len(data), at + picfile.PART)
    if end == len(data):
        del ctx.held["picture"]
    return {"path": real, "kind": what, "size": len(data), "end": end, "data": b64encode(data[at:end]).decode("ascii")}


@service("scan.file")
def _scan_file(ctx: Ctx, path: str) -> dict:
    from .scan import scan_file
    with ctx.authority.authorize("file.view", os.path.abspath(path)):
        res = scan_file(Path(path))
    return {"clean": res.clean, "summary": res.summary(), "sha256": res.sha256,
            "findings": [{"path": f.path, "rule": f.rule, "severity": f.severity, "note": f.note}
                         for f in res.findings[:200]]}


# ---- the firewall -------------------------------------------------------------------------------

def _rule_dict(e: firewall.Entry) -> dict:
    return {"app": e.app, "proto": e.proto, "direction": e.direction, "host": e.host, "port": e.port}


@service("firewall.list")
def _fw_list(ctx: Ctx) -> dict:
    with ctx.authority.authorize("firewall.read") as grant:
        entries, state = firewall.FirewallStore(ctx.paths).load(grant.key(firewall.KEY_LABEL))
    firewall.collect(ctx.paths)                      # move the kernel's newest lines into the audit log
    k = kernel.default()
    log = [e for e in AuditLog(ctx.paths).tail(400) if e["action"].startswith("net.")][-60:]
    info: dict = {"present": k.present(), "role": k.role(), "required": k.required()}
    if k.present():
        try:
            info.update(k.status())
        except kernel.KernelError:
            pass
    return {"rules": [_rule_dict(e) for e in entries], "state": state, "kernel": info,
            "log": [{"t": time.strftime("%H:%M:%S", time.localtime(e["t"])), "outcome": e["outcome"],
                     "action": e["action"], "target": e["target"]} for e in log]}


def _fw_entry(app: str, proto: str, direction: str, host: str, port: int) -> firewall.Entry:
    try:
        return firewall.check_entry(app, proto, direction, host, port)
    except firewall.FirewallError as e:
        raise ServiceError(str(e)) from None


@service("firewall.allow")
def _fw_allow(ctx: Ctx, app: str, proto: str, direction: str, host: str, port: int) -> dict:
    e = _fw_entry(app, proto, direction, host, port)          # refused before any password is asked
    with ctx.authority.authorize("firewall.change", f"allow {app} {proto} {direction} {e.host}:{port}") as g:
        added = firewall.FirewallStore(ctx.paths).add(g.key(firewall.KEY_LABEL), e)
    return {"added": added, "rule": _rule_dict(e), "note": "takes effect the next time the app is opened"}


@service("firewall.remove")
def _fw_remove(ctx: Ctx, app: str, proto: str, direction: str, host: str, port: int) -> dict:
    e = _fw_entry(app, proto, direction, host, port)
    with ctx.authority.authorize("firewall.change", f"remove {app} {proto} {direction} {e.host}:{port}") as g:
        removed = firewall.FirewallStore(ctx.paths).remove(g.key(firewall.KEY_LABEL), e)
    return {"removed": removed, "rule": _rule_dict(e), "note": "takes effect the next time the app is opened"}


# ---- the Credential Manager ---------------------------------------------------------------------
# Secrets sealed at rest (kos/credentials.py, kos/crypto.py). The password is asked for every call, in the OS's
# own prompt, and the prompt names the credential; the audit log gets the action and the app, never a label or a
# value. Every refusal is one short code (refused / unavailable / not-found / exists / full), so no error ever
# carries what was stored.

def _cred_label(label: str) -> str:
    from . import credentials
    try:
        return credentials.check_field("label", label)
    except credentials.CredentialError:
        raise ServiceError("refused") from None


def _cred_do(ctx: Ctx, action: str, shown: str, work, create: bool = False):
    """Ask the password, open the data key, run ``work(dek)``, wipe the key. Maps every failure to a code."""
    from . import credentials, crypto
    with ctx.authority.authorize(action, ctx.caller, shown=shown) as grant:
        try:
            dek = crypto.dek_for(ctx.paths, grant, create=create)
        except crypto.CryptoError:
            raise ServiceError("unavailable") from None
        try:
            return work(dek)
        except credentials.CredentialError as e:
            raise ServiceError(e.code) from None
        except crypto.CryptoError:
            raise ServiceError("unavailable") from None
        finally:
            crypto.wipe(dek)


@service("credentials.list")
def _cred_list(ctx: Ctx) -> dict:
    from . import credentials, crypto
    if not credentials.exists(ctx.paths) and not crypto.keyring_exists(ctx.paths):
        with ctx.authority.authorize("credential.list", ctx.caller):
            return {"entries": []}              # nothing stored yet: no keyring is made just to list nothing
    return {"entries": _cred_do(ctx, "credential.list", "", lambda dek: credentials.list_rows(ctx.paths, dek))}


@service("credentials.get")
def _cred_get(ctx: Ctx, label: str) -> dict:
    from . import credentials
    label = _cred_label(label)
    return {"entry": _cred_do(ctx, "credential.get", repr(label), lambda dek: credentials.get(ctx.paths, dek, label))}


@service("credentials.add")
def _cred_add(ctx: Ctx, label: str, username: str, secret: str, url: str, notes: str) -> dict:
    from . import credentials
    try:
        entry = credentials.check_entry({"label": label, "username": username, "secret": secret, "url": url,
                                         "notes": notes})
    except credentials.CredentialError:
        raise ServiceError("refused") from None
    rows = _cred_do(ctx, "credential.add", repr(entry["label"]), lambda dek: credentials.add(ctx.paths, dek, entry),
                    create=True)
    return {"entries": rows}


@service("credentials.delete")
def _cred_delete(ctx: Ctx, label: str) -> dict:
    from . import credentials
    label = _cred_label(label)
    return {"entries": _cred_do(ctx, "credential.delete", repr(label),
                                lambda dek: credentials.delete(ctx.paths, dek, label))}


# ---- kernel cells -------------------------------------------------------------------------------

@service("cells.list")
def _cells_list(ctx: Ctx) -> dict:
    from .cells import CellManager
    with ctx.authority.authorize("cell.list"):
        cells = CellManager(ctx.paths).cells()
    return {"cells": [{"name": c["name"], "cid": c["cid"], "cpus": c["cpus"], "memory_mb": c["memory_mb"],
                       "running": bool(c["running"])} for c in cells]}


@service("cells.start")
def _cells_start(ctx: Ctx, name: str, kernel: str, initrd: str, memory: int, cpus: list) -> dict:
    from .cells import CellManager, CellSpec
    if not all(c.isdigit() and len(c) <= 4 for c in cpus):
        raise ServiceError("cpus must be core numbers")
    rec = CellManager(ctx.paths).start(CellSpec(name=name, kernel=kernel, initrd=initrd, memory_mb=memory,
                                                cpus=[int(c) for c in cpus]), ctx.authority)
    return {"name": rec["name"], "cpus": rec["cpus"], "cid": rec["cid"]}


@service("cells.stop")
def _cells_stop(ctx: Ctx, name: str) -> dict:
    from .cells import CellManager
    CellManager(ctx.paths).stop(name, ctx.authority)
    return {"stopped": name}


# ---- compute devices -------------------------------------------------------------------------------------
# The logic is kos/compute.py (decides only; runs nothing, opens nothing under /dev). Here is the door: the
# password is asked before any device is read, every choice is written to the audit log, and a link store
# that does not match its seal is believed by nobody (no linked devices are listed, and the answer says so).

def _compute_devices(ctx: Ctx, grant) -> tuple[list, str]:
    from . import compute, linkdev
    from .cells import CellManager
    note = ""
    try:
        peers = linkdev.LinkStore(ctx.paths).peers(grant.key("link-store"))
    except linkdev.LinkError:
        peers, note = [], "the link list does not match its seal, so no linked device is listed"
    return compute.probe(cells=CellManager(ctx.paths).cells(), peers=peers), note


def _device_view(d) -> dict:
    return {"id": d.id, "kind": d.kind, "name": d.name, "units": d.units, "memory_mb": d.memory_mb,
            "online": d.online, "remote": d.remote, "isolated": d.isolated, "runs": d.runs}


@service("compute.list")
def _compute_list(ctx: Ctx) -> dict:
    with ctx.authority.authorize("compute.list") as grant:
        devices, note = _compute_devices(ctx, grant)
    return {"devices": [_device_view(d) for d in devices], "note": note}


@service("compute.choose")
def _compute_choose(ctx: Ctx, task: str, memory: int, private: bool, isolate: bool) -> dict:
    from . import compute
    t = compute.Task(task, memory, private, isolate)
    label = f"{task} memory={memory} private={private} isolate={isolate}"
    with ctx.authority.authorize("compute.choose", label) as grant:
        devices, note = _compute_devices(ctx, grant)
        decision = compute.choose(t, devices)
        AuditLog(ctx.paths).record("compute.choose", label, decision.device.id if decision.device else "no device",
                                   key=grant.key(AUDIT_KEY_LABEL))
    return dict(decision.as_dict(), note=note)


# ---- apps and permissions -----------------------------------------------------------------------

@service("packages.list")
def _pkg_list(ctx: Ctx) -> dict:
    from .system import list_apps
    with ctx.authority.authorize("app.list"):
        rows = list_apps(ctx.paths)
        grants = PermitStore(ctx.paths).perms
        for r in rows:
            e = grants.get(r["name"], "run")
            r["approved_permissions"] = list((e or {}).get("declared") or [])
    return {"apps": rows}


@service("packages.install")
def _pkg_install(ctx: Ctx, path: str) -> dict:
    m = AppStore(ctx.paths).install(Path(path), ctx.authority)
    return {"name": m.name, "version": m.version, "modes": list(m.modes)}


@service("packages.update")
def _pkg_update(ctx: Ctx, path: str) -> dict:
    old, m = AppStore(ctx.paths).update(Path(path), ctx.authority)
    return {"name": m.name, "from": old, "to": m.version}


@service("packages.remove")
def _pkg_remove(ctx: Ctx, name: str) -> dict:
    AppStore(ctx.paths).remove(name, ctx.authority)
    return {"removed": name}


@service("packages.permit")
def _pkg_permit(ctx: Ctx, name: str, revoke: bool) -> dict:
    action = "app.revoke" if revoke else "app.permit"
    with ctx.authority.authorize(action, name):
        if revoke:
            PermitStore(ctx.paths).revoke(name)
            return {"name": name, "permitted": False}
        declared = KApp.from_file(ctx.paths.apps.joinpath(f"{name}.kapp")).manifest.permissions
        PermitStore(ctx.paths).grant(name, declared)
    return {"name": name, "permitted": True, "approved_permissions": list(declared)}


@service("packages.convert")
def _pkg_convert(ctx: Ctx, path: str, out: str, exe: str) -> dict:
    from .debconv import MAX_DEB, DebError, convert
    if os.path.lexists(out):
        raise ServiceError(f"{out} already exists; refusing to overwrite it")
    with open(path, "rb") as f:
        data = f.read(MAX_DEB + 1)
    try:
        kapp, report = convert(data, exe or None)
    except DebError as e:
        raise ServiceError(str(e)) from None
    ctx.authority.authorize("app.convert", report.kapp_name).close()
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(kapp)
    return {"summary": report.summary(), "wrote": out}


@service("permissions.list")
def _perm_list(ctx: Ctx) -> dict:
    from .permissions import Permissions
    with ctx.authority.authorize("space.list"):
        entries = Permissions(ctx.paths).list("space:")
    return {"grants": [{"space": e["resource"][6:], "app": e["app"], "level": e["level"]} for e in entries]}


@service("permissions.grant")
def _perm_grant(ctx: Ctx, app: str, space: str, level: str, revoke: bool) -> dict:
    from .permissions import Permissions
    resource = f"space:{space}"
    with ctx.authority.authorize("space.revoke" if revoke else "space.grant", f"{app}:{resource}"):
        perms = Permissions(ctx.paths)
        if revoke:
            return {"revoked": bool(perms.revoke(app, resource))}
        cur = perms.get(app, resource)
        if cur and cur["level"] == "own":
            raise ServiceError(f"{app} owns {resource}")
        perms.grant(app, resource, level)
    return {"app": app, "space": space, "level": level}


# ---- skills and code ----------------------------------------------------------------------------

@service("skills.make")
def _skills(ctx: Ctx) -> dict:
    from .cli import build_parser
    from .skillmaker import collect_apps, command_inventory, make_skills
    manifests, skipped = collect_apps(ctx.paths, ctx.authority)
    files, refused = make_skills(command_inventory(build_parser()), manifests)
    total, kept = 0, {}
    for rel, txt in files.items():
        total += len(txt)
        if total > 400_000:
            skipped.append("the rest was left out: too large to show")
            break
        kept[rel] = txt
    return {"files": kept, "skipped": skipped + refused}


@service("code.run")
def _code_run(ctx: Ctx, code: str, lang: str) -> dict:
    from .coderun import run_code
    lines: list[str] = []
    status = run_code(ctx.paths, lambda: ctx.authority, code, lang, out=lambda s: lines.append(str(s)[:2000]))
    return {"status": status, "output": lines[:200]}


# ---- linked devices, sync, migration, the local agent -------------------------------------------------
# The logic lives in kos/linkdev.py, syncer.py, migrate.py and agentrun.py (each has its own tests). What is
# here is only the door: the password is asked *before* anything is read, opened or connected, the caller's
# manifest already asked for the group, and a domain error becomes a refusal the app can show.

def _domain(fn):
    import functools

    @functools.wraps(fn)
    def run(ctx, **args):
        from .agentrun import AgentError
        from .linkdev import LinkError, Refusal
        from .migrate import MigrateError
        try:
            return fn(ctx, **args)
        except (LinkError, Refusal, MigrateError, AgentError) as e:
            raise ServiceError(str(e)) from None
    return run


def _when(t: int) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(t))


def _peer_view(p) -> dict:
    return {"name": p.name, "platform": p.platform, "id": p.device_id[:16], "scope": p.scope, "since": _when(p.linked_at)}


def _find_peer(peers: list, ident: str):
    hit = [p for p in peers if p.device_id.startswith(ident)]
    if len(hit) != 1:
        raise ServiceError("no linked device matches that id" if not hit else "that id matches more than one device: type more of it")
    return hit[0]


@service("link.list")
@_domain
def _link_list(ctx: Ctx) -> dict:
    from . import linkdev
    with ctx.authority.authorize("link.list") as grant:
        peers = linkdev.LinkStore(ctx.paths).peers(grant.key("link-store"))
        me = None
        if linkdev.Identity.exists(ctx.paths):
            i = linkdev.Identity.load(ctx.paths, grant)
            me = {"name": i.name, "platform": i.platform, "id": i.device_id[:16]}
    return {"me": me, "peers": [_peer_view(p) for p in peers]}


@service("connections.list")
def _connections_list(ctx: Ctx) -> dict:
    """One password for the whole picture. A damaged link or folder list is a line in ``problems``: the rest is
    still true, and nothing from the damaged list is shown."""
    from . import connections
    out: dict = {"me": None, "peers": [], "folders": [], "problems": []}
    with ctx.authority.authorize("connections.read") as grant:
        out.update(connections.read())
        try:
            from . import linkdev
            from .syncer import SyncError
        except ImportError:
            out["problems"].append("linked devices need the encryption library, which is not installed")
            return out
        try:
            out["peers"] = [_peer_view(p) for p in linkdev.LinkStore(ctx.paths).peers(grant.key("link-store"))]
            if linkdev.Identity.exists(ctx.paths):
                i = linkdev.Identity.load(ctx.paths, grant)
                out["me"] = {"name": i.name, "platform": i.platform}
        except linkdev.LinkError as e:
            out["problems"].append(str(e))
        try:
            out["folders"] = sorted(_folders(ctx).folders(grant.key("sync-folders")))
        except SyncError as e:
            out["problems"].append(str(e))
    return out


@service("connections.radio")
def _connections_radio(ctx: Ctx, kind: str, on: bool) -> dict:
    from . import connections
    label = {"wifi": "Wi-Fi", "bluetooth": "Bluetooth"}[kind]
    with ctx.authority.authorize("connections.radio", f"{label} {'on' if on else 'off'}"):
        try:
            return connections.set_radio(kind, on)
        except connections.ConnectionsError as e:
            raise ServiceError(str(e)) from None


@service("link.identify")
@_domain
def _link_identify(ctx: Ctx, name: str, platform: str) -> dict:
    from . import linkdev
    with ctx.authority.authorize("link.identity", name) as grant:
        i = linkdev.Identity.create(ctx.paths, grant, name, platform)
    return {"me": {"name": i.name, "platform": i.platform, "id": i.device_id[:16]}}


def _accept_one(paths: Paths, authority: Authority, host: str, port: int):
    """Wait (at most two minutes) for one connection on an address the firewall allows."""
    import socket
    from . import linkdev
    srv = linkdev.open_listener(paths, authority, host, port)
    try:
        srv.settimeout(120)
        try:
            conn, _ = srv.accept()
        except OSError:
            raise ServiceError("nobody connected within two minutes") from None
    finally:
        srv.close()
    return conn


@service("link.pair")
@_domain
def _link_pair(ctx: Ctx, role: str, host: str, port: int) -> dict:
    from . import linkdev
    with ctx.authority.authorize("link.identity", "to pair") as grant:
        ident = linkdev.Identity.load(ctx.paths, grant)
    if role == "connect":
        sock = linkdev.open_client(ctx.paths, ctx.authority, host, port)
    else:
        sock = _accept_one(ctx.paths, ctx.authority, host, port)
    offer = linkdev.start_pairing(sock, ident, initiator=(role == "connect"))
    p = ctx.authority.prompter
    p.info(f"Pairing with '{offer.peer_name}' ({offer.session.peer_public.hex()[:8]}...). Code: {offer.sas}")
    same = p.confirm(f"Does the other device show exactly {offer.sas}? Say no if it differs: that means someone is in between")
    peer = linkdev.finish_pairing(ctx.paths, ctx.authority, offer, bool(same))
    return {"linked": _peer_view(peer), "code": offer.sas}


@service("link.scope")
@_domain
def _link_scope(ctx: Ctx, device: str, scope: str) -> dict:
    from . import linkdev
    with ctx.authority.authorize("link.scope", f"{device} -> {scope}") as grant:
        key = grant.key("link-store")
        store = linkdev.LinkStore(ctx.paths)
        peer = _find_peer(store.peers(key), device)
        store.set_scope(key, peer.device_id, scope)
    AuditLog(ctx.paths).record("link.scope", f"{peer.name} {peer.device_id[:8]}", scope)
    return {"device": peer.name, "scope": scope}


@service("link.unlink")
@_domain
def _link_unlink(ctx: Ctx, device: str) -> dict:
    from . import linkdev
    with ctx.authority.authorize("link.remove", device) as grant:
        key = grant.key("link-store")
        store = linkdev.LinkStore(ctx.paths)
        peer = _find_peer(store.peers(key), device)
        store.remove(key, peer.device_id)
    AuditLog(ctx.paths).record("link.remove", f"{peer.name} {peer.device_id[:8]}", "unlinked")
    return {"unlinked": peer.name}


def _folders(ctx: Ctx):
    from .syncer import FolderStore
    return FolderStore(ctx.paths.state, forbidden=(ctx.paths.etc,))


@service("sync.folders")
@_domain
def _sync_folders(ctx: Ctx) -> dict:
    with ctx.authority.authorize("sync.read") as grant:
        folders = _folders(ctx).folders(grant.key("sync-folders"))
    return {"folders": [{"name": n, "path": p} for n, p in sorted(folders.items())]}


@service("sync.share")
@_domain
def _sync_share(ctx: Ctx, name: str, path: str) -> dict:
    from .syncer import SyncError
    try:
        with ctx.authority.authorize("sync.run", f"share {path} as {name}") as grant:
            real = _folders(ctx).add(grant.key("sync-folders"), name, path)
    except SyncError as e:
        raise ServiceError(str(e)) from None
    return {"name": name, "path": str(real)}


@service("sync.unshare")
@_domain
def _sync_unshare(ctx: Ctx, name: str) -> dict:
    with ctx.authority.authorize("sync.run", f"stop syncing {name}") as grant:
        gone = _folders(ctx).remove(grant.key("sync-folders"), name)
    if not gone:
        raise ServiceError(f"no shared folder called {name!r}")
    return {"name": name}


@service("sync.run")
@_domain
def _sync_run(ctx: Ctx, device: str, folder: str, host: str, port: int, dry: bool) -> dict:
    from . import linkdev, syncer
    log = AuditLog(ctx.paths)
    with ctx.authority.authorize("sync.run", f"{folder} with {device}") as grant:
        peer = _find_peer(linkdev.LinkStore(ctx.paths).peers(grant.key("link-store")), device)
        try:
            root = _folders(ctx).resolve(grant.key("sync-folders"), folder)
        except syncer.SyncError as e:
            raise ServiceError(str(e)) from None
        ident = linkdev.Identity.load(ctx.paths, grant)
    sock = linkdev.open_client(ctx.paths, ctx.authority, host, port)
    client = linkdev.connect_linked(sock, ident, peer)
    try:
        base = syncer.load_base(ctx.paths.state, peer.device_id, folder)
        try:
            rep, new_base = syncer.sync_once(client, folder, root, base, peer.device_id, peer.platform, dry)
        except syncer.SyncError as e:
            log.record("sync.run", f"{folder} with {peer.name}", "failed")
            raise ServiceError(str(e)) from None
        if not dry:
            syncer.save_base(ctx.paths.state, peer.device_id, folder, new_base)
    finally:
        client.close()
    log.record("sync.run", f"{folder} with {peer.name}", "dry-run" if dry else ("done" if rep.ok() else "partial"))
    return {"pulled": rep.pulled[:40], "pushed": rep.pushed[:40], "trashed": rep.trashed[:40],
            "conflicts": rep.conflicts[:40], "refused": [f"{p}: {why}" for p, why in rep.refused[:40]],
            "skipped": rep.skipped[:40], "counts": [len(rep.pulled), len(rep.pushed), len(rep.trashed),
                                                    len(rep.conflicts), len(rep.refused)], "dry": dry}


@service("sync.serve")
@_domain
def _sync_serve(ctx: Ctx, host: str, port: int) -> dict:
    from . import linkdev, syncer
    with ctx.authority.authorize("sync.read", "to share folders with a linked device") as grant:
        folders = _folders(ctx).folders(grant.key("sync-folders"))
        ident = linkdev.Identity.load(ctx.paths, grant)
        store_key = grant.key("link-store")           # so a stranger at the port cannot make the owner type a password
    store = _folders(ctx)

    def resolve(name: str):
        if name not in folders:
            raise syncer.SyncError(f"no shared folder called {name!r}")
        return store.check_path(folders[name])
    conn = _accept_one(ctx.paths, ctx.authority, host, port)
    handled = linkdev.serve_socket(ctx.paths, ctx.authority, ident, conn, syncer.make_handlers(resolve), store_key)
    return {"requests_handled": handled}


@service("migrate.export")
@_domain
def _migrate_export(ctx: Ctx, roots: list, out: str, apps: bool) -> dict:
    from . import migrate
    label = f"{out} (reads {', '.join(roots)[:150]}{' and your apps' if apps else ''})"
    s = migrate.export_bundle(ctx.paths, ctx.authority, [Path(r) for r in roots], Path(out), include_kos=apps, label=label)
    return {"files": s.files, "bytes": s.bytes, "left_behind": s.skipped[:40], "out": out}


@service("migrate.import")
@_domain
def _migrate_import(ctx: Ctx, bundle: str, dest: str, target: str) -> dict:
    from . import migrate
    r = migrate.import_bundle(ctx.paths, ctx.authority, Path(bundle), Path(dest), target)
    return {"written": len(r.written), "identical": len(r.identical), "kept_both": len(r.kept_both),
            "renamed": [f"{a} -> {b} ({why})" for a, b, why in r.renamed[:40]], "staged": r.staged[:40],
            "left_behind": r.skipped_at_source[:40], "bytes": r.bytes}


@service("agent.run")
@_domain
def _agent_run(ctx: Ctx, task: str, workspace: str, steps: int) -> dict:
    from . import agentrun
    ep = agentrun.local_endpoint(ctx.paths)
    from . import agenttools
    res = agentrun.run_agent(ctx.paths, ctx.authority, task, Path(workspace), agentrun.http_model(ctx.paths, ep),
                             max_steps=steps,
                             tools_factory=lambda grant: agenttools.harness(ctx.paths, ctx.authority, Path(workspace), grant))
    return {"stopped": res.stopped, "final": res.final,
            "steps": [{"n": s.n, "kind": s.kind, "tool": s.tool, "detail": s.detail[:200]} for s in res.steps]}


# ---- search and memory, the AI journal ----------------------------------------------------------------------
# The logic is in kos/recall.py and kos/aijournal.py (their own tests). Here is only the door: the password first,
# the key opened from that same grant and wiped after, and a domain error becomes a refusal the app can show.

def _recall(fn):
    import functools

    @functools.wraps(fn)
    def run(ctx, **args):
        from .aijournal import JournalError
        from .recall import RecallError
        try:
            return fn(ctx, **args)
        except (RecallError, JournalError) as e:
            raise ServiceError(str(e)) from None
    return run


def _with_index(ctx: Ctx, action: str, target: str, fn):
    from .recall import Index
    with ctx.authority.authorize(action, target) as grant:
        ix = Index.open(ctx.paths, grant)
    try:
        return fn(ix)
    finally:
        ix.close()


@service("search.query")
@_recall
def _search_query(ctx: Ctx, text: str, n: int) -> dict:
    from . import recall
    with ctx.authority.authorize("search.read", text[:80]) as grant:
        return recall.find(ctx.paths, grant, text, n)


@service("search.status")
@_recall
def _search_status(ctx: Ctx) -> dict:
    return _with_index(ctx, "search.read", "which folders are searched", lambda ix: ix.status())


@service("search.add")
@_recall
def _search_add(ctx: Ctx, path: str) -> dict:
    root = os.path.abspath(path)
    return _with_index(ctx, "search.index", f"search {root} from now on", lambda ix: ix.add_root(root))


@service("search.refresh")
@_recall
def _search_refresh(ctx: Ctx) -> dict:
    return _with_index(ctx, "search.index", "every searched folder, again", lambda ix: ix.refresh())


@service("search.forget")
@_recall
def _search_forget(ctx: Ctx, path: str) -> dict:
    root = os.path.abspath(path)
    return _with_index(ctx, "search.index", f"stop searching {root}", lambda ix: ix.forget_root(root))


@service("aiaudit.list")
@_recall
def _aiaudit_list(ctx: Ctx, n: int) -> dict:
    from . import aijournal
    rows = aijournal.with_journal(ctx.paths, ctx.authority, "ai.audit", f"the newest {n} actions",
                                  lambda j: j.entries())
    return {"entries": [aijournal.summary(r) for r in reversed(rows[-n:])], "total": len(rows)}


@service("aiaudit.show")
@_recall
def _aiaudit_show(ctx: Ctx, id: int) -> dict:
    from . import aijournal
    rows = aijournal.with_journal(ctx.paths, ctx.authority, "ai.audit", f"action #{id}", lambda j: j.entries())
    e = next((r for r in rows if r.get("id") == id), None)
    if e is None:
        raise ServiceError(f"there is no action #{id}")
    return {**aijournal.summary(e), "why": e.get("why", ""), "permission": e.get("permission") or {},
            "changes": [{"path": c["path"], "existed": c.get("existed", True), "deleted": c.get("after") is None}
                        for c in e.get("changes", [])],
            "explain": aijournal.explain(e)}


@service("aiaudit.undo")
@_recall
def _aiaudit_undo(ctx: Ctx, id: int, run: bool) -> dict:
    from . import aijournal

    def go(j):
        e = next((r for r in j.entries() if r.get("id") == id), None)
        if e is None:
            raise aijournal.JournalError(f"there is no action #{id}")
        return j.undo_run(e.get("run", "")) if run else j.undo(id)
    what = f"the whole run of action #{id}" if run else f"action #{id}"
    return aijournal.with_journal(ctx.paths, ctx.authority, "ai.undo", f"put back what {what} changed", go)


# ---- autofill for every app ------------------------------------------------------------------------------
# The logic is in kos/autofill.py (its own tests). Here is the door: a secret field, an unknown field or text with
# nothing in it is refused BEFORE the prompt; the prompt names the kind of field (from a fixed list), never the
# app's own label; the card is opened from the same grant and its key wiped after.

def _fill(fn):
    import functools

    @functools.wraps(fn)
    def run(ctx, **args):
        from .autofill import AutofillError
        try:
            return fn(ctx, **args)
        except AutofillError as e:
            raise ServiceError(str(e)) from None
    return run


def _fill_kind(field: str, kind, typed: str = "") -> str:
    from . import autofill
    k = autofill.field_kind(field, kind, typed)
    if k == autofill.SECRET:
        raise ServiceError("autofill never fills or keeps passwords, PINs, card numbers or codes: "
                           "the Credential Manager does")
    return k


def _with_card(ctx: Ctx, grant, work, create: bool = False):
    from . import autofill
    if not create and not autofill.card_file(ctx.paths).exists():
        return work(None)                       # nothing kept yet: no keyring is made just to read nothing
    card = autofill.Card.open(ctx.paths, grant, create=create)
    try:
        return work(card)
    finally:
        card.close()


@service("autofill.suggest")
@_fill
def _autofill_suggest(ctx: Ctx, field: str, kind, typed: str, n: int) -> dict:
    from . import autofill
    k = _fill_kind(field, kind, typed)
    if not k:
        raise ServiceError("autofill cannot tell what this field wants: give it a kind (email, phone, address ...)")
    with ctx.authority.authorize("autofill.fill", f"{ctx.caller}: {k}", shown=f"the {k} field in {ctx.caller}") as g:
        rows = _with_card(ctx, g, lambda c: c.suggest(k, typed, n, autofill.now()) if c else [])
    return {"kind": k, "suggestions": rows}


@service("autofill.remember")
@_fill
def _autofill_remember(ctx: Ctx, text: str, field: str, kind) -> dict:
    from . import autofill
    k = _fill_kind(field, kind)
    found = []
    if k:                                       # the value the owner put in a field of a known kind
        try:
            found = [{"kind": k, "value": autofill.check_value(k, text)}]
        except autofill.AutofillError:
            found = []
    if not found:
        found = autofill.find(text)
    if not found:
        return {"found": [], "actions": []}     # nothing to keep: no prompt
    now = autofill.now()

    def keep(card):
        on_card = {(r["kind"], r["value"]) for r in card.data["card"]}
        for f in found:
            if (f["kind"], f["value"]) in on_card:
                card.used(f["kind"], f["value"], now)
        card.remember([f for f in found if (f["kind"], f["value"]) not in on_card], ctx.caller, now)
        card.save()
    with ctx.authority.authorize("autofill.remember", ctx.caller, shown=f"{len(found)} things it is showing") as g:
        _with_card(ctx, g, keep, create=True)
    return {"found": found, "actions": autofill.actions_for(found)}


@service("fillcard.list")
@_fill
def _fillcard_list(ctx: Ctx) -> dict:
    with ctx.authority.authorize("autofill.read") as g:
        rows = _with_card(ctx, g, lambda c: c.rows() if c else [])
    return {"entries": rows}


@service("fillcard.add")
@_fill
def _fillcard_add(ctx: Ctx, kind: str, value: str, who: str) -> dict:
    from . import autofill
    v = autofill.check_value(kind, value)                   # a bad value is refused before the prompt
    w = autofill.clean(who or "me", autofill.MAX_WHO)
    if autofill.is_secret(w):
        raise ServiceError("that looks like a secret: the Credential Manager keeps those")

    def add(card):
        card.add(kind, v, w)
        card.save()
        return card.rows()
    with ctx.authority.authorize("autofill.change", f"add a {kind}") as g:
        return {"entries": _with_card(ctx, g, add, create=True)}


@service("fillcard.forget")
@_fill
def _fillcard_forget(ctx: Ctx, kind: str, value: str, who: str) -> dict:
    if kind != "found" and not value:
        raise ServiceError("say which value to forget")

    def forget(card):
        if card is None:
            return 0, []
        gone = card.forget(kind, value, who)
        card.save()
        return gone, card.rows()
    what = "everything found in apps" if kind == "found" and not value else f"a {kind}"
    with ctx.authority.authorize("autofill.change", f"forget {what}") as g:
        gone, rows = _with_card(ctx, g, forget)
    return {"forgotten": gone, "entries": rows}


# ---- the keyboard's layout and typing settings (kos/keylayout.py) ----------------------------------------

@service("keyboard.show")
def _keyboard_show(ctx: Ctx) -> dict:
    """No password: a layout's name is not private, and the app shows it before there is anything to change."""
    from . import keylayout
    problem = ""
    try:
        now = keylayout.current(ctx.paths)
    except keylayout.KeyboardError as e:
        now, problem = keylayout.Settings(), f"{e}; using the US layout"
    return {**now.as_dict(), "problem": problem, "layouts": keylayout.describe(), "accents": keylayout.ACCENTS}


@service("keyboard.change")
def _keyboard_change(ctx: Ctx, layout: str, repeat: str, caps: str) -> dict:
    from . import keylayout
    return keylayout.choose(ctx.paths, ctx.authority, keylayout.Settings(layout, repeat, caps)).as_dict()


# ---- senses, folder trees and zips ----------------------------------------------------------------------
# The reading is in kos/camera.py, kos/sensors.py, kos/filewalk.py and kos/ziprun.py. Here is only the door:
# the password is asked first, and a domain error becomes a refusal the app can show.

@service("camera.list")
def _camera_list(ctx: Ctx) -> dict:
    from . import camera
    with ctx.authority.authorize("camera.list"):
        return {"cameras": camera.list_cameras()}


@service("camera.capture")
def _camera_capture(ctx: Ctx, cams: list, width: int, height: int, count: int, every_ms: int) -> dict:
    import re
    from . import camera
    nodes = []
    for c in cams:
        m = re.match(r"^video([0-9]{1,3})$", c)
        if not m:
            raise ServiceError(f"{c[:20]!r} is not a camera name: use video0, video1, ...")
        nodes.append(int(m.group(1)))
    try:
        camera.check_budget(len(nodes), width, height, count, every_ms)       # refuse before asking
    except camera.CameraError as e:
        raise ServiceError(str(e)) from None
    with ctx.authority.authorize("camera.capture", ",".join(f"video{n}" for n in nodes)):
        try:
            return camera.capture(nodes, width, height, count, every_ms)
        except camera.CameraError as e:
            raise ServiceError(str(e)) from None


@service("sensor.list")
def _sensor_list(ctx: Ctx) -> dict:
    from . import sensors
    with ctx.authority.authorize("sensor.list"):
        return {"sensors": sensors.list_sensors()}


@service("sensor.read")
def _sensor_read(ctx: Ctx, index: int) -> dict:
    from . import sensors
    with ctx.authority.authorize("sensor.read", f"iio:device{index}"):
        try:
            return sensors.read_sensor(index)
        except sensors.SensorError as e:
            raise ServiceError(str(e)) from None


@service("sensor.sweep")
def _sensor_sweep(ctx: Ctx) -> dict:
    from . import sensors
    with ctx.authority.authorize("sensor.sweep"):
        return sensors.sweep()


@service("clock.now")
def _clock_now(ctx: Ctx) -> dict:
    with ctx.authority.authorize("clock.read"):
        return {"t": time.time_ns() // 1_000_000_000}


@service("files.walk")
def _files_walk(ctx: Ctx, path: str, limit: int, depth: int, heads: bool) -> dict:
    from . import filewalk
    root = os.path.abspath(path)
    with ctx.authority.authorize("file.view", root + (" (the whole tree, with the start of its text files)" if heads
                                                      else " (the whole tree)")):
        return filewalk.walk(root, limit, depth, heads)


@service("zip.run")
def _zip_run(ctx: Ctx, path: str, seconds: int) -> dict:
    from . import ziprun
    lines: list[str] = []
    try:
        res = ziprun.run_zip(ctx.paths, lambda: ctx.authority, path, seconds, out=lambda s: lines.append(str(s)[:2000]))
    except ziprun.ZipRunError as e:
        raise ServiceError(str(e)) from None
    return {**res, "output": lines[:200]}
# ---- no reboot ----------------------------------------------------------------------------------
# The logic is in kos/norestart.py (its own tests). Here is only the door: the password is asked before
# anything is read or swapped, the caller's manifest already asked for 'service:norestart', and a domain error
# becomes a refusal the app can show. The watcher is not started here: it is a fresh process that is handed
# three derived keys over a pipe (never the password), and this process wipes its own copy at once.

def _norestart(fn):
    import functools

    @functools.wraps(fn)
    def run(ctx, **args):
        from .norestart import NoRestartError
        try:
            return fn(ctx, **args)
        except NoRestartError as e:
            raise ServiceError(str(e)) from None
    return run


def _nr_row(r) -> dict:
    return {"id": r.id, "name": r.name, "mode": r.mode, "running": r.running, "installed": r.installed,
            "state": r.state, "why": r.why}


@service("norestart.status")
@_norestart
def _nr_status(ctx: Ctx) -> dict:
    from . import norestart
    with ctx.authority.authorize("norestart.read"):
        rep = norestart.report(ctx.paths)
    auto = None if rep.auto is None else {**rep.auto, "minutes_left": max(0, (rep.auto["until"] - time.time_ns() // 1_000_000_000) // 60)}
    return {"reboot_needed": rep.reboot_needed, "reboot": rep.reboot, "session": rep.session,
            "apps": [_nr_row(r) for r in rep.apps[:MAX_ENTRIES]], "auto": auto}


@service("norestart.refresh")
@_norestart
def _nr_refresh(ctx: Ctx, app: Optional[str]) -> dict:
    from . import norestart
    app = app or ""                                           # no app named: every one that is safe to swap
    with ctx.authority.authorize("norestart.refresh", app) as grant:
        lease = norestart.Lease.from_grant(grant, 120)          # for this call only
    try:
        results = norestart.refresh(ctx.paths, lease, only=app)
        rows = norestart.scan(ctx.paths)
    finally:
        lease.wipe()
    return {"results": [{"name": r.name, "from": r.old, "to": r.new, "outcome": r.outcome, "why": r.why}
                        for r in results],
            "apps": [_nr_row(r) for r in rows[:MAX_ENTRIES]]}


@service("norestart.auto")
@_norestart
def _nr_auto(ctx: Ctx, hours: int) -> dict:
    from . import norestart
    if norestart.watcher_state(ctx.paths) is not None:           # say so before the password is asked
        raise ServiceError("automatic swapping is already on (stop it first to change the hours)")
    seconds = hours * 3600
    with ctx.authority.authorize("norestart.auto", f"{hours}h") as grant:
        lease = norestart.Lease.from_grant(grant, seconds)
    try:
        pid = norestart.start_watcher(ctx.paths, lease, seconds)
    finally:
        lease.wipe()
    return {"pid": pid, "hours": hours, "until": time.time_ns() // 1_000_000_000 + seconds}


@service("norestart.stop")
@_norestart
def _nr_stop(ctx: Ctx) -> dict:
    from . import norestart
    with ctx.authority.authorize("norestart.stop"):
        stopped = norestart.stop_watcher(ctx.paths)
    return {"stopped": stopped}


# ---- keyboard shortcuts --------------------------------------------------------------------------
# The rules are in kos/shortcuts.py. Every change answers with the whole view again, read under the same
# password, so one change is one prompt.

def _shortcuts(fn):
    import functools

    @functools.wraps(fn)
    def run(ctx, **args):
        from .crypto import CryptoError
        from .routine import RoutineError
        from .shortcuts import ShortcutError
        try:
            return fn(ctx, **args)
        except (ShortcutError, RoutineError, CryptoError) as e:
            raise ServiceError(str(e)) from None
    return run


def _app_names(ctx: Ctx) -> list:
    return sorted(a.name for a in AppStore(ctx.paths).installed())


def _shortcuts_view(ctx: Ctx, own: dict, problem: str = "") -> dict:
    from . import shortcuts
    return {**shortcuts.view(ctx.paths, own, problem), "apps": _app_names(ctx)}


@service("shortcuts.view")
@_shortcuts
def _shortcuts_show(ctx: Ctx) -> dict:
    from . import shortcuts
    from .crypto import CryptoError
    with ctx.authority.authorize("shortcuts.read") as grant:
        data = _shortcuts_view(ctx, *shortcuts.load_or_say(ctx.paths, grant))
        try:
            return {**data, **_scripts(ctx, grant)}
        except CryptoError as e:
            return {**data, "scripts": [], "problem": data["problem"] or f"your scripts can not be read ({e})"}


def _scripts(ctx: Ctx, grant) -> dict:
    from .routine import catalog
    return {"scripts": [{"name": r.name, "steps": [line[len("kos "):] for line in r.lines()]}
                        for r in catalog(ctx.paths, grant)]}


@service("shortcuts.save-script")
@_shortcuts
def _script_save(ctx: Ctx, name: str, steps: str, replace: bool) -> dict:
    from . import routine
    out: dict = {}
    lines = [s.strip() for s in steps.split("\n") if s.strip()]
    if not lines:
        raise ServiceError("a script needs at least one step")
    routine.add(ctx.paths, ctx.authority, name, lines, replace, then=lambda g: out.update(_scripts(ctx, g)))
    return out


@service("shortcuts.remove-script")
@_shortcuts
def _script_remove(ctx: Ctx, name: str) -> dict:
    from . import routine
    out: dict = {}
    routine.remove(ctx.paths, ctx.authority, name, then=lambda g: out.update(_scripts(ctx, g)))
    return out


@service("shortcuts.run-script")
@_shortcuts
def _script_run(ctx: Ctx, name: str) -> dict:
    """Runs nothing here and reads nothing: a script's steps need the terminal this app is using. The desktop
    leaves the app, asks the password (``routine.run``) and only then opens the list and starts."""
    from .routine import check_name
    from .shortcuts import desktop_running
    name = check_name(name)
    if not desktop_running():
        raise ServiceError("a script starts from the desktop (kos boot desktop); in a terminal: kos routine run NAME")
    ctx.go = ("script", name)
    return {}


@service("shortcuts.use")
@_shortcuts
def _shortcuts_use(ctx: Ctx, profile: str) -> dict:
    from . import shortcuts
    return _shortcuts_view(ctx, *shortcuts.choose_and_load(ctx.paths, ctx.authority, profile)[1:])


@service("shortcuts.set")
@_shortcuts
def _shortcuts_set(ctx: Ctx, key: str, does: str) -> dict:
    from . import shortcuts
    c, own = shortcuts.set_own(ctx.paths, ctx.authority, key, does, lambda: _app_names(ctx))
    return {**_shortcuts_view(ctx, own), "changed": c}


@service("shortcuts.clear")
@_shortcuts
def _shortcuts_clear(ctx: Ctx, key: str) -> dict:
    from . import shortcuts
    return _shortcuts_view(ctx, shortcuts.clear_own(ctx.paths, ctx.authority, key))


# ---- the door -----------------------------------------------------------------------------------

_ERRORS = (AuthorizationDenied, AuthError, KAppError, PermitError, TamperedError, VFSError, OSError,
           ServiceError, firewall.FirewallError, kernel.KernelError, ValueError)


class ServiceHost:
    """One per running app: who it is, and which groups its manifest asked for."""

    def __init__(self, paths: Paths, caller: str, groups: frozenset[str]):
        self.paths, self.caller, self.groups = paths, caller, frozenset(groups)
        self.go: Optional[tuple] = None      # set by a handler, taken by the session after the answer is sent
        self.held: dict = {}                 # gone with the running app

    def call(self, msg: dict, authority: Authority) -> dict:
        """``msg`` is a validated service message. Always returns a reply; never raises."""
        reply = {"cmd": "service", "id": msg.get("id", 0), "ok": False, "detail": "", "data": {}}
        try:
            spec = SPECS.get(msg.get("name"))
            if spec is None:
                raise ServiceError("no such service")
            if spec.group not in self.groups:
                raise ServiceError(f"this app did not ask for 'service:{spec.group}' in its manifest")
            try:
                args = spec.check(msg.get("args", {}))
            except SpecError as e:
                raise ServiceError(str(e)) from None
            fn = HANDLERS.get(spec.name)
            if fn is None:
                raise ServiceError("this service is not implemented")
            ctx = Ctx(self.paths, authority, self.caller, held=self.held)
            data = scrub(fn(ctx, **args))
            if len(json.dumps(data)) > MAX_REPLY:
                raise ServiceError("the answer is too large to send")
            self.go = ctx.go
            reply.update(ok=True, data=data)
        except _ERRORS as e:
            reply["detail"] = escape_text(str(e) or type(e).__name__, 300)
        except Exception as e:      # a handler bug must not take the session down, nor leak a traceback
            reply["detail"] = f"internal error in {msg.get('name')}: {type(e).__name__}"
        return reply
