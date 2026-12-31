"""Command line: ``kos <command>`` and the ``run`` shortcut.

    kos setup                       choose your password (first boot)
    kos passwd                      change it (re-seals every installed app)
    kos pack DIR -o APP.kapp        build an app zip from a directory
    kos pack APPDIR -o FOLDER       a group of apps: one .kapp per app (NAME.py + NAME.json, or a folder with a manifest), each with only its own permissions
    kos install APP.kapp            install (the zip is stored as-is, sealed); a folder installs every .kapp in it
    kos update APP.kapp             update to a newer version (no downgrades)
    kos view FILE                   view a file (password first)
    kos remove NAME
    kos list
    run NAME                        run the app as a text (TUI) page
    run text NAME                   run it as plain text only: no colours, no cursor, no screen
    run graphical NAME              run the app's graphical version
    run chars NAME                  run the graphical version drawn with characters (no framebuffer, mouse works)
    run cmd NAME                    run it with no drawing: raw command stream
    run [graphical|text|chars|cmd] NAME --cell C   run it inside kernel cell C
    kos run --admin NAME            run one app as administrator: one password, then yes/no questions
    kos open [graphical|text|chars|cmd] NAME   open an app in the background, return immediately
    kos go kos://NAME[/path][?q]    open an address, like a browser's address bar (run/open take them too)
    kos extend NAME                 switch an extension or mod on for the app it extends (password)
    kos extend --revoke NAME / --list
    kos overlay order MOD...        set the load order of mod file layers, last wins (password)
    kos overlay show [FOLDER]       the merged files and who provides each (password)
    kos overlay conflicts           every file more than one mod provides, who wins (password)
    kos ps                          list apps opened with 'kos open'
    kos attach ID                   connect your terminal to an open app (Ctrl-Q detaches)
    kos close ID                    stop an app opened with 'kos open'
    kos control ID mouse move X Y / click BUTTON X Y / scroll DY X Y
    kos control ID keyboard KEY [KEY...]   drive a booted device with a command
    kos desktop install             pack, scan, install + permit the taskbar, App Library, mouse, keyboard, display, wallpaper
    kos boot desktop [--graphical|--chars]  the desktop screen + App Library + search; right mouse = App Library, Windows key = search
    kos ls PATH / kos cat PATH      browse/view real dirs and zips - never extracted
    kos explore [PATH]              interactive cd/ls/cat, straight into zip files
    kos activity                    one feed: open apps + recent password decisions
    kos permit NAME                 give an app permission to run (password still needed every run)
    kos permit --revoke NAME        take that away
    kos scan file PATH              scan a file or zip right now (no password needed)
    kos scan watch DIR...           scan every file written here until Ctrl-C, or Ctrl-Q in the KOS shell (password)
    kos update all --from DIR       update every installed app that's newer in DIR, scanned first
    kos optimize                    recompress apps, prune dead state, reclaim disk space
    kos debian check|upgrade|confirm|undo|status   upgrade this Debian machine to KOS in place
    kos model fetch|start|stop|status   the assistant's own model on this computer (offered by kos setup)
    kos mv SRC DST                  move a file: separate passwords for move, optimize, scan
    kos cell start NAME --kernel K --initrd I [--cpus 2,3] [--memory 256]
    kos cell list | kos cell stop NAME
    kos doctor                      which kernel protections are available
    kos firmware                    management processors (Intel ME, AMD PSP, BMC) and whether the OS may boot
    kos chip [enroll|remove|recover]  security chip (TPM) as a second factor: status needs no password
    kos chip allow [invite|add|remove] [NAME]  which computers' chips may open this drive (password always too)
    kos hardware scan               map every device and connection into the permission store (password)
    kos hardware [show|links] [TEXT]  list the saved devices or connections (password)
    kos audit                       show the authorization log
    kos admin on [--minutes N] | off    one password, then everyday commands here need none until it ends
    kos admin [status|boot|lock]    the elevated administrator keyboard (boots at login)
    kos write PATH --text T         write a file: admin keyboard + security scan + disk optimize
    kos backup add PATH...          back up files/folders: scanned, stored once per content (password)
    kos backup [list]               what is backed up and how much deduplication saved (password)
    kos backup restore ID DIR       put one item back in DIR; guarded write, never overwrites
    kos backup remove ID            forget one item (its body goes when nothing else uses it)
    kos backup link APP URL         back up an app as its https address + SHA-256, not its bytes (password)
    kos backup links                the linked apps and the space saved
    kos backup fetch APP            download a linked app, verify the hash, scan, install (password)
    kos backup unlink APP           forget a link
    kos movein [OS]                 where your Windows/Debian/macOS/ChromeOS/Android/iPhone folders go in KOS
    kos movein OS --from DIR [--copy]   look at (or copy) an old home into /home/owner (password)
    kos keyboard                    the Keyboard app: layout, key repeat, Caps Lock, on-screen keyboard
    kos shortcuts [show|list|use OS]    the keyboard shortcuts you know from another system (use: password)
    kos shortcuts mine|set KEY DOES|clear [KEY]   your own keys on top of them (password); app: shortcuts
    kos snapshot create [NAME]      record the whole OS (not /home) so it can be rolled back (password)
    kos snapshot [list]             the system snapshots (password)
    kos snapshot restore ID         roll the whole OS back; --dry-run shows what changes (owner's password)
    kos snapshot remove ID          delete a snapshot
    kos routine add NAME --step CMD chain commands into one named routine (repeat --step)
    kos routine run NAME            run its steps in order; each asks its own command's password
    kos routine [list] | remove NAME
    kos folders [create]            the standard data folders; create makes them (password)
    kos do WORDS...                 one line of human language, run as one command
    kos line [--explain]            the line shell: every line you type is a command
"""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import socket
import sys
from pathlib import Path
from typing import Optional

from . import corekeys, elevate, loader
from .admin import AdminError, WriteBlocked
from .ai import AIError
from .backup import BackupError, VaultTamperedError
from .routine import RoutineError
from .snapshot import SnapshotError
from .movein import MoveInError
from .shortcuts import ShortcutError
from .launchmap import APP_FOR_COMMAND
from .auth import (AuthError, Authority, AuthorizationDenied, KdfParams, PasswordStore,
                   core_errors, derive_master, subkey, type_password)
from .cells import CellError
from .corekeys import Keys
from .exact import frac
from .crypto import CryptoError
from .kapp import MANIFEST, KApp, KAppError, has_program_below, pack, pack_tree
from .paths import Paths
from .permit import PermitError
from .protect import ProtectError
from .prompt import NoTTY, TTYPrompter, eprint, line as ask_line
from .registry import RegistryError
from .runtimes import LanguageError
from .sandbox import SandboxError, report
from .store import SEAL_KEY_LABEL, AppStore, TamperedError, VirusFoundError
from .admin import AdminError
from .autonomy import AutonomyError
from .watch import WatchError
from .system import SystemBridge, bridge_for, close_instance, open_background
from .vfs import VFSError


def _authority(paths: Paths) -> tuple[Authority, TTYPrompter]:
    prompter = TTYPrompter()
    return Authority(paths, prompter, elevation=elevate.Session(paths)), prompter


def _authorize_or_redeem(paths: Paths, args, action: str, target: str):
    """The one place `--token` is handled: with a token, this needs no
    terminal and no password at all - only a temporary grant a human
    already, explicitly issued in advance (see `kos autonomy`). Without
    one, it's the normal live password prompt. Only a short allowlist of
    actions can ever be redeemed this way - see `kos/autonomy.py`."""
    token = getattr(args, "token", None)
    if token:
        from .autonomy import AutonomyStore
        return AutonomyStore(paths).redeem(token, action, target)
    return _authority(paths)[0].authorize(action, target)


def _authorize_or_redeem_privileged(paths: Paths, args, action: str, target: str):
    """Like `_authorize_or_redeem`, but for the higher, `--privileged-token`
    tier (`kos/autonomy.py`'s `PRIVILEGED_ACTIONS`) - the only kind of grant
    that can actually derive `kapp-seal`, because minting one needed the
    admin password specifically."""
    token = getattr(args, "privileged_token", None)
    if token:
        from .autonomy import AutonomyStore
        return AutonomyStore(paths).redeem_privileged(token, action, target)
    return _authority(paths)[0].authorize(action, target)


def _view(paths: Paths, what: str) -> None:
    """Looking at what is installed, open, logged or owed needs the password too: the audit log and
    the activity feed show what you did and which apps you run. Refused before anything is printed."""
    authority, _ = _authority(paths)
    authority.authorize("state.view", what).close()


def _new_password(prompter: TTYPrompter, keys: Optional[Keys] = None) -> Keys:
    """A new password, typed twice, in ``keys`` (new ones if there are none). Without one, ``keys`` are wiped."""
    with core_errors():
        keys = corekeys.hold() if keys is None else keys
        try:
            for _ in range(3):
                a = type_password(prompter, "New password: ", keys, 0)
                b = type_password(prompter, "Type it again: ", keys, 1)
                if a is not None and b is not None and keys.typed and keys.same():
                    if keys.typed < 8:
                        prompter.info("Use at least 8 characters.")
                        continue
                    return keys
                prompter.info("Passwords did not match.")
            raise AuthError("password not set")
        except BaseException:
            keys.wipe()
            raise


def _kdf(args) -> KdfParams:
    if getattr(args, "fast_kdf", False):
        eprint("WARNING: --fast-kdf makes password guessing ~8x cheaper. Development only.")
        return KdfParams.fresh(n=2**14)
    return KdfParams.fresh()


def cmd_setup(args, paths: Paths) -> int:
    store = PasswordStore(paths)
    if store.exists():
        raise AuthError("already set up; use 'kos passwd' to change the password")
    prompter = TTYPrompter()
    prompter.info("Choose the password that will protect everything on this system.\n"
                  "You will type it to boot, to log in, to run apps and to boot devices.")
    store.create(_new_password(prompter), params=_kdf(args)).wipe()
    print("Password set. Nothing on this system will run without it.")
    # The install's last step: the assistant's own model (kos/localmodel.py). Offline skips it with one line;
    # nothing here can make setup fail, because the password is already set.
    from . import localmodel
    try:
        localmodel.offer_at_setup(paths, Authority(paths, prompter), getattr(args, "model", "ask") or "ask")
    except (AuthorizationDenied, AuthError) as e:
        print(f"Assistant model: not downloaded ({e}). Later: kos model fetch")
    _setup_from_os(paths, prompter, getattr(args, "from_os", "") or "")
    return 0


def _setup_from_os(paths: Paths, prompter, name: str) -> None:
    """Setup's last step: the shortcuts and folder map of the system the owner is coming from. Like the model,
    nothing here can make setup fail: the password is already set."""
    from . import movein, shortcuts
    if not name:
        print("Coming from Windows, macOS, Debian, ChromeOS, Android or an iPhone? "
              "'kos shortcuts use OS' gives you its keys; 'kos movein OS' shows where its folders go.")
        return
    try:
        p = shortcuts.choose(paths, Authority(paths, prompter), name)
        print(f"Shortcuts: {p.title} (kos shortcuts show).")
    except (shortcuts.ShortcutError, AuthorizationDenied, AuthError) as e:
        print(f"Shortcuts: not changed ({e}). Later: kos shortcuts use OS")
    try:
        src = movein.source(name)
        print(f"Your {src.title} folders: kos movein {src.name} --from FOLDER (FOLDER: {src.home}).")
    except movein.MoveInError:
        pass


def cmd_passwd(args, paths: Paths) -> int:
    authority, prompter = _authority(paths)
    store = AppStore(paths)
    from . import crypto
    with authority.authorize("auth.change") as old:
        new_pw = _new_password(prompter)
        params = _kdf(args)
        with derive_master(new_pw, params, authority.store.chip_secret()) as master:   # keeps the chip
            with crypto.rekey(paths, old, master):     # the sealed data key moves to the new password, crash-safe
                n = store.reseal_all(old, subkey(master, SEAL_KEY_LABEL))
                authority.store.write(params, master, authority.store.throttle_base())
    print(f"Password changed; {n} app(s) re-sealed.")
    print("Remember to also change the disk password: cryptsetup luksChangeKey <root device>")
    return 0


def cmd_prove(args, paths: Paths) -> int:
    """`kos prove`: write, check and fix proofs; hunt for holes; report zero-days. See kos/provecmd.py."""
    from . import provecmd
    return provecmd.run(args, paths, lambda: _authority(paths)[0])


def cmd_chip(args, paths: Paths) -> int:
    """`kos chip` shows the security chip (no password); enroll | remove | recover change how the
    password is protected. See kos/chip.py and kos/chipcmd.py."""
    from . import chipcmd
    what = getattr(args, "what", None) or "status"
    if what == "status":
        print("\n".join(chipcmd.describe(paths)))
        return 0
    if what == "allow" and (getattr(args, "allow_cmd", None) or "list") == "list":
        print("\n".join(chipcmd.allow_lines(paths)))
        return 0
    authority, prompter = _authority(paths)
    if what == "enroll":
        return chipcmd.enroll(paths, authority, prompter, args.pcr, args.name or "computer 1")
    if what == "remove":
        return chipcmd.remove(paths, authority, prompter)
    if what == "allow":
        sub_cmd, name = getattr(args, "allow_cmd", None), getattr(args, "allow_name", None) or ""
        if sub_cmd == "invite":
            return chipcmd.invite(paths, authority, prompter, name or args.name or "", args.hours)
        if sub_cmd == "add":
            return chipcmd.add(paths, authority, prompter, args.recovery, name or args.name or "", args.pcr)
        if sub_cmd == "remove":
            return chipcmd.allow_remove(paths, authority, prompter, name)
    return chipcmd.recover(paths, authority, prompter, args.drop_chip, args.name or "")


def cmd_pack(args, paths: Paths) -> int:
    authority, _ = _authority(paths)
    authority.authorize("app.pack", os.path.abspath(args.dir)).close()
    src = Path(args.dir)
    if (src / MANIFEST).is_file() and not has_program_below(src, pairs=False):
        m = pack(src, Path(args.output))
        print(f"packed {m.name} {m.version} -> {args.output}")
        return 0
    # A group of apps (a folder with no manifest): one .kapp per app in the folder OUTPUT, each with
    # only its own permissions. A folder app with an app inside it is refused by pack_tree.
    out = Path(args.output)
    if out.suffix == ".kapp":
        raise KAppError(f"{src} is a group of apps: give -o a folder, one .kapp is written per app")
    for m in pack_tree(src, out):
        perms = ", ".join(m.permissions) or "none"
        print(f"packed {m.name} {m.version} -> {out / (m.name + '.kapp')}   permissions: {perms}")
    if not (src / MANIFEST).is_file():
        print(f"{src.name} is a group, not an app, and has no permissions; install and permit each app")
    return 0


def cmd_install(args, paths: Paths) -> int:
    """Normally: pass the live `Authority` straight through - `AppStore._install`
    parses each file and asks for the password against the app's real name in
    one step. A folder of programs (what `kos pack` wrote) installs each one on
    its own, scanned and sealed on its own, each asking for the password. Only
    with `--privileged-token` do we look at the name *first*, so the grant we
    redeem is checked against exactly the app actually being installed, not
    just whatever the grant's issuer typed by hand."""
    src = Path(args.file)
    token = getattr(args, "privileged_token", None)
    if token:
        if src.is_dir():
            raise KAppError("--privileged-token installs one .kapp file, not a folder")
        from .autonomy import AutonomyStore
        from .kapp import KApp
        name = KApp.from_file(src).manifest.name
        grant = AutonomyStore(paths).redeem_privileged(token, "app.install", name)
        m = AppStore(paths).install(src, grant)
        print(f"installed {m.name} {m.version} (modes: {', '.join(m.modes)}) - kept zipped, sealed")
        return 0
    authority, _ = _authority(paths)
    src = Path(args.file)
    # A folder of programs (what `kos pack` wrote): each one is installed on its own, scanned and
    # sealed on its own, and asks for the password on its own.
    files = sorted(src.glob("*.kapp")) if src.is_dir() else [src]
    if not files:
        raise KAppError(f"no .kapp files in {src}")
    for f in files:
        m = AppStore(paths).install(f, authority)
        print(f"installed {m.name} {m.version} (modes: {', '.join(m.modes)}) - kept zipped, sealed")
    return 0


def cmd_update(args, paths: Paths) -> int:
    authority, _ = _authority(paths)
    if args.file == "all":
        if not args.from_dir:
            raise KAppError("usage: kos update all --from DIR")
        authority.authorize("app.update.all").close()
        rows = AppStore(paths).update_all(Path(args.from_dir), authority)
        if not rows:
            print("nothing to update")
        for name, outcome, detail in rows:
            print(f"{name:20} {outcome:15} {detail if detail is not None else ''}")
        flagged = [r for r in rows if r[1] == "flagged"]
        return 3 if flagged else 0
    old, m = AppStore(paths).update(Path(args.file), authority)
    print(f"updated {m.name} {old} -> {m.version} (re-sealed)")
    return 0


def cmd_remove(args, paths: Paths) -> int:
    authority, _ = _authority(paths)
    AppStore(paths).remove(args.name, authority)
    print(f"removed {args.name}")
    return 0


def cmd_list(args, paths: Paths) -> int:
    from .system import list_apps
    _view(paths, "apps")
    apps = AppStore(paths).installed()
    if not apps:
        print("no apps installed")
    kinds = {r["name"]: r for r in list_apps(paths)}
    for a in apps:
        row = kinds.get(a.name, {})
        tag = f"  [{row['kind']} of {row['extends']}]" if row.get("kind", "app") != "app" else ""
        if "." in a.name:       # a program: show what IT may do, which is all that matters
            tag += f"  [in group {a.name.rpartition('.')[0]}; permissions: {', '.join(row.get('permissions', [])) or 'none'}]"
        print(f"{a.name:20} {a.version:10} sha256:{a.sha256[:16]}{tag}")
    return 0


def _parse_run_target(words: list[str]) -> tuple[str, str]:
    if len(words) == 1:
        return "tui", words[0]
    if len(words) == 2 and words[0] in ("graphical", "text", "chars", "cmd"):
        return words[0], words[1]
    raise KAppError("usage: run [graphical|text|chars|cmd] APP")


def _address_and_mode(explicit: str | None, text: str):
    """An app name or a kos:// address, and the mode: a word you typed (graphical, cmd) wins,
    the address's ?mode= comes next, tui last. Saying two different modes is an error."""
    from .address import AddressError, parse
    addr = parse(text)
    if explicit and addr.mode and explicit != addr.mode:
        raise AddressError(f"you said {explicit} but the address says mode={addr.mode}")
    return addr, explicit or addr.mode or "tui"


def _lazy_authority(paths: Paths):
    """(get, made): ``get()`` builds the authority - which opens the terminal - the first time it
    is called. The layers only call it once they reach the kernel layer, so an app that is not
    permitted is refused without ever touching a terminal. ``made['a']`` is (authority, prompter)."""
    made: dict = {}

    def get():
        if "a" not in made:
            made["a"] = _authority(paths)
        return made["a"][0]
    return get, made


def cmd_run(args, paths: Paths) -> int:
    from . import cache, layers
    from .protocol import Channel
    explicit, target = _parse_run_target(args.target)
    addr, mode = _address_and_mode(None if explicit == "tui" else explicit, target)
    name = addr.app
    if args.admin and args.cell:
        raise KAppError("an app in a kernel cell cannot run as administrator")
    # gui -> app -> kernel (layers.py). An app with no permit stops at "app": no terminal, no password.
    get, made = _lazy_authority(paths)
    passage = layers.traverse(paths, get, layers.Request("run", name, mode, admin=args.admin,
                                                       sandbox_prompt=not args.cell))
    app, policy = passage.app, passage.policy
    authority, prompter = made["a"]
    permissions = app.manifest.permissions
    if passage.admin_run is not None:            # it ends with this process, and at the latest below
        authority.elevation = passage.admin_run
        permissions = (*permissions, "admin")
    paths.ensure()
    from .appdirs import AppDirs
    log_path = AppDirs(paths, name).ensure().run / f"{name}.log"
    cache_dir = None
    if args.cell:
        from .cells import CellManager, connect_cell, send_app
        rec = CellManager(paths).get(args.cell)
        sock = connect_cell(rec["cid"])
        send_app(sock, app, mode)
        proc = None
    else:
        cache_dir = cache.alloc(paths, name)
        policy.rw_dirs = [*policy.rw_dirs, str(cache_dir)]
        sock, child = socket.socketpair()
        proc = loader.launch(loader.plan(app, child.fileno(), mode, cache_dir, addr.launch),
                             policy, log_path, paths=paths, app=app)
        child.close()
    prompter.close()
    try:
        bridge = bridge_for(paths, name, permissions)
        vault = _vault_for(paths, name, app.manifest.permissions, app, passage.ring) if not args.cell else None
        code = _run_session(name, mode, Channel(sock), proc, authority, open(log_path, "a"),
                            bridge=bridge, vault=vault, extensions=_extensions_for(paths, name),
                            allow_network=policy.allow_network,
                            status_ok=_may_status(app.manifest.permissions),
                            services=_services_for(paths, name, app.manifest.permissions))
    finally:
        if passage.admin_run is not None:
            passage.admin_run.end()
        if cache_dir is not None:
            cache.wipe(cache_dir)
        if policy.on_exit is not None:
            policy.on_exit()
    print(f"{name} exited ({code})")
    return code


def _may_status(permissions) -> bool:
    """May this app ask the OS how its mouse, keyboard and screen stand? From the verified manifest."""
    return "system" in permissions or "ask:status" in permissions


def _bridge_for(paths: Paths, name: str, permissions):
    """The bridge an app gets: only if its manifest has 'system' or 'ai', and only for those powers."""
    perms = {p for p in permissions if p in ("system", "ai")}
    return SystemBridge(paths, app=name, permissions=perms) if perms else None


def cmd_open(args, paths: Paths) -> int:
    """Launch an app in the background. Returns your shell immediately;
    `kos ps` lists it, `kos attach ID` connects your terminal to it. NAME may be an address
    (``kos://web/page``): the app is opened and told the path."""
    addr, mode = _address_and_mode(args.mode, args.name)
    get, made = _lazy_authority(paths)
    inst = open_background(paths, get, addr.app, mode, address=addr.launch,
                           release=lambda: made["a"][1].close(), admin=args.admin)
    print(f"opened {addr.app} [{mode}]{' as administrator,' if args.admin else ''} as {inst.id}" + (f" at {addr.launch}" if addr.launch else ""))
    print(f"  kos attach {inst.id}   (or: kos boot desktop)")
    return 0


def cmd_go(args, paths: Paths) -> int:
    """`kos go kos://web/page` - the address bar. The same as `kos open`, any address."""
    import argparse as _a
    return cmd_open(_a.Namespace(mode=None, name=args.address, admin=False), paths)

def cmd_ps(args, paths: Paths) -> int:
    from .registry import Registry
    _view(paths, "open apps")
    insts = Registry(paths).list()
    if not insts:
        print("no apps open")
    for i in insts:
        print(f"{i.id:24} {i.name:14} {i.mode:9} {i.status:9} pid={i.app_pid or '-'}"
              + ("  as administrator" if i.admin_run and elevate.app_run(paths, i.name, i.admin_run) else ""))
    return 0


def _attach_session(paths: Paths, authority: Authority, inst, **session_kwargs) -> int:
    """Connect this terminal to an app already running under a broker."""
    from .protocol import Channel

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(inst.sock_path)
    except OSError as e:
        raise KAppError(f"could not attach to {inst.id}: {e}") from None
    log = open(inst.log_path, "a") if os.path.exists(inst.log_path) else None
    # what the bridge allows was recorded by the OS at open time, from the verified manifest
    perms, stored = (), None
    try:
        stored = KApp.from_file(paths.apps / f"{inst.name}.kapp")
        perms = stored.manifest.permissions
    except (KAppError, OSError):
        pass
    # 'system', 'ask:*' and 'admin' were recorded by the OS at open time, from the verified manifest; the
    # stored manifest adds only 'ai' (it is never what grants a power over the machine)
    granted = ["system"] if inst.system else [f"ask:{a}" for a in inst.asks]
    run = elevate.app_run(paths, inst.name, inst.admin_run)
    if run is not None:                    # opened as administrator, in this terminal, and still so
        authority.elevation = run
    granted += (["admin"] if inst.admin or run is not None else []) + (["ai"] if "ai" in perms else [])
    bridge = bridge_for(paths, inst.name, granted)
    return _run_session(inst.name, inst.mode, Channel(sock), None, authority, log,
                        detach_on_interrupt=True, bridge=bridge, app_pid=inst.app_pid or None,
                        vault=_vault_for(paths, inst.name, perms, stored, _attach_ring(paths, authority, inst, stored)),
                        extensions=_extensions_for(paths, inst.name),
                        status_ok=inst.system or _may_status(perms),
                        services=_services_for(paths, inst.name, perms), **session_kwargs)


def cmd_attach(args, paths: Paths) -> int:
    """Connect your terminal to an app already opened with `kos open`. No
    new password is needed just to reconnect - it was already authorized
    when it was opened - but every device still has to be booted again for
    this terminal, with the password, same as any other session."""
    from . import layers

    get, made = _lazy_authority(paths)
    inst = layers.traverse(paths, get, layers.Request("focus", args.id)).instance
    authority, prompter = made["a"] if "a" in made else _authority(paths)
    prompter.close()
    code = _attach_session(paths, authority, inst)
    print(f"detached from {inst.id}" if code == 0 else f"{inst.id} exited ({code})")
    return 0


def cmd_control(args, paths: Paths) -> int:
    """Send commands to a booted device on an open app instead of touching
    a real mouse/keyboard - the same wire commands, the same password gate
    (`device.control`, once per invocation) as physically booting one."""
    from .control import ControlError, parse_args, send
    from .registry import Registry

    inst = Registry(paths).get(args.id)
    if inst.status != "running":
        raise KAppError(f"{args.id} is not running (status: {inst.status})")
    commands = parse_args(args.device, args.words)  # validate before asking for the password
    authority, _ = _authority(paths)
    with authority.authorize("device.control", f"{inst.id} {args.device}"):
        try:
            send(inst.sock_path, commands)
        except OSError as e:
            raise ControlError(f"could not reach {inst.id}: {e}") from None
    print(f"sent {len(commands) - 1} command(s) to {inst.id}'s {args.device}")
    return 0


def cmd_close(args, paths: Paths) -> int:
    """Stop an open app - live, with the password, or unattended with a
    `--token` from `kos autonomy grant app.close ID ...` issued earlier. Both go
    through the layers (gui, app, kernel); the token only stands in for the
    password at the kernel layer."""
    token = getattr(args, "token", None)
    if token:
        from .autonomy import TokenAuthority
        inst = close_instance(paths, TokenAuthority(paths, token), args.id)
    else:
        authority, _ = _authority(paths)
        inst = close_instance(paths, authority, args.id)
    print(f"closed {inst.id}")
    return 0


def _ensure_open(paths: Paths, name: str, mode: str) -> str:
    """The instance id of a running ``name``; opens it (password) if it isn't."""
    from .registry import Registry
    for inst in Registry(paths).list():
        if inst.name == name and inst.mode == mode and inst.status == "running":
            return inst.id
    if name not in {a.name for a in AppStore(paths).installed()}:
        raise KAppError(f"{name} is not installed (run: kos desktop install)")
    authority, prompter = _authority(paths)
    return open_background(paths, authority, name, mode, release=prompter.close).id


def _desktop_script(paths: Paths, name: str, pause=input) -> Optional[str]:
    """Run a script (kos/routine.py) for the desktop, on the plain terminal between two apps. The password to start
    it comes first, then every step runs as if typed, with its own. Returns the last app it opened, to go there.
    Nothing it does can end the desktop: a refusal or a failed step is shown, and you go back."""
    from . import routine
    from .crypto import CryptoError
    from .registry import Registry

    def step(argv: list[str]) -> int:
        if argv[0] == "boot":
            eprint("  the desktop is already running")
            return 2
        return _execute_line(argv)

    before = {i.id for i in Registry(paths).list()}
    try:
        authority, prompter = _authority(paths)
        try:
            script = routine.get(paths, authority, name)
        finally:
            prompter.close()
        print(routine.run(script, step).summary())
    except (routine.RoutineError, CryptoError, AuthError) as e:
        eprint(f"script '{name}': {e}")
    except KeyboardInterrupt:
        eprint(f"script '{name}': stopped")
    try:
        pause("Press Enter to go back to the desktop. ")
    except (EOFError, KeyboardInterrupt):
        pass
    new = [i for i in Registry(paths).list() if i.id not in before and i.status == "running"]
    return max(new, key=lambda i: i.started).id if new else None


def cmd_boot(args, paths: Paths) -> int:
    """`kos boot desktop`: the desktop is just two apps - the taskbar and the
    App Library - and a way of moving between running apps (kos/desktop.py).
    There is no windowing system; the taskbar *is* the home screen."""
    if args.what != "desktop":
        raise KAppError("usage: kos boot desktop")
    from .desktop import Desktop, DesktopError
    from .registry import Registry

    if getattr(args, "graphical", False) and getattr(args, "chars", False):
        raise KAppError("choose --graphical or --chars, not both")
    mode = "graphical" if args.graphical else ("chars" if getattr(args, "chars", False) else "tui")
    from . import shortcuts
    with _authorize_or_redeem(paths, args, "device.desktop", "") as grant:
        moves, problem = shortcuts.boot_moves(paths, grant)
    if problem:
        eprint(f"shortcuts: {problem}")
    installed = {a.name for a in AppStore(paths).installed()}
    # The home screen is the desktop (wallpaper, icons, bar) when it is installed, else the plain taskbar.
    home = _ensure_open(paths, "desktop" if "desktop" in installed else "taskbar", mode)
    library = _ensure_open(paths, "app-library", mode)
    search = _ensure_open(paths, "search", mode) if "search" in installed else None

    def attach(instance_id: str, ctx: dict) -> dict:
        from . import layers
        authority, prompter = _authority(paths)
        inst = layers.traverse(paths, authority, layers.Request("focus", instance_id)).instance
        prompter.close()
        outcome: dict = {}
        _attach_session(paths, authority, inst, outcome=outcome,
                        preboot=tuple(ctx["preboot"]), right_click_to=ctx["right_click_to"],
                        search_to=ctx.get("search_to"), shortcuts=ctx.get("shortcuts") or {})
        return outcome

    try:
        desktop = Desktop(home, library, attach, search, shortcuts=moves,
                          open_app=lambda name: _ensure_open(paths, name, mode),
                          run_script=lambda name: _desktop_script(paths, name))
        # a key changed in the Shortcuts app works as soon as you leave that app
        shortcuts.on_change(lambda new: setattr(desktop, "shortcuts", new))
        return desktop.run()
    except DesktopError as e:
        raise KAppError(str(e)) from None


def cmd_desktop(args, paths: Paths) -> int:
    """`kos desktop install`: pack, scan, install and permit the apps the desktop is made of - the taskbar,
    the App Library - and the OS's own apps (kos/sysapps.py: audit log, firewall, files, ...). The two desktop
    apps are installed like any other (scanned, then a password each); the OS's own apps are installed together
    under one password, every one of them scanned first. Permitting asks once more."""
    import tempfile
    from .desktop import FUNCTION_APPS, SYSTEM_APPS
    every = SYSTEM_APPS + FUNCTION_APPS
    from . import sysapps
    from .permit import PermitStore

    # the desktop's apps live in two folders: store/apps, and apps for the ones moved there
    sdk = Path(loader.SDK_DIR)
    places = [Path(args.src)] if args.src else [sdk.joinpath("store", "apps"), sdk.joinpath("apps")]
    authority, _ = _authority(paths)
    store, have = AppStore(paths), {a.name for a in AppStore(paths).installed()}
    with tempfile.TemporaryDirectory() as tmp:
        for name in every:
            if name in have:
                print(f"{name}: already installed")
                continue
            kapp = Path(tmp) / f"{name}.kapp"
            pack(next((d for d in (p.joinpath(name) for p in places) if d.is_dir()), places[0].joinpath(name)), kapp)
            m = store.install(kapp, authority)
            print(f"installed {m.name} {m.version}")
        todo = [e for e in sysapps.entries() if e.name not in have]
        if todo:
            files = [sysapps.build_one(e, Path(tmp)) for e in todo]
            ms = store.install_bundle(files, authority, f"{len(files)} apps")
            print(f"installed {len(ms)} of the OS's own apps: {', '.join(m.name for m in ms)}")
    permits = PermitStore(paths)
    names = [*every, *(e.name for e in sysapps.entries())]
    need = [n for n in names if not permits.is_permitted(n)]
    if need:
        with authority.authorize("app.permit", f"{len(need)} apps"):
            for n in need:
                permits.grant(n, KApp.from_file(paths.apps / f"{n}.kapp").manifest.permissions)
        print(f"permitted: {', '.join(need)}")
    print("desktop ready: kos boot desktop   (or just say: desktop)")
    return 0


def _print_text(data: bytes, clean_text) -> None:
    text = data.decode("utf-8", errors="replace")
    for line in text.splitlines():
        print(clean_text(line.replace("\t", "    "), 10_000))


def _resolve_mixed(path: str):
    """Walk a path that may cross from the real disk into a zip and, once
    inside, into further nested zips - e.g. ``apps/hello.kapp/manifest.json``.
    ``VFS.cd`` already treats a zip entry as just another directory, so this
    is a plain walk down the real, absolute path one component at a time.
    Returns (VFS positioned at the parent, final component name)."""
    from .vfs import VFS

    parts = [p for p in os.path.abspath(path).split(os.sep) if p]
    if not parts:
        raise KAppError("no path given")
    vfs = VFS("/")
    for part in parts[:-1]:
        vfs.cd(part)
    return vfs, parts[-1]


def cmd_ls(args, paths: Paths) -> int:
    from .protocol import escape_text
    authority, _ = _authority(paths)
    authority.authorize("file.view", os.path.abspath(args.path)).close()
    vfs, last = _resolve_mixed(args.path)
    vfs.cd(last)
    for e in vfs.list():
        tag = "/" if e.is_dir else (" (zip)" if e.is_archive else "")
        print(f"{escape_text(e.name)}{tag}")
    return 0


def cmd_cat(args, paths: Paths) -> int:
    """View a file - including one living inside a zip, without extracting it."""
    from .protocol import clean_text
    authority, _ = _authority(paths)
    authority.authorize("file.view", os.path.abspath(args.path)).close()
    vfs, last = _resolve_mixed(args.path)
    _print_text(vfs.read_bytes(last), clean_text)
    return 0


def cmd_explore(args, paths: Paths) -> int:
    """An interactive shell for walking real directories and zip files as one
    tree: `cd something.kapp` steps straight into the archive. Browsing
    (`cd`/`ls`) needs no password; `cat` does, same as `kos view`."""
    from .protocol import clean_text, escape_text
    from .vfs import VFS

    vfs = VFS(args.start)
    print(f"kos explore - {vfs.pwd()}  (cd, ls, cat FILE, up, exit)")
    while True:
        try:
            line = ask_line(f"{vfs.pwd()}> ").strip()
        except EOFError:
            print()
            return 0
        if not line:
            continue
        cmd, _, rest = line.partition(" ")
        rest = rest.strip()
        try:
            if cmd in ("exit", "quit"):
                return 0
            elif cmd == "pwd":
                print(vfs.pwd())
            elif cmd == "ls":
                for e in vfs.list():
                    tag = "/" if e.is_dir else (" (zip)" if e.is_archive else "")
                    print(f"{escape_text(e.name)}{tag}")
            elif cmd in ("cd", "up") and (cmd == "up" or not rest):
                vfs.up()
            elif cmd == "cd":
                vfs.cd(rest)
            elif cmd == "cat" and rest:
                authority, _ = _authority(paths)
                authority.authorize("file.view", f"{vfs.pwd()}/{rest}").close()
                _print_text(vfs.read_bytes(rest), clean_text)
            else:
                print("commands: cd NAME | cd .. | ls | cat FILE | pwd | exit")
        except VFSError as e:
            print(f"error: {e}")


def cmd_activity(args, paths: Paths) -> int:
    from .activity import build_feed, render_feed
    _view(paths, "activity")
    print(render_feed(build_feed(paths, limit=args.n)))
    return 0


def _on_console_vt() -> bool:
    from .display import on_vt
    return on_vt(0)


def _keyboard_settings():
    """The owner's keyboard layout and typing settings for a real keyboard; US if the file is unusable."""
    from . import keylayout
    try:
        return keylayout.current(Paths.from_env())
    except keylayout.KeyboardError as e:
        eprint(f"keyboard: {e}; using the US layout")
        return keylayout.Settings()


def _build_surface(mode, name, term):
    from .cmdsurface import CmdSurface
    from .devices import EvdevDevices, TerminalDevices
    from .display import FbdevBackend, TerminalBackend
    from .textdraw import TextDrawSurface
    from .textsurface import TextSurface
    from .tui import TUISurface
    from .windows3d import StandingSurface, settings

    cols, rows = term.size()
    use_fb = (mode == "graphical" and os.path.exists("/dev/fb0") and _on_console_vt()
              and os.environ.get("KOS_DISPLAY") != "terminal")
    if mode == "cmd":
        return CmdSurface(1, cols, rows, name), TerminalDevices(term, cell_to_pixels=False)
    if mode == "tui":
        return TUISurface(1, cols, rows, name), TerminalDevices(term, cell_to_pixels=False)
    if mode == "text":
        return TextSurface(1, cols, rows, name), TerminalDevices(term, cell_to_pixels=False)
    if mode == "chars":
        return TextDrawSurface(1, cols, rows, name), TerminalDevices(term, cell_to_pixels=False)
    if use_fb:
        backend = FbdevBackend(tty_fd=0)
        try:
            return (StandingSurface(backend, status_in_frame=True, look=settings(Paths.from_env())),
                    EvdevDevices(backend.width, backend.height, _keyboard_settings()))
        except BaseException:
            backend.close()                          # or the console would stay without its text
            raise
    return StandingSurface(TerminalBackend(1, cols, rows), look=settings(Paths.from_env())), TerminalDevices(term, cell_to_pixels=True)


def _extensions_for(paths: Paths, name: str) -> dict:
    """What extensions (or mods) the owner switched on for this app: told to it after hello."""
    from .extensions import Extensions
    return Extensions(paths).payload(name)


def _services_for(paths: Paths, name: str, permissions):
    """The ServiceHost for an app whose manifest asked for 'service:GROUP' permissions, else None."""
    from .kapp import SERVICE_PERM_RE
    from .services import ServiceHost
    groups = {m.group(1) for m in (SERVICE_PERM_RE.match(str(p)) for p in permissions) if m}
    return ServiceHost(paths, name, frozenset(groups)) if groups else None


def _attach_ring(paths: Paths, authority, inst, stored):
    """Level keys for an app reattached with `kos attach`: only an app that ships permissions.json needs
    them, and they come only from the password (action app.storage). Anything else: no ring."""
    from . import capability, crypto
    from .spaces import level_ring
    if stored is None or capability.PERMISSIONS_FILE not in stored.names():
        return None
    try:
        policy = capability.parse(stored.read(capability.PERMISSIONS_FILE, limit=1 << 20))
    except (capability.CapabilityError, KAppError):
        return None
    with authority.authorize("app.storage", inst.name) as grant:
        try:
            return level_ring(paths, grant, policy)
        except crypto.CryptoError:
            return None


def _vault_for(paths: Paths, name: str, permissions, app=None, ring=None):
    """``app``: the verified KApp. If it ships permissions.json (kos/capability.py), storage follows it;
    a file that does not parse means no storage at all (the proof gate refuses such an app anyway)."""
    from . import capability
    from .spaces import AppStorage
    policy = None
    if app is not None and capability.PERMISSIONS_FILE in app.names():
        try:
            policy = capability.parse(app.read(capability.PERMISSIONS_FILE, limit=1 << 20))
        except (capability.CapabilityError, KAppError):
            return None
    st = AppStorage(paths, name, permissions, policy, ring)
    return st if st.usable() else None


def _run_session(name, mode, channel, proc, authority, log, **session_kwargs) -> int:
    from .session import Session
    from .term import take

    with take(plain=(mode == "text")) as term:     # the text layer never takes over the screen
        surface, devices = _build_surface(mode, name, term)
        try:
            return Session(name=name, mode=mode, channel=channel, proc=proc, surface=surface,
                           devices=devices, authority=authority, log=log,
                           **session_kwargs).run()
        finally:
            devices.close()
            surface.close()


def cmd_extend(args, paths: Paths) -> int:
    """`kos extend NAME`: switch an extension (for an ordinary app) or a mod (for a system app) on.
    The add-on is itself an app - it must be installed and permitted - and goes through the layers
    like everything else; the password pins the exact build you approved."""
    from . import layers
    from .extensions import Extensions
    ext = Extensions(paths)
    if args.list:
        rows = ext.enabled()
        if not rows:
            print("no extensions or mods are switched on")
        for e in rows:
            print(f"{e['app']:20} {e['resource']:24} pinned {e.get('pin', '-')[:12]}")
        return 0
    if not args.name:
        raise KAppError("usage: kos extend NAME | kos extend --revoke NAME | kos extend --list")
    get, made = _lazy_authority(paths)
    if args.revoke:
        layers.traverse(paths, get, layers.Request("unextend", args.name))
        print(f"switched off {args.name}" if ext.disable(args.name) else f"{args.name} was not switched on")
        return 0
    passage = layers.traverse(paths, get, layers.Request("extend", args.name))
    resource = ext.enable(passage.app)
    host = resource.split(":", 1)[1]
    what = "modifies" if passage.app.manifest.kind == "mod" else "extends"
    print(f"{args.name} now {what} {host} ({resource}); it takes effect the next time {host} starts")
    return 0


def cmd_overlay(args, paths: Paths) -> int:
    """Mod file layers. The base is empty here: KOS has no core file set yet (see the README gaps),
    so this merges mods only. Nothing is written but the load order, and that needs the password."""
    from .overlay import BASE, Layer, OverlayConfig, OverlayError
    from .protocol import escape_text
    cfg = OverlayConfig(paths)
    authority, _ = _authority(paths)
    try:
        if args.ovact == "order":
            rules = {}
            for r in args.rule or []:
                prefix, _, names = r.partition("=")
                rules[prefix] = [n for n in names.split(",") if n]
            doc = cfg.save(authority, args.mods, rules)
            print("load order (last wins): " + (" < ".join(e["name"] for e in doc["order"]) or "(none)"))
            return 0
        with authority.authorize("overlay.view"):
            ov, skipped = cfg.build(Layer(BASE, {}))
        for s in skipped:
            eprint(f"  skipped {escape_text(s['name'], 40)}: {escape_text(s['why'], 100)}")
        if args.ovact == "show":
            folder = (args.folder or "").rstrip("/")
            prefix = folder + "/" if folder else ""
            names = ov.files() if args.deep else ov.listdir(folder)
            for name in names:
                if name.endswith("/"):
                    print(f"  {escape_text(name, 240)}")
                    continue
                r = ov.resolve(name if args.deep else prefix + name)
                print(f"  {escape_text(name, 240):40} {r.provider}"
                      + (f"  (hides {', '.join(r.shadowed)})" if r.shadowed else ""))
            return 0
        found = ov.conflicts()
        for c in found:
            print(f"  {escape_text(c.path, 240)}: {c.winner or 'deleted'} wins over {', '.join(c.losers)}"
                  + ("  (same bytes)" if c.identical else ""))
        print(f"{len(found)} conflict(s)")
        return 0
    except OverlayError as e:
        raise KAppError(str(e)) from None
def _refuse_group(paths: Paths, name: str) -> None:
    """A group of apps has no permissions, so there is nothing to permit on it: say which apps it
    holds instead of failing with "no such file"."""
    if (paths.apps / f"{name}.kapp").exists():
        return
    parts = sorted(a.name for a in AppStore(paths).installed() if a.name.startswith(name + "."))
    if parts:
        raise KAppError(f"{name} is a group of apps and has no permission of its own. "
                        f"Permit an app: {', '.join(parts)}")


def cmd_permit(args, paths: Paths) -> int:
    """A permit is separate from the password: it's your standing decision
    that an app may run at all. It never skips the password - `run`/`open`
    still ask for it every single time, same as everything else."""
    from .permit import PermitStore
    store = PermitStore(paths)
    if args.list:
        permits = store.list()
        if not permits:
            print("no apps permitted to run")
        for p in permits:
            import time as _t
            print(f"{p.name:20} granted {_t.strftime('%Y-%m-%d %H:%M:%S', _t.localtime(p.granted_at))}")
        return 0
    if not args.name:
        raise KAppError("usage: kos permit NAME | kos permit --revoke NAME | kos permit --list")
    if not args.revoke:
        _refuse_group(paths, args.name)       # before any password: there is nothing to approve
    action = "app.revoke" if args.revoke else "app.permit"
    with _authorize_or_redeem(paths, args, action, args.name):
        if args.revoke:
            PermitStore(paths).revoke(args.name)
            print(f"revoked: {args.name} may no longer run")
        else:
            app = KApp.from_file(paths.apps / f"{args.name}.kapp")
            declared = app.manifest.permissions
            PermitStore(paths).grant(args.name, declared, pin=app.sha256)
            print(f"permitted: {args.name} may now run (still asks for your password every time)")
            if declared:
                print(f"  approved permissions: {', '.join(declared)}  (an update asking for more is refused until you permit again)")
    return 0


def cmd_dirs(args, paths: Paths) -> int:
    """Where an app's stuff lives: cache (wiped), data (kept), run (live state)."""
    from .appdirs import AppDirs
    d = AppDirs(paths, args.name)
    for label, p, note in (("cache", d.cache, "scratch, wiped when the app ends"), ("data", d.data, "private user data, kept"),
                           ("run", d.run, "running instances: record, socket, log")):
        n = len(list(p.glob("*"))) if p.is_dir() else 0
        print(f"{label:6} {p}  [{n} entries]  {note}")
    print(f"perms  {paths.state / 'permissions' / 'grants.json'}  universal, for every app")
    return 0


def cmd_aios(args, paths: Paths) -> int:
    """AI OS: `kos aios status` lists the four layers; `kos aios gui|app|kernel|skill WORDS...` runs one
    request on a layer. No password: NeuroClaw's own approvals decide what happens."""
    from . import aios
    if args.layer == "status":
        info = aios.status()
        for l in info.get("layers", []):
            print(f"{'ok ' if l.get('available') else 'no '} {l['id']:7} {l['label']}" + (f" ({l['reason']})" if l.get("reason") else ""))
        return 0
    out = aios.run_layer(args.layer, args.words)
    print(out.get("text", ""))
    status = out.get("status")
    return 0 if status == "ran" else 4 if status == "held" else 1


def cmd_ai(args, paths: Paths) -> int:
    """`kos ai set|show|clear`: the one model endpoint the OS may send text to. Every form needs the
    password. Asking the AI is not a command: it is the `ai` app, or any app with the `ai` permission."""
    from . import ai
    if args.what == "set":
        ai.check_endpoint(args.url)                       # refuse a bad address before any prompt
        key = os.environ.get("KOS_AI_KEY", "")         # never on the command line: argv is public
        if not key and not args.url.startswith("http://") and sys.stdin.isatty():
            prompter = TTYPrompter()
            try:
                key = (prompter.password("API key (hidden): ") or b"").decode("utf-8", "replace")
            finally:
                prompter.close()
        authority, _ = _authority(paths)
        with authority.authorize("ai.config", "set") as grant:
            ep = ai.save(paths, args.url, args.provider, args.model, key.strip(), grant)
        print(f"AI set: {ep.provider} {ep.model} at {ep.host} ({'this computer' if ep.local else 'https'})")
        return 0
    authority, _ = _authority(paths)
    if args.what == "clear":
        with authority.authorize("ai.config", "clear"):
            print("AI removed" if ai.clear(paths) else "no AI was set up")
        return 0
    with authority.authorize("ai.config", "show"):
        ep = ai.load(paths)
    key = "set, sealed" if ep.sealed else ("set, IN CLEAR - sealed the next time it is used" if ep.legacy else "none")
    print(f"{ep.provider} {ep.model} at {ep.url} (key {key})")
    return 0


def cmd_scan(args, paths: Paths) -> int:
    """`kos scan file PATH` is the Scanner app now (see launchmap.py). `kos scan
    watch DIR...` scans every file written under those directories until you
    stop it: starting it needs the password, the same as starting a kernel
    cell, because from that point on it keeps running and acting. `kos scan
    protect DIR` goes further: the directory is locked (no write access for
    anyone, not even you) the instant you protect it, and stays locked except
    while a `kos scan watch` covering it is actively running - that's what
    "needs the password to start, but blocks you from moving a file in if you
    don't let it start" means literally."""
    if args.scan_cmd == "file":
        return _launcher("scan")(args, paths)
    from .protect import ProtectStore, held_unlock

    if args.scan_cmd == "protect":
        ProtectStore(paths).protect(args.dir, _authority(paths)[0])
        print(f"locked: {os.path.realpath(args.dir)} - nothing can be written there "
              f"until 'kos scan watch' is running against it")
        return 0

    if args.scan_cmd == "unprotect":
        ProtectStore(paths).unprotect(args.dir, _authority(paths)[0])
        print(f"unlocked permanently: {os.path.realpath(args.dir)}")
        return 0

    if args.scan_cmd == "protected":
        rows = ProtectStore(paths).list()
        if not rows:
            print("no protected directories")
        for r in rows:
            print(r.path)
        return 0

    if args.scan_cmd == "jobs":
        from .watch import WatchRegistry
        jobs = WatchRegistry(paths).list()
        if not jobs:
            print("no background scan watches running")
        for j in jobs:
            print(f"{j.id:16} {j.status:9} pid={j.pid or '-':<7} {', '.join(j.dirs)}")
        return 0

    if args.scan_cmd == "stop":
        import signal
        import time as _time
        from .watch import WatchRegistry
        registry = WatchRegistry(paths)
        job = registry.get(args.job_id)
        authority, _ = _authority(paths)
        with authority.authorize("scan.watch", job.id):
            if job.status == "running":
                try:
                    os.kill(job.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                for _ in range(20):
                    if not registry._file(job.id).exists():
                        break
                    _time.sleep(frac("1/10"))
            registry.remove(job.id)
        print(f"stopped {job.id}")
        return 0

    if args.scan_cmd == "watch":
        from .watch import ScanHit, quarantine_hit, run_watch, spawn_background
        for d in args.dirs:
            if not os.path.isdir(d):
                raise KAppError(f"not a directory: {d}")
        _authorize_or_redeem(paths, args, "scan.watch", ", ".join(args.dirs)).close()
        store = ProtectStore(paths)
        real_dirs = [os.path.realpath(d) for d in args.dirs]
        protected_dirs = [d for d in real_dirs if store.is_protected(d)]

        if args.background:
            paths.ensure()
            log_path = paths.logs.joinpath(f"scan-{Path(real_dirs[0]).name}-{os.getpid()}.log")
            job = spawn_background(real_dirs, protected_dirs, paths, log_path)
            print(f"watching in the background as {job.id} - {', '.join(real_dirs)}")
            print(f"  kos scan jobs   |   kos scan stop {job.id}")
            return 0

        for d in protected_dirs:
            print(f"unlocked (protected): {d}")
        print(f"watching {', '.join(args.dirs)} - every file written here is scanned. "
              "Ctrl-C to stop (Ctrl-Q in the KOS shell); a protected directory relocks the instant this stops.")

        def on_hit(hit: "ScanHit") -> None:
            try:
                where = quarantine_hit(paths, hit)
                print(f"\x1b[1;31mFLAGGED\x1b[0m {hit.path}: {hit.result.summary()} - "
                     f"quarantined to {where}")
            except OSError as e:
                print(f"\x1b[1;31mFLAGGED\x1b[0m {hit.path}: {hit.result.summary()} - "
                     f"could NOT be quarantined ({e}) - still on disk")

        def on_scan(path: str) -> None:
            print(f"scanned: {path}")

        contexts = [held_unlock(d, d in protected_dirs) for d in real_dirs]
        try:
            for ctx in contexts:
                ctx.__enter__()
            try:
                run_watch(args.dirs, on_hit, lambda: False, on_scan=on_scan)
            except KeyboardInterrupt:
                print("\nstopped")
        finally:
            for ctx in reversed(contexts):
                ctx.__exit__(None, None, None)
            for d in protected_dirs:
                print(f"relocked (protected): {d}")
        return 0

    raise KAppError("usage: kos scan file|watch|protect|unprotect|protected|jobs|stop")



    def on_scan(path: str) -> None:
        print(f"scanned: {path}")

def cmd_adminslot(args, paths: Paths) -> int:
    """A second, higher-privileged password. Setting one up needs the
    owner's password (you must already have full access to grant more of
    it), and logging in with it - at the real console, via kos-init - gives
    a root shell instead of the owner's uid-1000 one. This reverses the
    'no root login exists' design from the first version of KOS,
    deliberately, off by default, only for someone who explicitly creates
    it with the keys they already hold."""
    from .adminslot import AdminStore

    store = AdminStore(paths)
    if args.admin_cmd == "status":
        info = store.info()
        if info.exists:
            import time as _t
            print(f"admin account exists, created "
                 f"{_t.strftime('%Y-%m-%d %H:%M:%S', _t.localtime(info.created_at))}")
        else:
            print("no admin account (owner-only - the default)")
        return 0
    if args.admin_cmd == "setup":
        authority, prompter = _authority(paths)
        with authority.authorize("admin.create") as grant:
            store.create(None, _new_password(prompter, grant.share_master()))
        print("admin account created. Logging in with this password at the console "
             "gives a root shell instead of the owner's.")
        return 0
    if args.admin_cmd == "remove":
        authority, _ = _authority(paths)
        store.remove(authority)
        print("admin account removed")
        return 0
    raise KAppError("usage: kos adminslot setup|remove|status")


def cmd_autonomy(args, paths: Paths) -> int:
    """Temporary, scoped permission for unattended use - see kos/autonomy.py
    for the full two-tier design: a normal grant can never touch
    install/run/optimize; a *privileged* grant (needs the admin password)
    genuinely can, because it's the one thing carrying real seal-derivation
    power - use --privileged deliberately, briefly, and narrowly."""
    from .autonomy import AUTONOMOUS_ACTIONS, AutonomyStore, PRIVILEGED_ACTIONS
    from . import layers

    store = AutonomyStore(paths)
    if args.autonomy_cmd == "list":
        import time as _t
        grants = store.list()
        privileged = store.list_privileged()
        if not grants and not privileged:
            print("no autonomous grants issued")
        for g in grants:
            left = max(0, g.expires_at - _t.time_ns() // 1_000_000_000)
            print(f"{g.id:20} {g.action:14} {g.target:24} "
                 f"{g.uses_remaining}/{g.max_uses} uses, {left}s left")
        for g in privileged:
            left = max(0, g["expires_at"] - _t.time_ns() // 1_000_000_000)
            print(f"{g['id']:20} {g['action']:14} {g['target']:24} "
                 f"{g['uses_remaining']}/{g['max_uses']} uses, {left}s left  [PRIVILEGED]")
        return 0
    if args.autonomy_cmd == "actions":
        print("actions that can ever be granted for autonomous use (kos autonomy grant):")
        for a in sorted(AUTONOMOUS_ACTIONS):
            print(f"  {a}")
        print("\nactions that can ever be granted PRIVILEGED (kos autonomy grant-privileged, "
             "needs the admin password):")
        for a in sorted(PRIVILEGED_ACTIONS):
            print(f"  {a}")
        print("\neverything else always needs the real password, typed, at that moment.")
        return 0
    if args.autonomy_cmd == "grant-privileged":
        authority, _ = _authority(paths)
        g_id = store.issue_privileged(args.action, args.target, authority,
                                      duration_s=args.for_seconds, max_uses=args.uses)
        print(f"PRIVILEGED grant issued: {g_id}")
        print(f"  ...--privileged-token {g_id}")
        print(f"  good for {args.uses} use(s), expires in {args.for_seconds}s")
        print("  this genuinely carries install/run/optimize power until it expires - "
             "treat the grant file like a password.")
        return 0
    if args.autonomy_cmd == "revoke-privileged":
        authority, _ = _authority(paths)
        store.revoke_privileged(args.grant_id, authority)
        print(f"revoked privileged grant {args.grant_id}")
        return 0
    if args.autonomy_cmd == "grant":
        authority, _ = _authority(paths)
        g = store.issue(args.action, args.target, authority,
                        duration_s=args.for_seconds, max_uses=args.uses)
        usage = {
            layers.CLOSE: f"kos close {args.target} --token {g.id}",
            "app.permit": f"kos permit {args.target} --token {g.id}",
            "app.revoke": f"kos permit {args.target} --revoke --token {g.id}",
            "cell.start": f"kos cell start {args.target} ... --token {g.id}",
            "cell.stop": f"kos cell stop {args.target} --token {g.id}",
            "scan.watch": f"kos scan watch {args.target} --token {g.id}",
            "device.desktop": f"kos boot desktop --token {g.id}",
        }.get(args.action, f"--token {g.id}")
        print(f"granted: {g.id}")
        print(f"  {usage}")
        print(f"  good for {args.uses} use(s), expires in {args.for_seconds}s")
        return 0
    if args.autonomy_cmd == "revoke":
        authority, _ = _authority(paths)
        store.revoke(args.grant_id, authority)
        print(f"revoked {args.grant_id}")
        return 0
    raise KAppError("usage: kos autonomy grant|list|revoke|actions")


def cmd_optimize(args, paths: Paths) -> int:
    from .optimize import optimize
    report = optimize(paths, _authorize_or_redeem_privileged(paths, args, "disk.optimize", ""))
    print(report.summary())
    return 0


def cmd_mv(args, paths: Paths) -> int:
    """Move or rename a file through KOS instead of around it: three
    separate password prompts, one per step - move, then optimize, then
    scan the new location - and declining any one of them stops the whole
    command right there (raises, same as every other declined action in
    KOS). Whatever already happened before the decline stands; it is never
    undone, because undoing something already done would itself be an
    action nobody authorized. So: decline step 1 and nothing moves at all;
    decline step 2 and the move already happened but nothing is optimized;
    decline step 3 and the move (and optimize, if you allowed it) already
    happened but the moved file is left unscanned.
    """
    import shutil
    from .optimize import optimize
    from .scan import scan_file

    src, dst = os.path.abspath(args.src), os.path.abspath(args.dst)
    if not os.path.exists(src):
        raise KAppError(f"no such file: {args.src}")
    if os.path.isdir(dst):
        dst = os.path.join(dst, os.path.basename(src))

    authority, _ = _authority(paths)
    with authority.authorize("fs.move", f"{src} -> {dst}"):
        try:
            os.replace(src, dst)
        except OSError:
            shutil.move(src, dst)
    print(f"moved: {src} -> {dst}")

    report = optimize(paths, authority)
    print(f"optimize: {report.summary()}")

    with authority.authorize("fs.verify", dst):
        if os.path.isdir(dst):
            results = [scan_file(p) for p in Path(dst).rglob("*") if p.is_file()]
            flagged = [r for r in results if not r.clean]
            print(f"scan: {len(results)} file(s) checked, {len(flagged)} flagged")
            for r in flagged:
                print(f"  {r.summary()}")
        else:
            result = scan_file(Path(dst))
            print(f"scan: {result.summary()}")
    return 0


def cmd_cell(args, paths: Paths) -> int:
    from .cells import CellManager, CellSpec
    mgr = CellManager(paths)
    if args.cell_cmd == "list":
        _view(paths, "cells")
        for c in mgr.cells():
            state = "running" if c["running"] else "dead"
            print(f"{c['name']:16} cid={c['cid']:<4} cpus={c['cpus']} {c['memory_mb']}M {state}")
        return 0
    if args.cell_cmd == "start":
        spec = CellSpec(name=args.name, kernel=args.kernel, initrd=args.initrd,
                        memory_mb=args.memory, cpus=[int(c) for c in args.cpus.split(",")])
        rec = mgr.start(spec, _authorize_or_redeem(paths, args, "cell.start", spec.name))
        print(f"cell {rec['name']} started: its own kernel on cores {rec['cpus']}, "
              f"vsock cid {rec['cid']}")
    else:
        mgr.stop(args.name, _authorize_or_redeem(paths, args, "cell.stop", args.name))
        print(f"cell {args.name} stopped")
    return 0


def cmd_hardware(args, paths: Paths) -> int:
    """`kos hardware scan` maps every device the kernel can see and the connections between them
    into <state>/permissions/hardware/. `show` and `links` list the saved map. See kos/hardware.py
    for what a "connection" can and cannot mean to software."""
    from . import hardware
    what = args.hw_cmd or "show"
    if what == "scan":
        authority, _ = _authority(paths)
        with authority.authorize("hardware.scan", "every device and connection"):
            old = None
            try:
                old = hardware.load(paths)
            except hardware.HardwareError:
                pass                                   # a broken old map is simply replaced
            found = hardware.scan()
            where = hardware.save(paths, found)
        notes = found.notes
        print(f"{len(found.devices)} devices, {len(found.links)} connections -> {where}")
        if notes["truncated"]:
            print(f"INCOMPLETE: stopped early ({', '.join(notes['truncated'])}); the map is partial")
        if notes["unreadable"] or notes["dangling"]:
            print(f"{notes['unreadable']} attributes could not be read, "
                  f"{notes['dangling']} connections pointed at something not in the map")
        if not notes["sources"]["devices"]:
            print("no /sys/devices on this machine: nothing to map")
        pr = notes.get("processors") or {}
        if pr.get("counts"):
            print("processors: " + ", ".join(f"{k} x{v}" for k, v in pr["counts"].items())
                  + "  (a '?' means a guess from a vendor id or driver name)")
        if pr.get("isa"):
            print(f"instruction set: {pr['isa']['machine']} ({pr['isa']['family']})")
        if (notes.get("neuromorphic") or {}).get("candidates"):
            print(f"neuromorphic: {notes['neuromorphic']['candidates']} device(s) that look like a neuromorphic "
                  f"chip by vendor id or driver name (a guess, not confirmed)")
        fp = notes.get("fpga") or {}
        if fp.get("managers") or fp.get("pci_candidates"):
            print(f"FPGA: {fp['managers']} manager(s), {fp['regions']} region(s), {fp['bridges']} bridge(s) "
                  f"registered with the kernel; {fp['pci_candidates']} PCI device(s) from FPGA vendors "
                  f"(a guess, not confirmed FPGAs). Fabric contents are not visible.")
        if old is not None:
            d = hardware.diff(old, found)
            for key, label in (("devices_added", "NEW device"), ("devices_removed", "gone device"),
                               ("links_added", "NEW connection"), ("links_removed", "gone connection")):
                for item in d[key]:
                    print(f"  {label}: {item}")
            if not any(d.values()):
                print("unchanged since the last scan")
        return 0
    _view(paths, "hardware")
    saved = hardware.load(paths)
    if saved is None:
        print("no hardware map yet (run: kos hardware scan)")
        return 0
    needle = (args.match or "").lower()
    if what == "links":
        for l in saved.links:
            line = f"{l['kind']:20} {l['from']}  ->  {l['to']}"
            extra = " ".join(f"{k}={v}" for k, v in sorted(l["attrs"].items()))
            if needle in (line + " " + extra).lower():
                print(line + (f"   [{extra}]" if extra else ""))
        return 0
    for d in saved.devices:
        line = f"{d['id']}  {d['subsystem'] or '-'}  {d['driver'] or '-'}"
        if d.get("processor"):
            line += f"  [{d['processor']['kind']}{'' if d['processor']['certain'] else '?'}]"
        if d.get("neuromorphic"):
            line += "  [neuromorphic?]"
        if d.get("fpga"):
            line += f"  [FPGA {d['fpga']['kind']}]"
        if needle in (line + " " + " ".join(d["attrs"].values())).lower():
            print(line)
    print(f"({saved.notes.get('devices', 0)} devices, {saved.notes.get('links', 0)} connections. "
          f"Not visible to software: {'; '.join(saved.notes.get('not_visible', []))})")
    return 0


def cmd_usb(args, paths: Paths) -> int:
    from . import usb
    return usb.cmd_usb(args, paths)


def cmd_doctor(args, paths: Paths) -> int:
    r = report()
    ok = lambda b: "yes" if b else "NO"
    print(f"Landlock ABI          : {r['landlock_abi'] or 'NOT AVAILABLE (apps will refuse to run)'}")
    print(f"seccomp filter (apps) : {ok(r['seccomp_filter'])}" if r["seccomp_filter"]
          else "seccomp filter (apps) : not built for this CPU architecture (Landlock + namespaces still apply)")
    print("screen drawing        : " + ("compiled (kos-core)" if r["compiled_launcher"] else "Python (kos-core is not built)"))
    print("app message checker   : " + ("compiled (kos-core)" if r["compiled_launcher"] else "Python (kos-core is not built)"))
    print("password, seal check  : " + ("compiled (kos-core)" if r["compiled_launcher"] else "Python (kos-core is not built)"))
    print("sandbox launcher      : " + ("compiled (kos-core)" if r["compiled_launcher"]
                                        else "Python (kos-core is not built: make -C store/core/native)"))
    print(f"user namespaces       : {ok(r['user_namespaces'])}")
    print(f"KVM (kernel cells)    : {ok(r['kvm'])}")
    print(f"vhost-vsock (cells)   : {ok(r['vhost_vsock'])}")
    print(f"framebuffer /dev/fb0  : {ok(r['framebuffer'])}")
    print(f"evdev /dev/input      : {ok(r['evdev'])}")
    from . import firmware
    fw = firmware.probe()
    running = ", ".join(f.name for f in fw.blocking)
    print(f"firmware control      : {'NO - ' + running + ' running' if running else 'yes'}")
    print(f"password configured   : {ok(PasswordStore(paths).exists())}")
    return 0


def cmd_firmware(args, paths: Paths) -> int:
    """Read-only: what management processors are visible and what the boot
    gate would do. Needs no password and changes nothing."""
    from . import firmware
    v = firmware.probe()
    print(f"policy: kos.firmware={v.policy}")
    print("\n".join(v.lines()))
    print("boot: " + ("allowed" if v.ok else "REFUSED - " + (v.reason() or "")))
    if getattr(args, "fw_cmd", None) == "plan":
        print("\n" + firmware.platform_firmware())
        items = firmware.plan(verdict=v)
        for i in items:
            print(f"\n- {i.name} [{i.state}] open replacement: {i.open_replacement}\n    {i.advice}")
        print("\n" + firmware.plan_summary(items))
        print("\nThis plan is read-only. KOS never writes to a chip; flashing is an offline job.")
        return 0 if v.ok else 1
    print("\nwhat the chips we cannot remove can still see:")
    for name, status, note in firmware.protections():
        print(f"  {name:24} {status}\n      {note}")
    return 0 if v.ok else 1


def cmd_audit(args, paths: Paths) -> int:
    import time
    from .auth import AuditLog
    from .protocol import escape_text
    log = AuditLog(paths)
    if args.verify:
        return _audit_verify(log, paths)
    _view(paths, "audit log")
    for e in log.tail(args.n):
        t = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["t"]))
        # targets can hold names that came from disks and zips: print them escaped
        print(f"{t}  {escape_text(e['outcome']):13} {escape_text(e['action']):15} {escape_text(e['target'])}")
    return 0


def cmd_security(args, paths: Paths) -> int:
    """`kos security`: every check KOS can run on itself without your password."""
    from .secure import FAIL, render, run_checks
    checks = run_checks(paths)
    print(render(checks))
    return 3 if any(c.level == FAIL for c in checks) else 0


def _audit_verify(log, paths: Paths) -> int:
    """`kos audit --verify`: check the hash chain, and with the password every anchor."""
    from .auth import AUDIT_KEY_LABEL
    authority, _ = _authority(paths)
    with authority.authorize("audit.verify") as grant:
        rep = log.verify(grant.key(AUDIT_KEY_LABEL))
    print(f"{rep.entries} line(s): {rep.chained} chained, {rep.anchored} anchored to your password, "
          f"{rep.legacy} older unprotected")
    if rep.trimmed:
        print("note: older lines were trimmed by 'kos optimize'; the chain is checked from the first one left")
    if not rep.ok:
        print(f"TAMPERED at line {rep.bad_line}: {rep.problem}")
        return 3
    print("intact: no line was edited, deleted or reordered, and every anchor matches your password")
    print("(a log cut short at the very end cannot be detected - nothing else remembers its length)")
    return 0


def cmd_admin(args, paths: Paths) -> int:
    """The elevated administrator keyboard. It is booted by the password you
    type to unlock (see kos/init.py); `admin boot` boots it again with the
    password if the lease ran out. `admin lock` drops it - taking privilege
    away never needs a password."""
    from .admin import AdminKeyboard
    kb = AdminKeyboard(paths)
    action = args.admin_cmd or "status"
    if action == "status":
        print(elevate.describe(paths))
        print(kb.status())
        return 0
    if action == "off":
        print("admin session ended" if elevate.end(paths, os.getsid(0)) else "no admin session in this terminal")
        return 0
    if action == "on":
        return _admin_on(paths, args.minutes)
    if action == "lock":
        kb.shutdown()
        elevate.end(paths)
        print("administrator keyboard locked")
        return 0
    authority, prompter = _authority(paths)
    with authority.authorize("admin.boot") as grant:
        lease = kb.boot(grant)
    prompter.close()
    print(kb.status())
    if lease.weak:
        eprint("WARNING: KOS_DEV_ADMIN_WEAK=1 - not on the KOS kernel; keyboard is not exclusive.")
    return 0


def _admin_on(paths: Paths, minutes: int) -> int:
    if not 1 <= minutes <= elevate.MAX_MINUTES:
        raise KAppError(f"--minutes must be 1 to {elevate.MAX_MINUTES}")
    authority, prompter = _authority(paths)
    with authority.authorize("admin.session", f"{minutes} minutes") as grant:
        elevate.start(paths, grant.share_master(), os.getsid(0), minutes, via_admin=grant.via_admin)
    prompter.close()
    print(elevate.describe(paths))
    print("Still asked for the password: changing passwords or keys, showing stored credentials, "
          "and what cannot be undone.")
    return 0


def cmd_owed(args, paths: Paths) -> int:
    from .requires import Ledger
    _view(paths, "owed work")
    owed = Ledger(paths).owed()
    if not owed:
        print("nothing is owed")
    for e in owed:
        print(f"{e['target']}  ({e['trigger']}) still owes: {', '.join(e['pending'])}")
    return 0


def cmd_settle(args, paths: Paths) -> int:
    """Do what earlier writes still owe: the security scan and the disk optimize."""
    from .admin import settle
    authority, prompter = _authority(paths)
    with authority.once():
        for line in settle(paths, authority):
            print(line)
    prompter.close()
    return 0


def cmd_write(args, paths: Paths) -> int:
    """Write a file. Needs the booted administrator keyboard, the password
    typed on it, a clean security scan, and a disk optimize - in that order."""
    from .admin import (AdminKeyboard, AdminPrompter, open_admin_devices, write_file)
    kb = AdminKeyboard(paths)
    if args.text is not None and args.stdin:
        raise KAppError("give the text with --text or --stdin, not both")
    if args.text is None and not args.stdin:
        raise KAppError("nothing to write: write FILE TEXT  (or --stdin)")
    data = (sys.stdin.buffer.read() if args.stdin else args.text.encode())
    lease = kb.require_booted()          # refuse before any password prompt
    devices = open_admin_devices(lease)  # exclusive keyboards, or None on a WEAK lease
    try:
        prompter = AdminPrompter(devices) if devices is not None else TTYPrompter()
        authority = Authority(paths, prompter, elevation=elevate.Session(paths))
        with authority.once():           # one password for the write, its scan and its optimize
            report = write_file(paths, authority, kb, args.path, data)
    finally:
        if devices is not None:
            devices.close()
    print(report.summary())
    return 0


def cmd_backup(args, paths: Paths) -> int:
    """Deduplicated backups. Every action asks for the password; a restore is a
    guarded write (admin keyboard, scan, optimize) and asks once for the whole restore."""
    from . import backup
    from .summary import SummaryStore
    authority, prompter = _authority(paths)
    action = args.bkact or "list"
    if action == "add":
        report = backup.add(paths, authority, args.paths)
        for it in report.stored:
            print(f"  {it.id}  {it.size:>10,}  {it.path}")
        for path, rules in report.flagged:
            eprint(f"  FLAGGED (not stored) {path}: {rules}")
        for path, why in report.skipped:
            eprint(f"  skipped {path}: {why}")
        print(report.summary())
        return 3 if report.flagged else 0
    if action == "list":
        items, stats = backup.snapshot(paths, authority)
        for it in items:
            print(f"  {it.id}  {it.size:>10,}  {it.sha256[:12]}  {it.path}")
            note = SummaryStore(paths).get(it.sha256)
            if note:
                print(f"      {note}")
        print(stats.summary())
        return 0
    if action == "remove":
        item, gone = backup.remove(paths, authority, args.id)
        print(f"removed {item.id} ({item.path}); " + ("its body was deleted" if gone
              else "its body is still used by another item"))
        return 0
    if action == "restore":
        from .admin import AdminKeyboard, AdminPrompter, open_admin_devices
        kb = AdminKeyboard(paths)
        lease = kb.require_booted()              # refuse before any password prompt
        devices = open_admin_devices(lease)
        try:
            # One password for the whole restore, typed on the administrator keyboard: it opens
            # the vault and does the guarded write (kos/auth.py Authority.once).
            writer = (Authority(paths, AdminPrompter(devices), elevation=elevate.Session(paths)) if devices is not None
                      else authority)
            with writer.once():
                item, report = backup.restore(paths, writer, writer, kb, args.id, args.dest)
        finally:
            if devices is not None:
                devices.close()
        print(f"restored {item.id} -> {report.summary()}")
        return 0
    if action in ("link", "links", "unlink", "fetch"):
        return _cmd_applinks(args, paths, authority, action)
    raise KAppError(f"unknown backup action {action!r}")


def _cmd_applinks(args, paths: Paths, authority, action: str) -> int:
    """Apps backed up as an address and a hash. Fetching only downloads and verifies; the install
    that follows scans the app and asks for the password again."""
    import tempfile
    from . import applinks
    if action == "link":
        link = applinks.add(paths, authority, args.app, args.url)
        print(f"linked {link.name} {link.version} -> {link.url}")
        print(f"  pinned sha256 {link.sha256[:16]}...; {link.size:,} bytes are not stored")
        return 0
    if action == "links":
        links = applinks.snapshot(paths, authority)
        for l in links:
            print(f"  {l.name:20} {l.version:10} {l.sha256[:12]}  {l.size:>12,}  {l.url}")
        print(applinks.stats(links))
        return 0
    if action == "unlink":
        link = applinks.remove(paths, authority, args.app)
        print(f"forgot the link for {link.name} (the installed app is untouched)")
        return 0
    link, data = applinks.fetch(paths, authority, args.app)
    print(f"downloaded {link.name} {link.version} from {link.host}: sha256 matches")
    paths.ensure()
    with tempfile.TemporaryDirectory(dir=paths.state) as tmp:
        src = Path(tmp) / f"{link.name}.kapp"
        src.write_bytes(data)
        store = AppStore(paths)
        if any(a.name == link.name for a in store.installed()):
            raise KAppError(f"{link.name} is already installed; remove it first (kos remove {link.name})")
        m = store.install(src, authority)
    print(f"installed {m.name} {m.version} - kept zipped, sealed")
    return 0


def cmd_folders(args, paths: Paths) -> int:
    """The standard data folders: one permissioned shared folder per kind of data."""
    from . import folders
    if args.folders_cmd == "create":
        authority, _ = _authority(paths)
        created, kept = folders.create(paths, authority)
        print(f"created {len(created)} folder(s); {len(kept)} already there")
        for n in created:
            print(f"  + {n}")
        return 0
    state = {s.folder.name: s for s in folders.status(paths)}
    for key, title in folders.GROUPS.items():
        print(f"{title}:")
        for f in (f for f in folders.FOLDERS if f.group == key):
            s = state[f.name]
            who = ", ".join(f"{a}({lv})" for a, lv in s.access) or "nobody"
            mark = "sensitive" if f.sensitive else ""
            print(f"  {f.name:18} {'made' if s.exists else 'not made':9} owner {s.owner or '-':8} "
                  f"items {s.items:<4} access: {who:24} {mark}")
    if not any(s.exists for s in state.values()):
        print("none made yet: kos folders create")
    return 0
def cmd_convert(args, paths: Paths) -> int:
    """Convert a Debian .deb into a .kapp. The package is analysed and scanned
    first (a bad or unconvertible one is refused before any password prompt);
    then the password is needed to write the result. Nothing is installed."""
    from .debconv import MAX_DEB, DebError, convert
    src, out = Path(args.file), Path(args.output)
    if os.path.lexists(out):
        raise KAppError(f"{out} already exists; refusing to overwrite it")
    with open(src, "rb") as f:
        data = f.read(MAX_DEB + 1)
    try:
        kapp, report = convert(data, args.exe)
    except DebError as e:
        raise KAppError(str(e)) from None
    authority, prompter = _authority(paths)
    authority.authorize("app.convert", report.kapp_name).close()
    prompter.close()
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(kapp)
    print(report.summary())
    print(f"wrote {out}. Next: kos install {out}   (scans again, asks for the password, seals)")
    return 0


def _execute_line(argv: list[str]) -> int:
    """Run one interpreted command in-process. argparse exits on bad usage;
    in the line shell that must not end the shell."""
    try:
        return main(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 2


def _known(text: str) -> list[str] | None:
    """What the word list (kos/lang.py) makes of a line: the command, or [] for help, exit, code and an empty line.
    None if it does not know the line, or took it for a command the parser refuses ("show me what is in ...")."""
    from .lang import interpret
    line = interpret(text)
    if line.kind == "unknown":
        return None
    if line.kind != "command":
        return []
    try:
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            build_parser().parse_args(list(line.argv))
    except SystemExit:
        return None
    return list(line.argv)


def cmd_do(args, paths: Paths) -> int:
    """Interpret one line of human language and run it as exactly one command."""
    from .lang import HELP, interpret
    line = interpret(" ".join(args.words))
    if args.explain:
        print(line.explain())
    if _known(" ".join(args.words)) is None:
        from . import localmodel, quickai
        if localmodel.running(paths):               # the assistant on this computer, if it was started
            try:
                reply = quickai.connect(paths, _authority(paths)[0]).answer(" ".join(args.words))
            except quickai.QuickError as e:
                eprint(f"the assistant could not answer: {e}")
                return 1
            return quickai.carry_out(paths, quickai.parse(reply.get("text", "")), _execute_line, print,
                                     quickai.only_enter)
    if line.kind in ("command", "code"):
        return _execute_line(list(line.argv))
    if line.kind == "help":
        print(HELP)
        return 0
    if line.kind == "unknown":
        eprint("I don't know that command." + (f" Did you mean '{line.hint}'?" if line.hint else ""))
        return 65
    return 0


def cmd_exec(args, paths: Paths) -> int:
    """A line of code is a command: run it as a sandboxed one-shot app."""
    from .coderun import run_code
    opened = []

    def get_authority() -> Authority:        # only asked for when there is something to run
        authority, prompter = _authority(paths)
        opened.append(prompter)
        return authority

    try:
        return run_code(paths, get_authority, args.code, args.lang)
    finally:
        for prompter in opened:
            prompter.close()


def cmd_runtimes(args, paths: Paths) -> int:
    """`kos runtimes` lists the languages code can run in; `add` and `remove` change that list.
    All three need the password: a language is a program the OS will start for you."""
    from . import runtimes
    if args.rt_cmd == "add":
        name, real, rargs = runtimes.prepare_add(args.name, args.program, args.arg or runtimes.DEFAULT_ARGS)
        authority, _ = _authority(paths)
        with authority.authorize("runtime.add", f"{name}: {real}"):
            digest = runtimes.add(paths, name, real, rargs)
        print(f"added {name}: {real} (pinned sha256 {digest[:16]}...)")
        return 0
    authority, _ = _authority(paths)
    if args.rt_cmd == "remove":
        with authority.authorize("runtime.remove", args.name):
            ok = runtimes.remove(paths, args.name)
        print(f"removed {args.name}" if ok else f"{args.name} was not added by you")
        return 0 if ok else 1
    authority.authorize("state.view", "languages").close()
    for name, program, state in runtimes.describe(paths):
        print(f"{name:12} {state:28} {program}")
    return 0


def cmd_line(args, paths: Paths) -> int:
    """The line shell. Every line is a command - in any language in the
    lexicon - or it is refused. Code is never run here."""
    from .lang import run_shell
    from .quickai import Assistant
    from .term import ctrl_c_stops_nothing
    assistant = Assistant(paths, lambda: _authority(paths)[0], _known)
    if sys.stdin.isatty():
        print("KOS - every line is a command, in your own language. Type 'help'.")
    if args.ai:
        assistant.switch(True)
    with ctrl_c_stops_nothing():
        return run_shell(_execute_line, ask_line, print, explain=args.explain, assistant=assistant)


def cmd_help(args, paths: Paths) -> int:
    """`kos help` lists every command; `kos help COMMAND` explains one. Read-only, needs no password."""
    sub = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    if args.topic:
        sp = sub.choices.get(args.topic)
        if sp is None:
            eprint(f"no command called {args.topic!r}. Try: kos help")
            return 2
        print(sp.format_help().rstrip())
        return 0
    helps = {a.dest: a.help for a in sub._choices_actions if a.help != argparse.SUPPRESS}
    width = max(map(len, helps)) + 2
    print("kos COMMAND ...   (kos help COMMAND explains one; in the line shell, type 'help')\n")
    for name in sorted(helps):
        print(f"  {name:<{width}}{helps[name]}")
    print("\nHelp inside KOS: the 'KOS Help' and 'Get to Know KOS' apps; press Ctrl-N in any app to search commands and files or talk to its assistant (/help).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="kos", description="KOS security layer")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup", help="choose your password, then download the assistant's model")
    s.add_argument("--fast-kdf", action="store_true", help=argparse.SUPPRESS)
    s.add_argument("--model", default="ask", choices=("ask", "auto", "best", "none", "fast", "tiny", "small", "standard", "large"),
                   help="the assistant's local model: ask (default), auto (the quickest, no question), best (the most accurate that fits), none, or a size")
    s.add_argument("--from-os", default="", metavar="OS",
                   help="the system you are coming from (windows, debian, macos, chromeos, android, ios): "
                        "use its keyboard shortcuts and show where its folders go")
    s = sub.add_parser("passwd", help="change your password")
    s.add_argument("--fast-kdf", action="store_true", help=argparse.SUPPRESS)
    s = sub.add_parser("pack", help="build a .kapp from a directory; a group of apps: -o FOLDER gets one .kapp per app")
    s.add_argument("dir")
    s.add_argument("-o", "--output", required=True)
    s = sub.add_parser("install", help="install a .kapp, or every .kapp in a folder (each asks for the password)")
    s.add_argument("file")
    s.add_argument("--privileged-token", help="redeem a privileged autonomy grant (needs admin)")
    s = sub.add_parser("update", help="update an app (or all of them): update APP.kapp | update all --from DIR")
    s.add_argument("file", help="a .kapp path, or the literal word 'all'")
    s.add_argument("--from", dest="from_dir", help="directory to check for updates (with 'all')")
    s = sub.add_parser("view", help="view a file (asks for the password)")
    s.add_argument("file")
    s = sub.add_parser("remove", help="remove an app")
    s.add_argument("name")
    sub.add_parser("list", help="list installed apps")
    s = sub.add_parser("run", help="run an app: run [graphical|text|chars|cmd] NAME")
    s.add_argument("target", nargs="+")
    s.add_argument("--cell", help="run inside this kernel cell")
    s.add_argument("--admin", action="store_true",
                   help="run as administrator: the password once, then yes/no questions until it ends")
    s = sub.add_parser("open", help="open an app in the background: open [graphical|text|chars|cmd] NAME")
    s.add_argument("mode", nargs="?", choices=["graphical", "text", "chars", "cmd"], default=None)
    s.add_argument("name")
    s.add_argument("--admin", action="store_true",
                   help="run as administrator: the password once, then yes/no questions until it closes")
    s = sub.add_parser("go", help="open an address, like a browser's address bar: go kos://NAME[/path][?query]")
    s.add_argument("address")
    s = sub.add_parser("extend", help="switch an extension or a mod on (or --revoke / --list)")
    s.add_argument("name", nargs="?")
    s.add_argument("--revoke", action="store_true", help="switch it off")
    s.add_argument("--list", action="store_true", help="list what is switched on")
    s = sub.add_parser("overlay", help="mod file layers: order | show | conflicts")
    os_ = s.add_subparsers(dest="ovact", required=True)
    o = os_.add_parser("order", help="set the load order (last wins); password")
    o.add_argument("mods", nargs="*")
    o.add_argument("--rule", action="append", metavar="PREFIX/=mod,mod",
                   help="under PREFIX these mods win, last listed first priority")
    o = os_.add_parser("show", help="the merged files and who provides each")
    o.add_argument("folder", nargs="?")
    o.add_argument("--deep", action="store_true", help="list every file, not one folder")
    os_.add_parser("conflicts", help="files more than one mod provides")
    sub.add_parser("ps", help="list apps opened with 'kos open'")
    s = sub.add_parser("attach", help="attach your terminal to an open app")
    s.add_argument("id")
    s = sub.add_parser("close", help="stop an app opened with 'kos open'")
    s.add_argument("id")
    s.add_argument("--token", help="redeem an autonomy grant instead of asking for the password")
    s = sub.add_parser("boot", help="boot the desktop: the taskbar + App Library, made of apps")
    s.add_argument("what", choices=["desktop"])
    s.add_argument("--token", help="redeem an autonomy grant instead of asking for the password")
    s.add_argument("--graphical", action="store_true", help="draw the desktop graphically")
    s.add_argument("--chars", action="store_true", help="draw the graphical desktop with characters (no framebuffer)")
    s = sub.add_parser("desktop", help="set up the desktop apps")
    s.add_argument("desktop_cmd", choices=["install"])
    s.add_argument("--from", dest="src", help="directory holding taskbar/ and app-library/")
    sub.add_parser("keyboard", help="the on-screen keyboard, your layout, repeat speed and Caps Lock")
    s = sub.add_parser("ls", help="list a directory or a zip, without extracting")
    s.add_argument("path")
    s = sub.add_parser("cat", help="view a file, including one inside a zip")
    s.add_argument("path")
    s = sub.add_parser("explore", help="interactively cd/ls/cat through real dirs and zips")
    s.add_argument("start", nargs="?", default=".")
    sub.add_parser("aiaudit", help="what the AI assistant did, why, what allowed it; undo an action or a run")
    sub.add_parser("searchfolders", help="choose which folders system search reads (local, sealed)")
    sub.add_parser("autofill", help="your autofill card: what any app may be offered for a field (local, sealed)")
    sub.add_parser("connections", help="what this computer is connected to; switch Wi-Fi or Bluetooth on or off")
    sub.add_parser("programs", help="the programs running now, their memory and processor use; stop one")
    sub.add_parser("disks", help="how full each disk is and which folders fill it")
    sub.add_parser("checksum", help="the checksum of a file, and whether it is the one you were given")
    sub.add_parser("hex", help="look at any file as raw bytes")
    sub.add_parser("duplicates", help="find files that are the same, and the space they waste")
    s = sub.add_parser("activity", help="one feed: open apps + recent password decisions")
    s.add_argument("-n", type=int, default=30)
    s = sub.add_parser("permit", help="give (or revoke) an app permission to run at all")
    s.add_argument("name", nargs="?")
    s.add_argument("--revoke", action="store_true", help="take away permission instead of granting it")
    s.add_argument("--list", action="store_true", help="list every app with permission to run")
    s.add_argument("--token", help="redeem an autonomy grant instead of asking for the password")
    s = sub.add_parser("adminslot", help="a second, higher-privileged password (root at login)")
    sad = s.add_subparsers(dest="admin_cmd", required=True)
    sad.add_parser("setup", help="create the admin account (needs the owner's password)")
    sad.add_parser("remove", help="remove it (needs the owner's password specifically)")
    sad.add_parser("status", help="does one exist (no password needed)")
    s = sub.add_parser("autonomy", help="temporary, scoped permission for unattended use")
    sa = s.add_subparsers(dest="autonomy_cmd", required=True)
    sg = sa.add_parser("grant", help="issue a temporary permission (needs the password)")
    sg.add_argument("action", help="e.g. app.close, cell.start - see 'kos autonomy actions'")
    sg.add_argument("target")
    sg.add_argument("--for", dest="for_seconds", type=int, default=3600,
                    help="seconds until it expires (default 3600)")
    sg.add_argument("--uses", type=int, default=1, help="how many times it can be redeemed")
    sgp = sa.add_parser("grant-privileged",
                        help="issue a PRIVILEGED permission - needs the ADMIN password")
    sgp.add_argument("action", help="e.g. app.install, disk.optimize - see 'kos autonomy actions'")
    sgp.add_argument("target")
    sgp.add_argument("--for", dest="for_seconds", type=int, default=3600,
                     help="seconds until it expires (default 3600)")
    sgp.add_argument("--uses", type=int, default=1, help="how many times it can be redeemed")
    sa.add_parser("list", help="list active grants, both tiers (no password needed)")
    sa.add_parser("actions", help="list which actions can ever be granted (no password needed)")
    sr = sa.add_parser("revoke", help="revoke a grant immediately")
    sr.add_argument("grant_id")
    srp = sa.add_parser("revoke-privileged", help="revoke a privileged grant immediately")
    srp.add_argument("grant_id")
    s = sub.add_parser("grant", help="let an app into a shared folder (space:NAME), or list who has access")
    s.add_argument("app", nargs="?")
    s.add_argument("resource", nargs="?")
    s.add_argument("--level", default="read", help="read or write (default read)")
    s.add_argument("--revoke", action="store_true")
    s.add_argument("--list", action="store_true")
    sub.add_parser("spaces", help="list shared folders, their owner and who has access")
    s = sub.add_parser("dirs", help="show an app's cache / data / run folders")
    s.add_argument("name")
    s = sub.add_parser("scan", help="scan a file/zip for known-bad patterns, or watch a directory")
    ss = s.add_subparsers(dest="scan_cmd", required=True)
    sf = ss.add_parser("file", help="scan one file or zip right now (no password needed)")
    sf.add_argument("path")
    sw = ss.add_parser("watch", help="scan every file written under these directories until stopped")
    sw.add_argument("dirs", nargs="+")
    sw.add_argument("--background", action="store_true",
                    help="run in the background (like 'kos open'); see 'kos scan jobs'/'stop'")
    sw.add_argument("--token", help="redeem an autonomy grant instead of asking for the password")
    sp = ss.add_parser("protect", help="lock a directory: no writes until a watch covers it")
    sp.add_argument("dir")
    su_ = ss.add_parser("unprotect", help="unlock a directory permanently")
    su_.add_argument("dir")
    ss.add_parser("protected", help="list locked directories (no password needed)")
    ss.add_parser("jobs", help="list background scan watches (no password needed)")
    sst = ss.add_parser("stop", help="stop a background scan watch")
    sst.add_argument("job_id")
    s = sub.add_parser("optimize", help="reclaim disk space: recompress apps, prune dead state")
    s.add_argument("--privileged-token", help="redeem a privileged autonomy grant (needs admin)")
    s = sub.add_parser("mv", help="move/rename a file: separate passwords for move, optimize, scan")
    s.add_argument("src")
    s.add_argument("dst")
    s = sub.add_parser("cell", help="manage parallel kernel cells")
    cs = s.add_subparsers(dest="cell_cmd", required=True)
    c = cs.add_parser("start")
    c.add_argument("name")
    c.add_argument("--kernel", required=True)
    c.add_argument("--initrd", required=True)
    c.add_argument("--cpus", default="1")
    c.add_argument("--memory", type=int, default=256)
    c.add_argument("--token", help="redeem an autonomy grant instead of asking for the password")
    cs.add_parser("list")
    c = cs.add_parser("stop")
    c.add_argument("name")
    c.add_argument("--token", help="redeem an autonomy grant instead of asking for the password")
    sub.add_parser("doctor", help="report kernel security features")
    sub.add_parser("security", help="check everything KOS can verify about itself (no password, read-only)")
    s = sub.add_parser("firmware", help="management processors (Intel ME, AMD PSP, BMC) and the boot gate")
    s.add_argument("fw_cmd", nargs="?", choices=["status", "plan"],
                   help="plan: read-only advice on what each blocking chip would need")
    s = sub.add_parser("chip", help="security chip (TPM) as a second factor next to the password: "
                                    "status | enroll | remove | recover | allow")
    s.add_argument("what", nargs="?", choices=["status", "enroll", "remove", "recover", "allow"])
    s.add_argument("allow_cmd", nargs="?", choices=["list", "invite", "add", "remove"],
                   help="allow: list (no password) | invite NAME (on an allowed computer) | add (on the new "
                        "computer) | remove NAME")
    s.add_argument("allow_name", nargs="?", help="allow invite/remove: the computer's name")
    s.add_argument("--pcr", default="sha256:7", help="enroll / allow add: boot-state policy, e.g. sha256:7 or none")
    s.add_argument("--drop-chip", action="store_true", help="recover: leave the chip instead of resealing to it")
    from . import provecmd
    provecmd.add_parser(sub)
    s.add_argument("--name", default="", help="enroll / recover / allow: a name for this computer on the allow list")
    s.add_argument("--hours", type=int, default=24, help="allow invite: how long the pairing code works (1-168)")
    s.add_argument("--recovery", action="store_true", help="allow add: use the recovery key instead of a pairing code")
    s = sub.add_parser("hardware", help="map every device and connection into the permission store: scan | show | links")
    s.add_argument("hw_cmd", nargs="?", choices=["scan", "show", "links"])
    s.add_argument("match", nargs="?", help="only lines containing this text")
    s = sub.add_parser("audit", help="show the authorization log")
    s.add_argument("-n", type=int, default=30)
    s.add_argument("--verify", action="store_true",
                   help="check the log for tampering (needs your password to check the anchors)")
    s = sub.add_parser("admin", help="admin session (one password, then none for a while): on | off; and the administrator keyboard")
    s.add_argument("admin_cmd", nargs="?", choices=["status", "on", "off", "boot", "lock"],
                   help="on: type the password once, then everyday commands in this terminal need none until it ends "
                        "| off: end that | boot | lock: the administrator keyboard (lock ends every admin session too)")
    s.add_argument("--minutes", type=int, default=elevate.DEFAULT_MINUTES,
                   help=f"on: how long at most (1-{elevate.MAX_MINUTES}, default {elevate.DEFAULT_MINUTES})")
    sub.add_parser("owed", help="what earlier writes still owe (a scan, an optimize)")
    sub.add_parser("settle", help="do what is owed: security scan + disk optimize")
    s = sub.add_parser("write", help="write a file (admin keyboard, security scan, disk optimize)")
    s.add_argument("path")
    s.add_argument("--text", help="the text to write")
    s.add_argument("--stdin", action="store_true", help="read the content from standard input")
    s = sub.add_parser("backup", help="deduplicated backups: add | list | restore | remove")
    bs = s.add_subparsers(dest="bkact")
    b = bs.add_parser("add", help="back up files or folders (scanned first, stored once per content)")
    b.add_argument("paths", nargs="+")
    bs.add_parser("list", help="what is backed up, and what deduplication saved")
    b = bs.add_parser("restore", help="put one item back in a directory (guarded write, never overwrites)")
    b.add_argument("id")
    b.add_argument("dest")
    b = bs.add_parser("remove", help="forget one item")
    b.add_argument("id")
    b = bs.add_parser("link", help="back up an installed app as its https address + SHA-256 (not its bytes)")
    b.add_argument("app")
    b.add_argument("url")
    bs.add_parser("links", help="the linked apps and the space saved")
    b = bs.add_parser("unlink", help="forget an app link")
    b.add_argument("app")
    b = bs.add_parser("fetch", help="download a linked app, verify its hash, scan and install it")
    b.add_argument("app")
    s = sub.add_parser("folders", help="the standard data folders (create makes them; password)")
    s.add_argument("folders_cmd", nargs="?", choices=["list", "create"], default="list")
    from .debupgrade import add_parser as _debian_parser
    _debian_parser(sub)
    from .snapshot import add_parser as _snapshot_parser
    _snapshot_parser(sub)
    from .movein import add_parser as _movein_parser
    _movein_parser(sub)
    from .shortcuts import add_parser as _shortcuts_parser
    _shortcuts_parser(sub)
    from .routine import add_parser as _routine_parser
    _routine_parser(sub)
    from .localmodel import add_parser as _model_parser
    _model_parser(sub)
    s = sub.add_parser("convert", help="convert a Debian .deb package into a .kapp (static programs only)")
    s.add_argument("file", help="the .deb to convert")
    s.add_argument("-o", "--output", required=True, help="the .kapp to create (must not exist)")
    s.add_argument("--exe", help="which program in the package to run, e.g. usr/bin/hello")
    s = sub.add_parser("skills", help="make agent skills from the installed apps and commands")
    s.add_argument("--out", help="write SKILL.md files into this existing directory (guarded writes)")
    s = sub.add_parser("do", help="run one line of human language as one command")
    s.add_argument("words", nargs="+")
    s.add_argument("--explain", action="store_true", help="show how the line was understood")
    s = sub.add_parser("exec", help="run one line of code as a sandboxed command")
    s.add_argument("--lang", default="python")
    s.add_argument("--code", required=True)
    s = sub.add_parser("runtimes", help="the programming languages code runs in: list | add NAME PROGRAM | remove NAME")
    rs = s.add_subparsers(dest="rt_cmd")
    rs.add_parser("list", help="every language and whether it is ready")
    r = rs.add_parser("add", help="add a language: a trusted program that takes code after a flag (password)")
    r.add_argument("name")
    r.add_argument("program", help="absolute path of the interpreter")
    r.add_argument("--arg", action="append", help="one argument, repeatable; {code} is the line (default: -e {code})")
    r = rs.add_parser("remove", help="remove a language you added (password)")
    r.add_argument("name")
    s = sub.add_parser("usb", help="boot KOS from a USB stick: list | check IMG | write IMG /dev/sdX | test IMG")
    us = s.add_subparsers(dest="usb_cmd", required=True)
    u = us.add_parser("list", help="USB disks it would be willing to write")
    u.add_argument("--all", action="store_true", help="show every disk, not just USB ones")
    u.add_argument("--allow-non-usb", action="store_true")
    u = us.add_parser("check", help="verify an image can boot from removable media")
    u.add_argument("image")
    u = us.add_parser("write", help="write an image to a USB disk, then read it back and compare")
    u.add_argument("image")
    u.add_argument("device", help="whole disk such as /dev/sdb (or a plain file)")
    u.add_argument("--yes", action="store_true", help="skip the type-the-device-name confirmation")
    u.add_argument("--allow-non-usb", action="store_true", help="permit a non-USB disk (still never a mounted one)")
    u.add_argument("--no-verify", action="store_true", help="skip the read-back comparison")
    u = us.add_parser("test", help="boot the image in QEMU attached as a USB stick")
    u.add_argument("image")
    s = sub.add_parser("aios", help="AI OS: button clicker, app commands, kernel commands, skill maker")
    s.add_argument("layer", choices=["status", "gui", "app", "kernel", "skill"])
    s.add_argument("words", nargs="*")
    s = sub.add_parser("ai", help="set up the AI connection: set, show, clear (password)")
    s.add_argument("what", choices=["set", "show", "clear"])
    s.add_argument("--url", default="", help="https://... or http://127.0.0.1:PORT/... (a model on this computer)")
    s.add_argument("--provider", choices=["openai", "anthropic"], default="openai")
    s.add_argument("--model", default="")
    s = sub.add_parser("help", help="list the commands, or explain one")
    s.add_argument("topic", nargs="?", help="a command name, e.g. install")
    s = sub.add_parser("line", help="the line shell: every line you type is a command")
    s.add_argument("--explain", action="store_true", help="show how each line was understood")
    s.add_argument("--ai", action="store_true", help="the assistant on this computer reads along (needs: kos model start)")
    return p


def cmd_skills(args, paths: Paths) -> int:
    """`kos skills` is the Skill Maker app (a preview). `kos skills --out DIR` stays here: each SKILL.md is a
    guarded write (administrator keyboard, scan, optimize), and the exclusive keyboard is not something an app
    session can hold. One password, typed on that keyboard, verifies every app's seal and does every write."""
    if not args.out:
        return _launcher("skills")(args, paths)
    from .skillmaker import collect_apps, command_inventory, make_skills
    from .admin import AdminKeyboard, AdminPrompter, open_admin_devices, write_file
    out = Path(os.path.abspath(args.out))
    if not out.is_dir() or out.is_symlink():
        raise KAppError(f"{out} must be an existing directory (not a symlink)")
    kb = AdminKeyboard(paths)
    lease = kb.require_booted()          # refuse before any password prompt
    devices = open_admin_devices(lease)
    try:
        # One password for the whole command, typed on the administrator keyboard: it checks
        # every app's seal and does every SKILL.md write (kos/auth.py Authority.once).
        wprompter = AdminPrompter(devices) if devices is not None else TTYPrompter()
        wauth = Authority(paths, wprompter)
        with wauth.once():
            helps: dict = {}
            manifests, skipped = collect_apps(paths, wauth, helps)
            files, refused = make_skills(command_inventory(build_parser()), manifests, helps)
            for line in skipped + refused:
                print(line, file=sys.stderr)
            for rel, text in files.items():
                target = out / rel
                target.parent.mkdir(exist_ok=True)   # an empty directory; the content is a guarded write
                print(write_file(paths, wauth, kb, str(target), text.encode()).summary())
    finally:
        if devices is not None:
            devices.close()
    return 0



def _launcher(command: str):
    """The command line's whole job for a command that is an app now: run that app (kos/launchmap.py).
    The app is installed with `kos desktop install`; until it is, say so instead of doing the work here."""
    from .launchmap import app_for

    def go(args, paths: Paths) -> int:
        name = app_for(command)
        if not (paths.apps / f"{name}.kapp").exists():
            eprint(f"'{command}' is the app '{name}' now, and it is not installed. "
                   "Install the OS's own apps with: kos desktop install")
            return 66
        extra = [v for k, v in sorted(vars(args).items()) if k != "cmd" and v not in (None, False, [], "")]
        if extra:
            print(f"(opening the app '{name}'; it does not take command-line arguments - "
                  f"type them there: {' '.join(map(str, extra))[:80]})")
        return cmd_run(argparse.Namespace(target=[name], cell=None), paths)
    go.__name__ = f"cmd_{command}"
    return go


def _cmd_movein(args, paths: Paths) -> int:
    from .movein import cmd_movein
    return cmd_movein(args, paths, lambda: _authority(paths)[0])


def _cmd_shortcuts(args, paths: Paths) -> int:
    from .shortcuts import cmd_shortcuts
    return cmd_shortcuts(args, paths, lambda: _authority(paths)[0])


def _cmd_snapshot(args, paths: Paths) -> int:
    from .snapshot import cmd_snapshot
    return cmd_snapshot(args, paths, _authority(paths)[0])


def _cmd_routine(args, paths: Paths) -> int:
    from .routine import cmd_routine
    return cmd_routine(args, paths, _authority(paths)[0])
def _cmd_model(args, paths: Paths) -> int:
    from .localmodel import cmd_model
    return cmd_model(args, paths)


def _cmd_debian(args, paths: Paths) -> int:
    from .debupgrade import cmd_debian
    return cmd_debian(args, paths)


# Commands that are apps now (kos/launchmap.py) only open the app; `skills` and `scan` keep their own
# function because `skills --out` and `scan watch` are guarded writes / a watcher the OS itself runs.
COMMANDS = {
    "setup": cmd_setup, "passwd": cmd_passwd, "pack": cmd_pack, "install": cmd_install, "update": cmd_update,
    "remove": cmd_remove, "list": cmd_list, "run": cmd_run, "open": cmd_open, "go": cmd_go,
    "extend": cmd_extend, "overlay": cmd_overlay, "ps": cmd_ps, "attach": cmd_attach, "close": cmd_close,
    "boot": cmd_boot, "permit": cmd_permit, "dirs": cmd_dirs, "do": cmd_do, "line": cmd_line, "exec": cmd_exec,
    "admin": cmd_admin, "adminslot": cmd_adminslot, "autonomy": cmd_autonomy, "mv": cmd_mv,
    "write": cmd_write, "desktop": cmd_desktop, "backup": cmd_backup, "folders": cmd_folders,
    "aios": cmd_aios, "usb": cmd_usb, "help": cmd_help, "ai": cmd_ai, "hardware": cmd_hardware, "chip": cmd_chip,
    "prove": cmd_prove,
    "runtimes": cmd_runtimes, "scan": cmd_scan, "skills": cmd_skills, "debian": _cmd_debian,
    "snapshot": _cmd_snapshot, "routine": _cmd_routine, "movein": _cmd_movein, "shortcuts": _cmd_shortcuts,
    "model": _cmd_model,
    # the commands that are apps now: the command line only opens the app (kos/launchmap.py)
    **{c: _launcher(c) for c in APP_FOR_COMMAND if c not in ("scan", "skills")}}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    paths = Paths.from_env()
    try:
        return COMMANDS[args.cmd](args, paths)
    except (TamperedError, VirusFoundError, WriteBlocked, VaultTamperedError) as e:
        eprint(f"\x1b[1;31mSECURITY: {e}\x1b[0m")
        return 3
    except (AuthorizationDenied, AuthError, PermitError, ProtectError, AdminError) as e:
        eprint(f"denied: {e}")
        return 2
    except (KAppError, SnapshotError, RoutineError, MoveInError, ShortcutError, SandboxError, CellError, RegistryError, VFSError, WatchError, AutonomyError,
            NoTTY, BackupError, AIError, LanguageError, CryptoError, OSError) as e:
        eprint(f"error: {e}")
        return 1
    except KeyboardInterrupt:
        return 130


def run_main() -> int:
    """Entry point for the bare ``run`` command."""
    return main(["run", *sys.argv[1:]])


if __name__ == "__main__":
    sys.exit(main())
