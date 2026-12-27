"""``kos chip``: enroll, remove and recover the security chip, and ``kos chip allow``: the list of
computers whose chips may open this drive (see kos/chip.py for what and why).

Every change to the master key re-seals the installed apps first, exactly like ``kos passwd``, and
writes ``auth.json`` last. A crash between the two leaves apps sealed under a key that no longer
matches (same window ``kos passwd`` has; ``kos run`` then refuses them, it never runs them wrongly).
"""

from __future__ import annotations

import os

from . import chip, crypto
from .auth import AuditLog, Grant, PasswordStore, AuthError, KdfParams, derive_master, subkey, type_password, AUDIT_KEY_LABEL
from .chip import ChipError
from .paths import Paths
from .store import SEAL_KEY_LABEL, AppStore


def describe(paths: Paths) -> list[str]:
    """Lines for ``kos chip`` (no password: reads sysfs and auth.json's chip block, opens no device)."""
    st = chip.status()
    lines = []
    if not st["present"]:
        lines.append("security chip : none found (no /sys/class/tpm/tpm0)")
    else:
        lines.append(f"security chip : TPM {st['version'] or '?'} present; device node "
                     f"{'yes' if st['device'] else 'NO'}; tpm2-tools {'yes' if st['tools'] else 'NO'}")
    store = PasswordStore(paths)
    block = store.chip_block() if store.exists() else None
    if block is None:
        lines.append("enrolled      : no (the password alone protects this computer)")
    else:
        try:
            n = len(chip.machines(block))
        except ChipError as e:
            lines.append(f"enrolled      : yes, but {e}")
            return lines
        lines.append(f"enrolled      : yes, secret sealed to {n} allowed computer(s)' chips; recovery key "
                     f"wrapped on disk")
        lines += allow_lines(paths)
    return lines


def allow_lines(paths: Paths) -> list[str]:
    """The allow list, from auth.json alone (no password, no device: which one is THIS computer is
    only known once its chip is asked, at the next password)."""
    store = PasswordStore(paths)
    block = store.chip_block() if store.exists() else None
    if block is None:
        return ["allow list   : none (no chip enrolled; run: kos chip enroll)"]
    at = chip.now()
    lines = ["allowed computers (each has its own sealed copy; the password is always needed too):"]
    for m in chip.machines(block):
        lines.append(f"  {str(m.get('name', '?')):<40}  boot-state policy {m.get('pcr') or 'none':<12} "
                     f"added {m.get('added', 'before the allow list')}")
    pending = [i for i in chip.invites(block) if isinstance(i.get("expires"), int)]
    for i in pending:
        left = i["expires"] - at
        state = f"waiting, {left // 3600}h {(left % 3600) // 60}m left" if left > 0 else "expired (cleared at the next change)"
        lines.append(f"  {str(i.get('name', '?')):<40}  pairing code {state}")
    return lines


def _confirm_recovery(prompter, recovery: bytes) -> None:
    prompter.info("\nRECOVERY KEY - shown once. Write it down and keep it OFF this computer:\n\n"
                  f"    {chip.format_recovery(recovery)}\n\n"
                  "Without it, a replaced or cleared chip means the disk is gone.")
    again = prompter.password("Type the recovery key to confirm you saved it: ")
    if again is None:
        raise ChipError("cancelled; nothing changed")
    if chip.parse_recovery(again.decode(errors="replace")) != recovery:
        raise ChipError("the recovery key did not match; nothing changed")


def enroll(paths: Paths, authority, prompter, pcr: str = chip.DEFAULT_PCR, name: str = "computer 1") -> int:
    store = authority.store
    if store.chip_block() is not None:
        raise ChipError("a chip is already enrolled (kos chip remove first, to change it)")
    if not chip.status()["usable"]:
        raise ChipError("no usable TPM 2.0 here (need /sys/class/tpm/tpm0, /dev/tpmrm0 and tpm2-tools); "
                        "run: kos chip")
    pcr = chip.check_pcr(pcr)
    name = chip.check_name(name)
    with authority.authorize("chip.enroll", "this computer") as old:
        params = store.params()
        secret, recovery = os.urandom(chip.SECRET_LEN), chip.new_recovery_key()
        block = chip.make_block(secret, pcr, recovery, name)
        if chip.unseal_for(block) != secret:                  # prove it reads back before committing
            raise ChipError("the chip did not give the same secret back; nothing changed")
        _confirm_recovery(prompter, recovery)
        with old.chip_master(secret) as master, crypto.rekey(paths, old, master):
            n = AppStore(paths).reseal_all(old, subkey(master, SEAL_KEY_LABEL))
            store.write(params, master, store.throttle_base(), chip=block)
    print(f"Chip enrolled; {n} app(s) re-sealed. The password now only works on this computer's chip "
          f"('{name}'). To let another computer open this drive: kos chip allow invite NAME")
    return 0


def remove(paths: Paths, authority, prompter) -> int:
    """Back to the password alone. Needs the chip to work now (else: kos chip recover --drop-chip)."""
    store = authority.store
    if store.chip_block() is None:
        raise ChipError("no chip is enrolled")
    from .cli import _new_password
    with authority.authorize("chip.remove", "this computer") as old:
        params = store.params()
        new_pw = _new_password(prompter)
        with derive_master(new_pw, params) as master, crypto.rekey(paths, old, master):
            n = AppStore(paths).reseal_all(old, subkey(master, SEAL_KEY_LABEL))
            store.write(params, master, store.throttle_base(), chip=None)
    print(f"Chip no longer used; {n} app(s) re-sealed. The old recovery key is now useless.")
    return 0


def recover(paths: Paths, authority, prompter, drop_chip: bool = False, name: str = "") -> int:
    """Password + recovery key, when the chip cannot be read (replaced board, cleared TPM, changed
    boot state). Adds the chip that is here now to the allow list, or (--drop-chip) leaves the chip.
    It checks the pair itself, through the throttle and the audit log, because authorize() needs the
    chip this is for. The master does not change unless --drop-chip."""
    store = authority.store
    block = store.chip_block()
    if block is None:
        raise ChipError("no chip is enrolled, nothing to recover")
    if not drop_chip and not chip.status()["usable"]:
        raise ChipError("no usable TPM 2.0 to put the secret on (use --drop-chip to leave the chip instead)")
    audit = AuditLog(paths)
    authority.throttle.wait(prompter.info)
    password = type_password(prompter, "Password: ")
    rkey = prompter.password("Recovery key: ")
    if password is None or rkey is None:
        if password is not None:
            password.wipe()
        audit.record("chip.recover", "this computer", "cancelled")
        raise ChipError("cancelled; nothing changed")
    try:
        secret = chip.unwrap_secret(chip.parse_recovery(rkey.decode(errors="replace")), block["recovery"])
        master = derive_master(password, store.params(), secret)
        if not store.matches(master):
            raise ChipError("the password and recovery key do not match this computer")
    except ChipError:
        password.wipe()
        authority.throttle.fail()
        audit.record("chip.recover", "this computer", "bad-credentials")
        raise
    authority.throttle.success()
    audit.record("chip.recover", "this computer", "granted", key=subkey(master, AUDIT_KEY_LABEL))
    params = store.params()
    with Grant("chip.recover", "this computer", master) as old:
        if not drop_chip:
            new_block = chip.reseal_block(block, secret, name=name or None)
            store.write(params, master, store.throttle_base(), chip=new_block)
            print(f"The same secret is now also sealed to the chip in this computer "
                  f"('{chip.machines(new_block)[-1]['name']}'). Nothing was re-sealed. If an old entry "
                  f"is a chip that is gone for good, take it off: kos chip allow remove NAME")
            return 0
        from .cli import _new_password
        new_pw = _new_password(prompter)
        with derive_master(new_pw, params) as new_master, crypto.rekey(paths, old, new_master):
            n = AppStore(paths).reseal_all(old, subkey(new_master, SEAL_KEY_LABEL))
            store.write(params, new_master, store.throttle_base(), chip=None)
    print(f"Chip dropped; {n} app(s) re-sealed. The password alone protects this computer now.")
    return 0


# --- the allow list ---

def invite(paths: Paths, authority, prompter, name: str = "", hours: int = chip.PAIR_HOURS) -> int:
    """On an allowed computer: a one-time pairing code for one more computer. Owner password only."""
    store = authority.store
    if store.chip_block() is None:
        raise ChipError("no chip is enrolled, so any computer can already open this drive with the password "
                        "(run: kos chip enroll)")
    block = store.chip_block()
    name = chip.free_name(chip.pruned(block), name or None)   # refuse a taken name before asking anything
    with authority.authorize("chip.allow.invite", name):
        secret = store.chip_secret()                       # this computer's chip, just proven by the password
        new_block, code = chip.add_invite(store.chip_block(), secret, name, hours)
        store.update_chip(new_block)
    prompter.info(f"\nPAIRING CODE for '{name}' - works once, for {hours} hour(s):\n\n"
                  f"    {chip.format_recovery(code)}\n\n"
                  "Put this drive in that computer and run: kos chip allow add\n"
                  "It asks for your password AND this code. Anyone with the drive, this code and your password "
                  f"can add a computer until it is used or removed (kos chip allow remove '{name}').")
    return 0


def add(paths: Paths, authority, prompter, use_recovery: bool = False, name: str = "",
        pcr: str = chip.DEFAULT_PCR) -> int:
    """On the new computer: password + pairing code (or recovery key) puts this chip on the allow list.
    It checks the pair itself, through the throttle and the audit log, because authorize() needs a chip
    that is already allowed. The master does not change, so nothing is re-sealed."""
    store = authority.store
    block = store.chip_block()
    if block is None:
        raise ChipError("no chip is enrolled: this drive already opens on any computer with the password")
    if not chip.status()["usable"]:
        raise ChipError("no usable TPM 2.0 on this computer (need /sys/class/tpm/tpm0, /dev/tpmrm0 and tpm2-tools)")
    pcr = chip.check_pcr(pcr)
    if name:
        chip.check_name(name)
    audit = AuditLog(paths)
    authority.throttle.wait(prompter.info)
    password = type_password(prompter, "Password: ")
    code = prompter.password("Recovery key: " if use_recovery else "Pairing code: ")
    if password is None or code is None:
        if password is not None:
            password.wipe()
        audit.record("chip.allow.add", "this computer", "cancelled")
        raise ChipError("cancelled; nothing changed")
    used = None
    try:
        key = chip.parse_recovery(code.decode(errors="replace"))
        if use_recovery:
            secret = chip.unwrap_secret(key, block["recovery"])
        else:
            secret, used = chip.redeem(block, key)
        master = derive_master(password, store.params(), secret)
        if not store.matches(master):
            raise ChipError("the password and code do not match this drive")
    except (ChipError, KeyError):
        password.wipe()
        authority.throttle.fail()
        audit.record("chip.allow.add", "this computer", "bad-credentials")
        raise ChipError("the password and code do not match this drive (or the code was used, removed or "
                        "expired)") from None
    authority.throttle.success()
    audit.record("chip.allow.add", "this computer", "granted", key=subkey(master, AUDIT_KEY_LABEL))
    with Grant("chip.allow.add", "this computer", master):
        try:
            idx, here = chip.unseal_index(block)
        except ChipError:
            idx, here = -1, b""
        if idx >= 0 and here == secret:
            known = chip.machines(block)[idx].get("name", "?")
            if used:
                store.update_chip(chip.without(block, used)[0])
            print(f"This computer is already on the allow list as '{known}'. Nothing added.")
            return 0
        final = chip.free_name(chip.without(block, used)[0] if used else block, name or used or None)
        entry = chip.machine_entry(secret, pcr, final)
        if chip.backend().unseal(entry["blob"], pcr) != secret:     # prove it reads back before committing
            raise ChipError("the chip did not give the same secret back; nothing changed")
        store.update_chip(chip.with_machine(block, entry, used_invite=used))
    print(f"Added '{final}': this drive now opens on this computer with your password. "
          f"{'The pairing code is used up.' if used else ''}".rstrip())
    return 0


def allow_remove(paths: Paths, authority, prompter, name: str) -> int:
    """Take a computer (or a pending pairing code) off the allow list. Owner password only."""
    store = authority.store
    block = store.chip_block()
    if block is None:
        raise ChipError("no chip is enrolled, nothing to remove")
    if not name:
        raise ChipError("which one? kos chip allow remove NAME (see: kos chip allow)")
    chip.without(block, name)                              # refuse an unknown name or the last computer first
    with authority.authorize("chip.allow.remove", name):
        block = store.chip_block()
        new_block, kind = chip.without(block, name)
        try:
            idx = chip.unseal_index(block)[0]
        except ChipError:
            idx = -1
        here = chip.machines(block)[idx].get("name") if idx >= 0 else None
        store.update_chip(new_block)
    if kind == "code":
        print(f"Pairing code '{name}' removed; it can no longer add a computer.")
        return 0
    print(f"'{name}' removed: its chip can no longer open this drive. Someone who kept an old copy of "
          f"auth.json and that computer and your password could still get in; if that worries you, "
          f"also change the password (kos passwd).")
    if here == name:
        print("That was THIS computer: the next password prompt here will be refused. Use another allowed "
              "computer, or 'kos chip allow add --recovery' to put it back.")
    return 0
