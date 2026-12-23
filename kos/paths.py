"""Filesystem layout.

On a real KOS install everything lives under ``/`` (which is the LUKS2-encrypted
root unlocked by the pre-boot environment). For development on an ordinary
Linux host, set ``KOS_ROOT`` to a directory and the same layout is created
there.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Paths:
    root: Path

    @classmethod
    def from_env(cls) -> "Paths":
        return cls(Path(os.environ.get("KOS_ROOT", "/")).resolve())

    @property
    def etc(self) -> Path:
        return self.root.joinpath("etc", "kos")

    @property
    def state(self) -> Path:
        return self.root.joinpath("var", "lib", "kos")

    @property
    def apps(self) -> Path:
        return self.state.joinpath("apps")

    @property
    def logs(self) -> Path:
        return self.state.joinpath("log")

    @property
    def cells(self) -> Path:
        return self.state.joinpath("cells")

    @property
    def backup(self) -> Path:
        return self.state.joinpath("backup")

    @property
    def snapshots(self) -> Path:
        """Whole-system snapshots, sealed (kos/snapshot.py)."""
        return self.state.joinpath("snapshots")

    @property
    def routines_file(self) -> Path:
        """Saved routines, sealed (kos/routine.py)."""
        return self.state.joinpath("routines.bin")

    @property
    def keyring_file(self) -> Path:
        """The data key, sealed under a key from the password (kos/crypto.py)."""
        return self.state.joinpath("keyring.bin")

    @property
    def credentials_file(self) -> Path:
        """The Credential Manager's store, sealed (kos/credentials.py)."""
        return self.state.joinpath("credentials.bin")

    @property
    def auth_file(self) -> Path:
        return self.etc.joinpath("auth.json")

    @property
    def runtime(self) -> Path:
        """RAM-only storage: ``/run`` on the real system, mounted as tmpfs
        fresh and empty by ``kos-init`` on every single boot (see
        ``init.py``'s ``MOUNTS``). Anything kept only here - the admin
        keyslot - is gone the instant the machine reboots, by construction,
        not by a timer or a cleanup job that could fail to run."""
        return self.root.joinpath("run", "kos")

    def ensure(self) -> None:
        for d in (self.etc, self.state, self.apps, self.logs, self.cells, self.runtime, self.state.joinpath("appdata"),
                  self.state.joinpath("spaces"), self.state.joinpath("permissions")):
            d.mkdir(parents=True, exist_ok=True)
            if os.geteuid() == 0:
                # /run is root's, but /run/kos belongs to whoever owns the rest of KOS's state
                _hand_over_folder(d, self.state if d == self.runtime else d.parent)
            os.chmod(d, 0o700)


NOBODY = 65534          # apps run as this when KOS runs as root: nothing of the OS's is ever given to it


def hand_over(fd: int, folder: Path) -> None:
    """Root made this file inside KOS's state: give it to the user who owns the folder it is in.

    ``kos-init`` is root, but /etc/kos and /var/lib/kos belong to the owner, whose shell runs as an ordinary user.
    A file root leaves there with mode 0600 (the audit log, the failed-login counter, the administrator lease) would
    lock that user out of every command. It works on an open file, so nothing can be swapped in between, and only
    on a plain file with one name: a second name (a hard link) could be a system file someone linked here."""
    if os.geteuid() != 0:
        return
    st, owner = os.fstat(fd), os.stat(folder).st_uid
    if owner not in (0, NOBODY) and st.st_uid == 0 and stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
        os.fchown(fd, owner, os.stat(folder).st_gid)


def _hand_over_folder(d: Path, like: Path) -> None:
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        want = os.stat(like)
        if want.st_uid not in (0, NOBODY) and os.fstat(fd).st_uid == 0:
            os.fchown(fd, want.st_uid, want.st_gid)
    finally:
        os.close(fd)


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write ``data`` to ``path`` so readers see either the old or new file.

    The temp name is unique per call. It used to be ``<name>.tmp.<pid>`` with
    O_EXCL, so a crash mid-write left a file that made every later write by a
    process with the same pid fail - and ``kos-init`` is always pid 1, which
    could lock the failed-login counter out of ever being saved."""
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{os.urandom(4).hex()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            hand_over(f.fileno(), path.parent)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
