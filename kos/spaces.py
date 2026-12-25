"""Shared folders ("spaces"): how apps that belong together share data.

An app whose manifest says ``"owns:contacts"`` *creates* the ``contacts``
space (``<state>/spaces/contacts/``) the first time it touches it, and holds
the ``own`` permission for it. Any other app that says ``"uses:contacts"``
can *look for* it, but only gets in if the owner of the device granted it
(``kos grant email-client space:contacts``, with the password) at the level
it needs: ``read`` to get/list, ``write`` to put/delete.

Both halves are required, like ``network``: the manifest has to ask, and the
universal permission store has to say yes. Nothing is decided by the app. An
app that asks for a name somebody else already owns is refused (no taking over
a space). Everything goes through the same ``Vault`` (plain-name keys, size
caps), so a shared space has the same limits as private data.
"""

from __future__ import annotations

import re
from typing import Optional

from .appdirs import AppDirs
from .paths import Paths
from .permissions import Permissions
from .vault import Vault, VaultError

SPACE_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
NEED = {"get": "read", "list": "read", "put": "write", "delete": "write"}


class StorageError(Exception):
    pass


class AppStorage:
    """Everything one running app may touch on disk through the OS. Built by the
    OS from the verified manifest - the app cannot widen it."""

    def __init__(self, paths: Paths, app: str, manifest_permissions, policy=None, ring=None):
        """``policy``: the app's verified per-command permissions (kos/capability.Policy), or None for
        an app that ships no permissions.json. With one, every shared-folder read and write must also
        name a command the policy lists for that folder, at a level the rule allows.
        ``ring``: the app's level keys (kos/capability.LevelRing at the policy's level), built by the OS from
        the password-typed data key. Shared folders are sealed with it (see :meth:`vault`)."""
        self.paths, self.app = paths, app
        self.policy, self.ring = policy, ring
        perms = tuple(manifest_permissions)
        self.has_private = "storage" in perms
        self.stores = {x for x in ("cookies", "passwords") if x in perms}
        self.owns = {p[5:] for p in perms if p.startswith("owns:")}
        self.uses = {p[5:] for p in perms if p.startswith("uses:")}
        self.perms = Permissions(paths)

    def usable(self) -> bool:
        return self.has_private or bool(self.owns or self.uses or self.stores)

    def vault(self, space: Optional[str], op: str, store: Optional[str] = None,
              command: Optional[str] = None) -> Vault:
        if store is not None:
            # Its own permission, its own folder: 'storage' never reaches it, and it never reaches 'storage'.
            if store not in ("cookies", "passwords") or space is not None:
                raise StorageError("bad store")
            if store not in self.stores:
                raise StorageError(f"this app does not have the '{store}' permission")
            return Vault(self.paths, directory=AppDirs(self.paths, self.app).root / store)
        if space is None:
            if not self.has_private:
                raise StorageError("this app does not have the 'storage' permission")
            return Vault(self.paths, self.app)
        if not SPACE_RE.fullmatch(space):
            raise StorageError("bad space name")
        res, need = f"space:{space}", NEED[op]
        if space in self.owns:
            owner = self.perms.owner_of(res)
            if owner is None:
                self.perms.grant(self.app, res, "own")          # the owner creates the space and its permission
                if self.policy is not None:                     # ... at the owner's own level
                    self.perms.set_data_level(self.app, res, self.policy.level)
            elif owner != self.app:
                raise StorageError(f"space '{space}' is owned by {owner}")
        elif space in self.uses:
            if not self.perms.has(self.app, res, need):
                raise StorageError(f"no {need} access to space '{space}' "
                                   f"(owner of this device: kos grant {self.app} {res} --level {need})")
        else:
            raise StorageError(f"the manifest does not declare owns:{space} or uses:{space}")
        folder = self.paths.state.joinpath("spaces", space)
        sealed = self.perms.data_sealed(res)
        if self.policy is None:
            if sealed:
                raise StorageError(f"space '{space}' is sealed with level keys, and this app has no level "
                                   f"(it ships no permissions.json)")
            return Vault(self.paths, directory=folder)
        from . import capability
        level = self.perms.data_level(res)
        if command is None:
            raise StorageError(f"this app's permissions are per command: say which command uses space '{space}'")
        if not capability.allowed(self.policy, command, "space", space, need, level):
            raise StorageError(f"command '{command}' may not {need} space '{space}' (level {level}; "
                               f"this app is level {self.policy.level})")
        if self.ring is None or self.ring.level != self.policy.level:
            raise StorageError("this session has no level keys for this app")
        sealed_vault = Vault(self.paths, directory=folder, ring=self.ring, level=level, bind=space)
        if not sealed:
            if space not in self.owns or level != self.ring.level:
                return Vault(self.paths, directory=folder)     # in clear until its owner seals it, as before
            try:                                                # the owner seals what is there, once
                sealed_vault.seal_legacy()
            except VaultError:
                raise StorageError("refused") from None
            self.perms.set_data_sealed(self.app, res)
        return sealed_vault

    def visible_spaces(self) -> list:
        """Spaces this app could open right now (for the 'look for contacts' step)."""
        out = []
        for name in sorted(self.owns | self.uses):
            owner = self.perms.owner_of(f"space:{name}")
            if name in self.owns and owner in (None, self.app):
                out.append({"space": name, "access": "own", "owner": owner or self.app})
            elif name in self.uses and owner:
                for lvl in ("write", "read"):
                    if self.perms.has(self.app, f"space:{name}", lvl):
                        out.append({"space": name, "access": lvl, "owner": owner}); break
        return out


def level_ring(paths: Paths, grant, policy):
    """The level keys for an app that ships permissions.json, made inside a password grant: open the data
    key, derive the ring for the app's level, wipe the data key. None for an app with no levels."""
    if policy is None:
        return None
    from . import capability, crypto
    dek = crypto.dek_for(paths, grant, create=True)
    try:
        return capability.LevelRing(dek, policy.level)
    finally:
        for i in range(len(dek)):
            dek[i] = 0
