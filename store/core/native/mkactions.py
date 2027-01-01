"""Writes actions.s, the table admin.s decides with, from the groups in kos/elevate.py.

Run after adding an action or moving one to another group:  python3 store/core/native/mkactions.py
tests/test_coreadmin.py fails when actions.s is not what this would write."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent.parent))

from kos import elevate  # noqa: E402
from kos.auth import ACTIONS  # noqa: E402

FLAGS = ("LOOK", "CHANGE", "ASK", "PASSWORD", "APP_PASSWORD", "RUN_ASKED", "RUN_NOT_FREE")


def text() -> str:
    out = ["# What each action costs in an admin session, for admin.s. Written by mkactions.py from kos/elevate.py: do not edit.", ""]
    out += [f".equ ACT_{name}, {1 << i}" for i, name in enumerate(FLAGS)]
    out += ["", ".section .rodata", "actions:                                # flags, length, name; a length of 0 ends it"]
    for action in sorted(ACTIONS):
        raw = action.encode("ascii")
        assert 0 < len(raw) < 64
        flags = sum(1 << i for i, name in enumerate(FLAGS) if action in getattr(elevate, name))
        out.append(f'    .byte   {flags}, {len(raw)}\n    .ascii  "{action}"')
    return "\n".join(out + ["    .byte   0, 0"]) + "\n"


if __name__ == "__main__":
    HERE.joinpath("actions.s").write_text(text(), encoding="ascii")
