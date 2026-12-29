"""Writes services.s, the tables asks.s checks requests with, from kos/servicespec.py and the patterns in kos/kapp.py,
kos/protocol.py and kos/address.py.

Run after changing a service:  python3 store/core/native/mkservices.py
tests/test_corewire.py fails when services.s is not what this would write."""

import json
import string
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent.parent))

from kos import address, protocol  # noqa: E402
from kos.servicespec import MAX_PATH, MAX_TEXT, SPECS  # noqa: E402

KINDS = ("path", "name", "int", "bool", "text", "choice", "words")
CLASSES = (string.ascii_lowercase, string.digits, "-", "._", "0123456789abcdef",
           [chr(c) for c in range(128) if address._DATA.fullmatch(chr(c))])


def listed(b: bytes) -> str:
    return ", ".join(map(str, b))


def words(values) -> bytes:
    """How many, then each: how long, the letters."""
    out = bytes([len(values)])
    for v in values:
        raw = v.encode("ascii")
        assert 0 < len(raw) < 256
        out += bytes([len(raw)]) + raw
    return out


def argument(key: str, arg) -> bytes:
    lo, hi = (arg.lo, arg.hi) if arg.kind == "int" else (0, arg.maxlen or MAX_TEXT) if arg.kind == "text" else (0, 0)
    default = json.dumps(arg.default, separators=(",", ":")).encode("ascii")
    assert len(default) < 256
    body = bytes([KINDS.index(arg.kind) + 1, bool(arg.required)])
    body += lo.to_bytes(8, "little", signed=True) + hi.to_bytes(8, "little", signed=True)
    body += bytes([len(key)]) + key.encode("ascii") + bytes([len(default)]) + default + words(arg.choices)
    return (len(body) + 2).to_bytes(2, "little") + body


def text() -> str:
    assert MAX_PATH == 1024 and len(SPECS) < 256
    out = ["# The tables for asks.s. Written by mkservices.py from kos/servicespec.py, kos/protocol.py and",
           "# kos/address.py: do not edit.", ""]
    out += [f".equ A_{k.upper()}, {i}" for i, k in enumerate(KINDS, 1)]
    out += ["char_class:                             # which kinds each of the first 128 characters is"]
    for row in range(0, 128, 16):
        out.append("    .byte   " + listed(bytes(sum(1 << i for i, c in enumerate(CLASSES) if chr(x) in c)
                                                 for x in range(row, row + 16))))
    for label, values in (("run_modes", protocol.REQUEST_MODES), ("status_topics", protocol.STATUS_TOPICS),
                          ("vault_ops", protocol.VAULT_OPS), ("vault_stores", protocol.VAULT_STORES)):
        out += [f"{label}:", "    .byte   " + listed(words(values))]
    out.append("services:")
    for name, spec in SPECS.items():
        body = bytes([len(spec.args), len(name)]) + name.encode("ascii") + b"".join(argument(k, a) for k, a in spec.args.items())
        body = (len(body) + 2).to_bytes(2, "little") + body
        out.append(f"    # {name}({', '.join(spec.args)})")
        out += ["    .byte   " + listed(body[i:i + 24]) for i in range(0, len(body), 24)]
    out.append("    .short  0")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    HERE.joinpath("services.s").write_text(text(), encoding="ascii")
