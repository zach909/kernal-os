"""Hand one picture file to an app, as the bytes the drive holds. The app decodes them, never the OS.

Reading PNG or JPEG is a lot of code fed by a file anyone may have made, so it does not belong in the OS: the picture
services (kos/services.py) check that the file *is* a picture by its first bytes, and the app that asked does the rest
inside its own sandbox (``apps/image-to-3d/pictures.py``).

* Only a regular file, named by its real path in the password prompt, links not followed after that
  (``kos/textfile.py`` has those checks).
* Only a picture: anything else is refused, so ``service:picture`` cannot read a key, a letter or a password file.
* A photo is bigger than one answer. The password is asked once, for the first part; the whole file is read then and
  kept, so the later parts are the same file the owner said yes to even if it changes or is swapped meanwhile.

Whole numbers only. Nothing here asks for the password: the caller does, before ``read``.
"""

from __future__ import annotations

import os

from . import textfile
from .textfile import TextFileError as PictureFileError

MOST = 24 << 20
PART = 262_143              # a multiple of three: every part but the last is base64 without padding
ENDINGS = (".png", ".jpg", ".jpeg", ".bmp", ".ppm", ".pgm")
MAX_LISTED = 400
MAGIC = ((b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"P6", "PPM"), (b"P5", "PPM"), (b"P3", "PPM"), (b"P2", "PPM"))


def kind(data: bytes) -> str:
    """What picture these bytes are, by how they start; "" when they are none the app can open."""
    for magic, name in MAGIC:
        if data.startswith(magic) and (name != "PPM" or data[2:3].isspace()):
            return name
    # "BM" alone is two letters any text may start with: the header's size and planes must fit as well
    if data[:2] == b"BM" and data[14:18] in (b"\x28\0\0\0", b"\x6c\0\0\0", b"\x7c\0\0\0") and data[26:28] == b"\x01\0":
        return "BMP"
    return ""


def read(real: str) -> tuple[str, bytes]:
    """(what it is, all of its bytes) of the picture at ``real`` (from ``textfile.real_path``)."""
    fd, st = textfile._open(real)
    try:
        if st.st_size > MOST:
            raise PictureFileError(f"that file is bigger than {MOST >> 20} MB")
        what = kind(textfile._read(fd, 0, 64))
        if not what:
            raise PictureFileError("that is not a picture (PNG, JPEG, BMP or PPM)")
        return what, textfile._read(fd, 0, MOST)
    finally:
        os.close(fd)


def folder(real: str) -> dict:
    """The folders and pictures in one folder, by name. Names that start with a dot are left out."""
    folders, pictures = [], []
    with os.scandir(real) as entries:
        for e in entries:
            if e.name.startswith("."):
                continue
            if e.is_dir():
                folders.append(e.name)
            elif e.name.lower().endswith(ENDINGS) and e.is_file():
                pictures.append(e.name)
    names = [{"name": n, "dir": True} for n in sorted(folders)] + [{"name": n, "dir": False} for n in sorted(pictures)]
    return {"path": real, "entries": names[:MAX_LISTED], "truncated": len(names) > MAX_LISTED}
