"""Reading a user's file (kos/fileread.py): its bytes, or an error. Never a link, never part of a file."""

import errno
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import fileread  # noqa: E402
from kos.fileread import NotAFile, ReadFailed, read_bytes  # noqa: E402


class TestReadBytes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.file = self.dir / "f"
        self.data = bytes(range(256)) * 20
        self.file.write_bytes(self.data)

    def test_every_byte_comes_back_and_a_limit_is_kept(self):
        self.assertEqual(read_bytes(self.file), self.data)
        self.assertEqual(read_bytes(self.file, 7), self.data[:7])
        self.assertEqual(read_bytes(self.file, 0), b"")
        self.assertEqual(read_bytes(self.file, 1 << 20), self.data)

    def test_only_a_regular_file_is_read(self):
        link, pipe = self.dir / "link", self.dir / "pipe"
        link.symlink_to(self.file)
        os.mkfifo(pipe)
        for bad in (link, pipe, self.dir, self.dir / "missing", Path("/dev/null")):
            with self.assertRaises(NotAFile, msg=str(bad)):
                read_bytes(bad)

    def test_a_read_the_drive_fails_is_an_error_not_part_of_the_file(self):
        real = os.fdopen

        def failing(fd, mode):
            f = real(fd, mode)
            wrapped = mock.MagicMock()
            wrapped.__enter__.return_value.read.side_effect = OSError(errno.EIO, "Input/output error")
            wrapped.__exit__.side_effect = lambda *a: f.close()
            return wrapped

        with mock.patch.object(fileread.os, "fdopen", failing):
            with self.assertRaises(ReadFailed):
                read_bytes(self.file)


if __name__ == "__main__":
    unittest.main()
