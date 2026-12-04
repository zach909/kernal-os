"""Files are read by how full each cell is, then turned into 0 and 1 (kos/cellread.py)."""

import sys
import unittest
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import cellread, exact, rulecheck  # noqa: E402
from kos.cellread import CellReadError  # noqa: E402


class SimulatedCells:
    """A made-up device: every bit is stored as a fill level that is NOT exactly 0 or 1.

    A written 1 sits between 13/16 and 15/16 full and a written 0 between 1/16 and 3/16, with the
    wobble chosen from the cell's position, so reading them as 0 or 1 directly would be wrong.
    """

    def __init__(self, files):
        self.files = files
        self.asked = []

    def fill_levels(self, name):
        self.asked.append(name)
        data = self.files[name]
        n = 0
        for byte in data:
            for shift in range(7, -1, -1):
                wobble = Fraction(n * 7 % 3, 16)          # 0, 1/16 or 2/16
                if (byte >> shift) & 1:
                    yield Fraction(13, 16) + wobble
                else:
                    yield Fraction(1, 16) + wobble
                n += 1


class TestOneCell(unittest.TestCase):
    def test_below_half_is_zero_and_half_or_more_is_one(self):
        for fill, bit in ((0, 0), (1, 1), ("0", 0), ("1", 1), (Fraction(1, 4), 0), ("3/4", 1),
                          ("1/2", 1), ("0.5", 1), ("0.49", 0), ("49/100", 0), ("0.51", 1),
                          (Fraction(1, 1000), 0), (Fraction(999, 1000), 1)):
            self.assertEqual(cellread.to_bit(fill), bit, fill)

    def test_a_reading_that_is_not_a_fill_level_is_an_error(self):
        for bad in (-1, "-1/100", "101/100", 2, "1.01", 0.5, 1.0, float("nan"), True, None, [1], "",
                    "abc", "1e0", ".5", "1/0"):
            with self.assertRaises(CellReadError, msg=repr(bad)):
                cellread.to_bit(bad)

    def test_every_failure_says_the_same_thing(self):
        texts = set()
        for bad in (-1, 2, 0.5, None, "abc", "1/0"):
            try:
                cellread.to_bit(bad)
            except CellReadError as e:
                texts.add(str(e))
        self.assertEqual(texts, {"cell read failed"})


class TestWholeFiles(unittest.TestCase):
    def test_the_first_cell_is_the_highest_bit(self):
        self.assertEqual(cellread.read_levels([1, 0, 0, 0, 0, 0, 0, 1]), b"\x81")
        self.assertEqual(cellread.read_levels([0, 0, 0, 0, 0, 0, 0, 1]), b"\x01")
        self.assertEqual(cellread.read_levels([1, 0, 0, 0, 0, 0, 0, 0]), b"\x80")

    def test_empty_is_empty_and_a_part_byte_is_an_error(self):
        self.assertEqual(cellread.read_levels([]), b"")
        for n in (1, 7, 9, 15):
            with self.assertRaises(CellReadError, msg=str(n)):
                cellread.read_levels([1] * n)

    def test_a_noisy_device_reads_back_every_byte_exactly(self):
        data = bytes(range(256)) * 4
        dev = SimulatedCells({"f": data})
        self.assertEqual(cellread.read_file(dev, "f"), data)
        self.assertEqual(dev.asked, ["f"])

    def test_the_simulated_device_really_is_not_zeros_and_ones(self):
        seen = set(SimulatedCells({"f": bytes(range(256))}).fill_levels("f"))
        self.assertFalse(seen <= {0, 1}, "the test device must hand over levels, not bits")
        self.assertTrue(all(isinstance(v, Fraction) and 0 < v < 1 for v in seen))

    def test_a_cell_that_leaked_still_reads_the_way_it_was_written(self):
        # 9/16 is "full enough"; a reader of raw 0/1 would call it neither.
        self.assertEqual(cellread.read_levels(["9/16"] * 8), b"\xff")
        self.assertEqual(cellread.read_levels(["7/16"] * 8), b"\x00")

    def test_one_bad_cell_anywhere_fails_the_whole_read(self):
        levels = [1, 0, 1, 0, 1, 0, 1, "1/2", 1, 1, 1, 1, 1, 1, 1, 2]
        with self.assertRaises(CellReadError):
            cellread.read_levels(levels)

    def test_a_source_that_never_ends_is_refused(self):
        def forever():
            while True:
                yield 1
        with self.assertRaises(CellReadError):
            cellread.read_levels(forever(), max_cells=64)
        self.assertEqual(cellread.read_levels([1] * 64, max_cells=64), b"\xff" * 8)

    def test_a_source_that_fails_gives_the_one_error(self):
        class Broken:
            def fill_levels(self, name):
                raise OSError("/dev/secret: permission denied")

        class BreaksHalfway:
            def fill_levels(self, name):
                yield 1
                raise RuntimeError("controller reset")

        for src in (Broken(), BreaksHalfway()):
            with self.assertRaises(CellReadError) as cm:
                cellread.read_file(src, "f")
            self.assertEqual(str(cm.exception), "cell read failed")
            self.assertIsNone(cm.exception.__cause__)

    def test_hardware_floats_become_exact_fractions_first(self):
        floats = [0.9375, 0.0625, 0.8125, 0.1875, 0.9375, 0.0625, 0.8125, 0.1875]   # all exact in binary
        self.assertEqual(cellread.read_levels(cellread.levels_from_hardware(floats)), b"\xaa")   # 1,0,1,0,1,0,1,0
        with self.assertRaises(CellReadError):                                    # nan is not a level
            cellread.read_levels(cellread.levels_from_hardware([float("nan")] * 8))
        with self.assertRaises(CellReadError):                                    # 1.5 is above full
            cellread.read_levels(cellread.levels_from_hardware([1.5] * 8))
        with self.assertRaises(CellReadError):                                    # a raw float is not accepted
            cellread.read_levels([0.9375] * 8)


class TestTheModuleItself(unittest.TestCase):
    def test_it_has_no_decimals_and_never_touches_a_float(self):
        self.assertEqual(rulecheck.scan_file(ROOT / "kos" / "cellread.py"), [])
        self.assertTrue(isinstance(cellread.THRESHOLD, Fraction))
        self.assertEqual(cellread.THRESHOLD, exact.frac("1/2"))

    def test_it_does_not_open_files_or_devices_itself(self):
        text = (ROOT / "kos" / "cellread.py").read_text()
        for word in ("open(", "read_bytes", "read_text", "os.open", "/dev/"):
            self.assertNotIn(word, text, word)   # it converts; a source reads


if __name__ == "__main__":
    unittest.main()
