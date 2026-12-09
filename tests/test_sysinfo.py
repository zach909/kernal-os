"""Battery, network and device-settings views (#69 rebuilt): kos/sysinfo.py reads fixed kernel files under a
root, gives whole numbers only, and never lets a decimal, a long string or an unknown topic through."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kos import servicespec, sysinfo  # noqa: E402
from kos.office.pack_os import ENTRIES  # noqa: E402


def _put(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


class TestSysinfo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_memory_is_whole_mebibytes(self):
        _put(self.root, "proc/meminfo", "MemTotal:  8192000 kB\nMemAvailable: 4096000 kB\nSwapTotal: 0 kB\nJunk: 1.5 kB\n")
        f = sysinfo.read("memory", self.root)
        self.assertEqual(f["total_mib"], 8000)
        self.assertEqual(f["available_mib"], 4000)
        self.assertNotIn("Junk", str(f))

    def test_load_keeps_the_kernels_text_and_drops_the_part_after_the_point_of_uptime(self):
        _put(self.root, "proc/uptime", "3723.99 100.00\n")
        _put(self.root, "proc/loadavg", "0.52 0.40 0.31 1/200 999\n")
        _put(self.root, "sys/devices/system/cpu/online", "0-3,6\n")
        f = sysinfo.read("load", self.root)
        self.assertEqual(f["uptime_s"], 3723)
        self.assertEqual((f["load1"], f["load5"], f["load15"]), ("0.52", "0.40", "0.31"))
        self.assertEqual(f["cpus"], 5)
        for v in f.values():
            self.assertIn(type(v), (int, str))

    def test_hostile_load_and_cpu_text_is_dropped(self):
        _put(self.root, "proc/loadavg", "nan inf 1e9\n")
        _put(self.root, "sys/devices/system/cpu/online", "5-2\n")
        self.assertEqual(sysinfo.read("load", self.root), {})

    def test_battery_reads_only_known_types_and_bounded_percent(self):
        _put(self.root, "sys/class/power_supply/BAT0/type", "Battery\n")
        _put(self.root, "sys/class/power_supply/BAT0/capacity", "87\n")
        _put(self.root, "sys/class/power_supply/BAT0/status", "Discharging\n")
        _put(self.root, "sys/class/power_supply/AC/type", "Mains\n")
        _put(self.root, "sys/class/power_supply/AC/online", "1\n")
        _put(self.root, "sys/class/power_supply/odd/type", "Evil\x1b[2J\n")
        _put(self.root, "sys/class/power_supply/BAT1/type", "Battery\n")
        _put(self.root, "sys/class/power_supply/BAT1/capacity", "250\n")
        _put(self.root, "sys/class/power_supply/BAT1/status", "<script>\n")
        rows = sysinfo.read("battery", self.root)["supplies"]
        self.assertIn({"type": "Mains", "online": True}, rows)
        self.assertIn({"type": "Battery", "percent": 87, "status": "Discharging"}, rows)
        self.assertIn({"type": "Battery"}, rows)            # 250 % and an unknown status are dropped
        self.assertEqual(len(rows), 3)

    def test_no_power_supply_is_an_empty_list(self):
        self.assertEqual(sysinfo.read("battery", self.root), {"supplies": []})

    def test_unknown_topic_is_refused(self):
        for t in ("cpu", "", "../etc", 3):
            with self.assertRaises(sysinfo.SysinfoError):
                sysinfo.read(t, self.root)

    def test_the_final_pass_drops_decimals_and_bounds_strings(self):
        self.assertEqual(sysinfo._bound({"a": 1.5, "b": 2, "c": "x" * 10000, "d": [1.0, True]}),
                         {"b": 2, "c": "x" * sysinfo.MAX_STR, "d": [True]})

    def test_network_and_settings_without_paths_still_answer_with_safe_defaults(self):
        n = sysinfo.read("network", self.root)
        self.assertIsInstance(n, dict)
        s = sysinfo.read("settings", self.root)
        self.assertIsInstance(s, dict)


class TestServiceAndApps(unittest.TestCase):
    def test_the_spec_takes_only_the_fixed_topics(self):
        spec = servicespec.SPECS["system.facts"]
        self.assertEqual(spec.group, "system")
        for bad in ({}, {"topic": "cpu"}, {"topic": 1}, {"topic": "memory", "x": 1}):
            with self.assertRaises(Exception):
                spec.check(bad)
        self.assertEqual(spec.check({"topic": "battery"}), {"topic": "battery"})

    def test_the_three_views_are_built_apps_that_say_what_they_do_not_do(self):
        by = {e.title: e for e in ENTRIES}
        for title, name in (("Battery and Power", "battery-and-power"), ("Network and Wireless", "network-and-wireless"),
                            ("Device Settings", "device-settings")):
            e = by[title]
            self.assertEqual((e.scope, e.name, e.services), ("partial", name, ["system"]))
            self.assertRegex(e.note, r"(?i)\b(not|cannot|no)\b")


if __name__ == "__main__":
    unittest.main()
