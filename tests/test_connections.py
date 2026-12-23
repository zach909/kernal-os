"""Connections: kos/connections.py reads fixed kernel files under a root, never gives out an address or a name built
from one, and switches a radio only when the switch really changed; the services ask the password before either; the
app (kos/office/pack_system.py) is driven by keys through the real service door."""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import connections, crypto  # noqa: E402
from kos.auth import AuditLog  # noqa: E402
from kos.kapp import pack  # noqa: E402
from kos.protocol import ProtocolError, validate_app_message  # noqa: E402
from test_system_apps import PW, Os  # noqa: E402

HEAD = "  sl  local_address rem_address   st tx_queue\n"
MAC_NAME = "enx00e04c680012"


class Machine:
    """A made-up computer: a cable, a Wi-Fi card, a USB network adapter, a bridge, radios, USB, connections."""

    def __init__(self, root):
        self.root = str(root)
        self.port("eth0", "devices/pci0/net/eth0", carrier="1", speed="1000")
        self.port("wlan0", "devices/pci1/net/wlan0", carrier="1", speed="-1", wifi=True)
        self.port(MAC_NAME, "devices/pci2/usb1/1-3/net/x", carrier="0")
        self.port("br0", None, carrier="0")
        self.port("lo", None, carrier="1")
        self.put("sys/class/net/bonding_masters", "")
        self.put("proc/net/wireless", "Inter-| sta-|\n face | tus |\n wlan0: 0000   54.  -56.  -256  0 0\n")
        self.put("proc/net/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
                                   "eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
                                   "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
        self.radio(0, "wlan"), self.radio(1, "bluetooth"), self.radio(2, "wwan")
        for n in ("hci0", "hci0:12"):
            self.put(f"sys/class/bluetooth/{n}/type", "x")
        self.usb("usb1", "09", "xHCI Host Controller"), self.usb("1-1", "09", "Hub")
        self.usb("1-2", "00", "Fast\x1b[2J Stick", "08", serial="SECRETSERIAL")
        self.put("proc/net/tcp", HEAD + "".join(f"   {i}: {l} {r} {st} 0\n" for i, (l, r, st) in enumerate([
            ("0100007F:0277", "00000000:0000", "0A"), ("00000000:0016", "00000000:0000", "0A"),
            ("0501A8C0:C001", "2200A05D:01BB", "01"), ("0501A8C0:C002", "2200A05D:01BB", "01"),
            ("0501A8C0:0016", "0901A8C0:D431", "01"), ("0100007F:C003", "0100007F:0277", "01"),
            ("0501A8C0:C004", "2200A05D:01BB", "06")])))

    def put(self, rel, text):
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def port(self, name, device, carrier, speed="", wifi=False):
        d = f"sys/class/net/{name}"
        self.put(d + "/carrier", carrier + "\n"), self.put(d + "/speed", speed + "\n")
        self.put(d + "/address", "00:e0:4c:68:00:12\n")
        if device:
            os.makedirs(os.path.join(self.root, "sys", device), exist_ok=True)
            os.symlink(os.path.join(self.root, "sys", device), os.path.join(self.root, d, "device"))
        if wifi:
            os.makedirs(os.path.join(self.root, d, "wireless"))

    def radio(self, n, kind, soft="0", hard="0"):
        for k, v in (("type", kind), ("soft", soft), ("hard", hard)):
            self.put(f"sys/class/rfkill/rfkill{n}/{k}", v + "\n")

    def usb(self, name, cls, product, interface="", serial=""):
        d = "sys/bus/usb/devices/" + name
        self.put(d + "/bDeviceClass", cls + "\n"), self.put(d + "/product", product + "\n")
        self.put(d + "/serial", serial + "\n")
        if interface:
            self.put(d + ":1.0/bInterfaceClass", interface + "\n")

    def soft(self, n):
        return Path(self.root, f"sys/class/rfkill/rfkill{n}/soft").read_text().strip()


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pc = Machine(tmp.name)
        self.root = tmp.name


class TestReading(Base):
    def test_networks_say_what_they_are_and_which_one_leads_out(self):
        rows = {(r["name"], r["kind"]): r for r in connections.networks(self.root)}
        self.assertEqual(set(rows), {("eth0", "wired"), ("wlan0", "wifi"), ("", "usb"), ("br0", "virtual")})
        self.assertEqual(rows["eth0", "wired"], {"name": "eth0", "kind": "wired", "connected": True, "way_out": True, "mbit": 1000})
        self.assertEqual(rows["wlan0", "wifi"], {"name": "wlan0", "kind": "wifi", "connected": True, "way_out": False, "dbm": -56})
        self.assertFalse(rows["", "usb"]["connected"])

    def test_an_ipv6_way_out_counts_and_the_kernels_unreachable_row_does_not(self):
        zero = "0" * 32
        gw = "fe80" + "0" * 27 + "1"
        self.pc.put("proc/net/route", "Iface\n")
        row = "{0} 00 {0} 00 {1} 00000400 00000001 00000000 00000003 {2}\n"
        self.pc.put("proc/net/ipv6_route", row.format(zero, zero, "lo") + row.format(zero, zero, "eth0"))
        self.assertFalse(any(r["way_out"] for r in connections.networks(self.root)))
        self.pc.put("proc/net/ipv6_route", row.format(zero, gw, "wlan0"))
        self.assertEqual([r["name"] for r in connections.networks(self.root) if r["way_out"]], ["wlan0"])

    def test_no_address_serial_number_or_name_made_from_an_address_gets_out(self):
        text = json.dumps(connections.read(self.root))
        for secret in ("00e04c680012", "00:e0", "0101A8C0", "2200A05D", "0901A8C0", "SECRETSERIAL", "192.168", self.root):
            self.assertNotIn(secret, text)

    def test_connections_are_counted_by_port_and_this_computer_with_itself_is_not(self):
        t = connections.traffic(self.root)
        self.assertEqual(t["out"], [{"port": 443, "count": 2}])          # the closing one (06) is not open
        self.assertEqual(t["in"], [{"port": 22, "count": 1}])
        self.assertEqual(t["waiting"], [22])                              # 631 listens only to this computer
        self.assertFalse(t["cut"])

    def test_ipv6_and_ipv4_written_as_ipv6_are_told_apart_from_this_computer(self):
        self.assertTrue(connections._is_this_computer("0" * 24 + "01000000"))
        self.assertTrue(connections._is_this_computer("0" * 16 + "FFFF0000" + "0100007F"))
        self.assertFalse(connections._is_this_computer("0" * 32))
        self.assertFalse(connections._is_this_computer("0" * 16 + "FFFF0000" + "2200A05D"))

    def test_the_live_kernel_agrees_about_a_real_connection(self):
        """Not a fixture: a listener on every address shows up as waiting, one on 127.0.0.1 does not."""
        with socket.socket() as wide, socket.socket() as own:
            wide.bind(("0.0.0.0", 0)), wide.listen(1), own.bind(("127.0.0.1", 0)), own.listen(1)
            with mock.patch.object(connections, "MAX_ITEMS", 70000):
                waiting = connections.traffic("/")["waiting"]
            self.assertIn(wide.getsockname()[1], waiting)
            self.assertNotIn(own.getsockname()[1], waiting)

    def test_usb_shows_devices_not_hubs(self):
        self.assertEqual(connections.usb(self.root), [{"name": "Fast\x1b[2J Stick", "use": "storage"}])

    def test_a_computer_with_none_of_it_gives_empty_lists(self):
        with tempfile.TemporaryDirectory() as empty:
            self.assertEqual(connections.read(empty), {
                "networks": [], "radios": [], "bluetooth": {"adapters": 0, "connected": 0}, "usb": [],
                "traffic": {"out": [], "in": [], "waiting": [], "cut": False}})

    def test_junk_in_the_kernel_files_is_dropped_not_shown(self):
        self.pc.put("proc/net/tcp", HEAD + "x\n0: zz:1 yy:2 01\n0: 0501A8C0:C001 2200A05D:01BB\n")
        self.pc.put("proc/net/wireless", "a\nb\n wlan0: 0 1 nan x\n")
        self.pc.put("proc/net/route", "h\nshort\n")
        self.pc.put("sys/class/net/eth0/speed", "1e9")
        r = connections.read(self.root)
        self.assertEqual(r["traffic"]["out"], [])
        for n in r["networks"]:
            self.assertFalse({"dbm", "mbit"} & set(n))

    def test_a_table_too_long_to_read_says_so(self):
        with mock.patch.object(connections, "TABLE", 100):
            self.assertTrue(connections.traffic(self.root)["cut"])


class TestRadios(Base):
    def test_only_wifi_and_bluetooth_have_a_switch_here(self):
        self.assertEqual(connections.radios(self.root), [{"kind": "wifi", "on": True, "locked": False},
                                                         {"kind": "bluetooth", "on": True, "locked": False}])

    def test_off_then_on_touches_only_that_kind(self):
        self.assertFalse(connections.set_radio("bluetooth", False, self.root)["on"])
        self.assertEqual([self.pc.soft(n) for n in range(3)], ["0", "1", "0"])
        self.assertTrue(connections.set_radio("bluetooth", True, self.root)["on"])
        self.assertEqual([self.pc.soft(n) for n in range(3)], ["0", "0", "0"])

    def test_a_switch_on_the_case_cannot_be_overruled(self):
        self.pc.radio(0, "wlan", hard="1")
        self.assertEqual(connections.radios(self.root)[0], {"kind": "wifi", "on": False, "locked": True})
        with self.assertRaisesRegex(connections.ConnectionsError, "switch on the computer"):
            connections.set_radio("wifi", True, self.root)

    def test_a_change_that_did_not_happen_is_an_error(self):
        real = connections._switches(self.root)
        with mock.patch.object(connections, "_switches", return_value=real):      # the kernel keeps saying "on"
            with self.assertRaisesRegex(connections.ConnectionsError, "did not change"):
                connections.set_radio("wifi", False, self.root)

    def test_unknown_kinds_and_missing_radios_are_refused(self):
        for bad in (("wwan", True), ("../../x", True), ("wifi", 1), (None, False)):
            with self.assertRaises(connections.ConnectionsError):
                connections.set_radio(*bad, self.root)
        with tempfile.TemporaryDirectory() as empty, self.assertRaisesRegex(connections.ConnectionsError, "no Wi-Fi"):
            connections.set_radio("wifi", False, empty)


class AppBase(Os):
    """The app through the real service door, with the made-up computer in place of this one."""

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pc = Machine(tmp.name)
        read, set_radio = connections.read, connections.set_radio
        for name, fn in (("read", lambda: read(tmp.name)), ("set_radio", lambda k, on: set_radio(k, on, tmp.name))):
            p = mock.patch.object(connections, name, fn)
            p.start(), self.addCleanup(p.stop)

    def last(self, h):
        return "\n".join(h.frames[-1][1])


class TestTheApp(AppBase):
    def test_one_password_shows_everything(self):
        h = self.drive("connections", ["r"], height=50)
        self.assertEqual(len(self.prompter.asked), 1)
        for want in ("Cable             eth0            connected     1000 Mbit/s, way to other networks", "signal -56 dBm",
                     "Bluetooth devices connected: 1", "Stick  (storage)", "2 to other computers  (port 443, web)",
                     "1 from other computers  (port 22, remote terminal (SSH))", "devices.pair"):
            self.assertIn(want, self.last(h))
        self.assertNotIn("\x1b", h.text)
        self.assertNotIn("PROBLEM", h.text)

    def test_a_wrong_password_shows_nothing_and_switches_nothing(self):
        h = self.drive("connections", ["r"], answers=["no"] * 3)
        self.assertIn("refused", h.frames[-1][2])
        self.assertNotIn("eth0", h.text)
        h = self.drive("connections", ["r", "w"], answers=[PW] + ["no"] * 3)
        self.assertIn("Refused", self.last(h))
        self.assertEqual(self.pc.soft(0), "0")

    def test_w_and_b_switch_the_radios_and_the_log_says_so(self):
        h = self.drive("connections", ["r", "w"], height=50)
        self.assertEqual(self.pc.soft(0), "1")
        self.assertRegex(self.last(h), r"Wi-Fi +off")
        self.assertIn("Wi-Fi is off", h.frames[-1][2])
        self.assertIn("switch a radio 'Wi-Fi off'", self.prompter.asked[-1])
        h = self.drive("connections", ["r", "w", "b"], height=50)
        self.assertEqual((self.pc.soft(0), self.pc.soft(1)), ("0", "1"))
        self.assertIn(("connections.radio", "Bluetooth off", "granted"),
                      [(e["action"], e["target"], e["outcome"]) for e in AuditLog(self.paths).tail(9)])

    def test_nothing_is_switched_before_the_first_read(self):
        h = self.drive("connections", ["w"])
        self.assertIn("Press r first", self.last(h))
        self.assertEqual(self.prompter.asked, [])

    def test_without_the_permission_the_os_says_no(self):
        h = self.drive("connections", ["r"], groups=["link"])
        self.assertIn("service:connections", h.frames[-1][2])

    def test_hostile_calls_never_reach_the_handler(self):
        for args in ({}, {"kind": "wwan", "on": True}, {"kind": "wifi", "on": "yes"}, {"kind": "wifi", "on": True, "path": "/x"}):
            with self.assertRaises(ProtocolError):
                validate_app_message({"cmd": "service", "id": 1, "name": "connections.radio", "args": args}, "tui")

    def test_it_packs_through_the_proof_gate(self):
        m = pack(ROOT / "apps" / "connections", self.root / "connections.kapp")
        self.assertEqual(sorted(p for p in m.permissions if p != "storage"), ["service:connections", "service:link"])


@unittest.skipUnless(crypto.available(), "the encryption library is not installed")
class TestLinkedDevices(AppBase):
    def setUp(self):
        super().setUp()
        from kos import linkdev
        self.store = linkdev.LinkStore(self.paths)
        pub = bytes(range(32))
        with self.authority(PW).authorize("link.list") as g:
            self.key = g.key("link-store")
            self.store.add(self.key, linkdev.Peer(linkdev.device_id(pub), "blue phone", "android", pub.hex(), "all", 1_700_000_000))
        h = self.drive("connections", ["r"], height=60)
        at = next(i for i, l in enumerate(h.frames[-1][1]) if "blue phone" in l)
        first = next(i for i, l in enumerate(h.frames[-1][1]) if "NETWORKS" in l)
        self.to_phone = ["r"] + ["down"] * (at - first)

    def scopes(self):
        return [p.scope for p in self.store.peers(self.key)]

    def test_pause_and_resume(self):
        h = self.drive("connections", self.to_phone + ["z"], height=60)
        self.assertEqual(self.scopes(), ["paused"])
        self.assertIn("(android)  paused", self.last(h))
        h = self.drive("connections", self.to_phone + ["z"], height=60)
        self.assertEqual(self.scopes(), ["all"])
        self.assertIn("(android)  may ask", self.last(h))

    def test_unlink_asks_first(self):
        self.drive("connections", self.to_phone + ["k", "n"])
        self.assertEqual(self.scopes(), ["all"])
        self.drive("connections", self.to_phone + ["k", "y"], answers=[PW] + ["no"] * 3)
        self.assertEqual(self.scopes(), ["all"])
        h = self.drive("connections", self.to_phone + ["k", "y"])
        self.assertEqual(self.scopes(), [])
        self.assertIn("blue phone is unlinked", self.last(h))

    def test_an_edited_link_list_is_a_problem_line_and_shows_no_device(self):
        self.store.file.write_text(self.store.file.read_text().replace("blue phone", "evil phone"))
        h = self.drive("connections", ["r"], height=60)
        self.assertIn("PROBLEM: the link list does not match its seal", self.last(h))
        self.assertNotIn("evil phone", h.text)
        self.assertIn("eth0", self.last(h))


if __name__ == "__main__":
    unittest.main()
