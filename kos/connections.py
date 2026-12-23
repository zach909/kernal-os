"""What this computer is connected to, read by the OS on an app's behalf (``connections.list``), and the radio
switches (``connections.radio``). The Connections app (``kos connections``) shows it; an app never opens /proc or /sys.

What is read: the network ports and Wi-Fi cards (/sys/class/net), whether there is a way out to other networks
(/proc/net/route), the radio switches (/sys/class/rfkill), Bluetooth adapters (/sys/class/bluetooth), what is
plugged into USB (/sys/bus/usb), and how many connections are open right now (/proc/net/tcp).

What is NEVER returned: an IP or MAC address, a serial number, a Wi-Fi network's name, which program holds a
connection, a path. An open connection is a count per port, nothing about who is at the other end. A network port
named after its hardware address (``enx...``) is shown without the name.

What this cannot do, because KOS has no part for it yet: join a Wi-Fi network, ask a router for an address (DHCP),
pair a Bluetooth device. Nothing here opens a connection.

The only write is one fixed value ("0" or "1") to ``soft`` of a switch whose ``type`` is the kind the owner named,
and the switch is read back afterwards: a change that did not happen is an error, not a success.

``root`` (default ``/``) exists only so tests can point at fixture directories."""

from __future__ import annotations

import os
import re
from typing import Optional

KINDS = ("wifi", "bluetooth")
RFKILL_TYPES = {"wlan": "wifi", "bluetooth": "bluetooth"}
MAX_ITEMS = 64
MAX_NAME = 60
SMALL = 4096                        # a /sys attribute is one short line
TABLE = 1 << 20                     # /proc/net/tcp: about 6,900 connections; more than that is said, not hidden
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
_FROM_ADDRESS = re.compile(r"[0-9a-fA-F]{12}")
_HCI = re.compile(r"^hci[0-9]{1,3}$")
_HCI_LINK = re.compile(r"^hci[0-9]{1,3}:[0-9]{1,6}$")
_USB = re.compile(r"^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,6}$")
_RFKILL = re.compile(r"^rfkill[0-9]{1,4}$")
_SOCKET = re.compile(r"^([0-9A-F]{8}|[0-9A-F]{32}):([0-9A-F]{4})$")
_UINT = re.compile(r"^[0-9]{1,9}$")
_LEVEL = re.compile(r"^(-[0-9]{1,3})\.?$")
USB_CLASSES = {"01": "sound", "02": "network or serial", "03": "keyboard, mouse or other input", "06": "camera or phone",
               "07": "printer", "08": "storage", "0a": "network or serial", "0b": "card reader", "0e": "camera",
               "e0": "Bluetooth or other radio"}
ESTABLISHED, LISTENING = "01", "0A"


class ConnectionsError(Exception):
    pass


def _read(root: str, rel: str, limit: int = SMALL) -> Optional[str]:
    """The start of one kernel file under root, or None. A port that is switched off answers EINVAL: also None."""
    try:
        with open(os.path.join(root, rel), "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None


def _line(root: str, rel: str) -> str:
    return (_read(root, rel) or "").strip()


def _names(root: str, rel: str) -> list:
    try:
        return sorted(os.listdir(os.path.join(root, rel)))
    except OSError:
        return []


def _uint(s: str) -> Optional[int]:
    return int(s) if _UINT.match(s) else None


def _shown(name: str) -> str:
    """An interface name, unless the system built it from the card's hardware address."""
    return "" if _FROM_ADDRESS.search(name) else name


# ---- networks ------------------------------------------------------------------------------------

def _signals(root: str) -> dict:
    """interface -> signal in dBm (a whole number below 0), from /proc/net/wireless."""
    out = {}
    for line in (_read(root, "proc/net/wireless") or "").splitlines()[2:2 + MAX_ITEMS]:
        name, _, rest = line.partition(":")
        parts = rest.split()
        m = _LEVEL.match(parts[2]) if len(parts) > 2 else None
        if m:
            out[name.strip()] = int(m.group(1))
    return out


def _ways_out(root: str) -> set:
    """The interfaces that hold a default route: the way to other networks (IPv4 and IPv6)."""
    out = set()
    for line in (_read(root, "proc/net/route", TABLE) or "").splitlines()[1:]:
        f = line.split()
        if len(f) > 7 and f[1] == "00000000" and f[7] == "00000000":
            out.add(f[0])
    for line in (_read(root, "proc/net/ipv6_route", TABLE) or "").splitlines():
        f = line.split()
        if len(f) == 10 and f[0] == "0" * 32 and f[1] == "00" and f[4] != "0" * 32:
            out.add(f[9])                             # a next hop is named; the kernel's own "unreachable" row has none
    out.discard("lo")
    return out


def networks(root: str = "/") -> list:
    out, signals, ways = [], _signals(root), _ways_out(root)
    for n in _names(root, "sys/class/net"):
        if n == "lo" or not _NAME.match(n) or len(out) >= MAX_ITEMS:
            continue
        d = "sys/class/net/" + n
        here = os.path.join(root, d)
        if not os.path.isdir(here):
            continue                                  # bonding_masters is a file, not a port
        wifi = any(os.path.exists(os.path.join(here, x)) for x in ("wireless", "phy80211"))
        device = os.path.join(here, "device")
        if wifi:
            kind = "wifi"
        elif not os.path.exists(device):
            kind = "virtual"                          # made by software: a bridge, a tunnel, a container's port
        elif "/usb" in os.path.realpath(device):
            kind = "usb"
        else:
            kind = "wired"
        row: dict = {"name": _shown(n), "kind": kind, "connected": _line(root, d + "/carrier") == "1",
                     "way_out": n in ways}
        speed = _uint(_line(root, d + "/speed"))
        if speed and row["connected"]:
            row["mbit"] = speed
        if wifi and row["connected"] and n in signals:
            row["dbm"] = signals[n]
        out.append(row)
    return out


# ---- radios and Bluetooth --------------------------------------------------------------------------

def _switches(root: str) -> list:
    """[(directory, kind, soft-blocked, hard-blocked)] for the Wi-Fi and Bluetooth switches."""
    out = []
    for n in _names(root, "sys/class/rfkill"):
        d = "sys/class/rfkill/" + n
        kind = RFKILL_TYPES.get(_line(root, d + "/type")) if _RFKILL.match(n) else None
        if kind:
            out.append((d, kind, _line(root, d + "/soft") != "0", _line(root, d + "/hard") != "0"))
    return out


def radios(root: str = "/") -> list:
    """One row per kind that has a switch: on if any switch of that kind lets the radio send."""
    out = []
    for kind in KINDS:
        mine = [s for s in _switches(root) if s[1] == kind]
        if mine:
            out.append({"kind": kind, "on": any(not soft and not hard for _, _, soft, hard in mine),
                        "locked": all(hard for *_, hard in mine)})
    return out


def set_radio(kind: str, on: bool, root: str = "/") -> dict:
    """Switch every radio of one kind on or off, then read the switches back."""
    if kind not in KINDS or type(on) is not bool:
        raise ConnectionsError("a radio is wifi or bluetooth, on or off")
    label = {"wifi": "Wi-Fi", "bluetooth": "Bluetooth"}[kind]
    mine = [s for s in _switches(root) if s[1] == kind]
    if not mine:
        raise ConnectionsError(f"this computer has no {label} radio KOS can switch")
    if on and all(hard for *_, hard in mine):
        raise ConnectionsError(f"{label} is held off by a switch on the computer itself: only that switch can turn it on")
    for d, *_ in mine:
        try:
            with open(os.path.join(root, d, "soft"), "wb") as f:
                f.write(b"0" if on else b"1")
        except OSError:
            raise ConnectionsError(f"the kernel did not let KOS switch {label}") from None
    if any(soft == on for _, k, soft, _ in _switches(root) if k == kind):
        raise ConnectionsError(f"{label} did not change")
    return next(r for r in radios(root) if r["kind"] == kind)


def bluetooth(root: str = "/") -> dict:
    names = _names(root, "sys/class/bluetooth")
    return {"adapters": sum(1 for n in names if _HCI.match(n)), "connected": sum(1 for n in names if _HCI_LINK.match(n))}


# ---- USB -------------------------------------------------------------------------------------------

def usb(root: str = "/") -> list:
    """What is plugged in: the name the device gives itself (its own words: shown, never obeyed) and what it is
    for. Hubs are left out. The serial number is never read."""
    out = []
    base = "sys/bus/usb/devices"
    names = _names(root, base)
    for n in names:
        if not _USB.match(n) or len(out) >= MAX_ITEMS:
            continue
        d = base + "/" + n
        cls = _line(root, d + "/bDeviceClass").lower()
        if cls == "09":
            continue
        uses = [USB_CLASSES.get(cls)] + [USB_CLASSES.get(_line(root, f"{base}/{i}/bInterfaceClass").lower())
                                         for i in names if i.startswith(n + ":")]
        name = " ".join(x for x in (_line(root, d + "/manufacturer"), _line(root, d + "/product")) if x)
        out.append({"name": name[:MAX_NAME], "use": ", ".join(sorted({u for u in uses if u}))})
    return out


# ---- open connections ------------------------------------------------------------------------------

def _is_this_computer(addr: str) -> bool:
    """127.x.x.x or ::1, in the kernel's form (each 32-bit group in this processor's little-endian order)."""
    if len(addr) == 8:
        return addr.endswith("7F")
    return addr == "0" * 24 + "01000000" or (addr.startswith("0" * 16 + "FFFF0000") and addr.endswith("7F"))


def traffic(root: str = "/") -> dict:
    """How many TCP connections with other computers are open, by port, and which ports wait for one. Connections
    of this computer with itself are left out. UDP has no connections to count, so it is not here."""
    rows, cut = [], False
    for f in ("proc/net/tcp", "proc/net/tcp6"):
        text = _read(root, f, TABLE) or ""
        cut = cut or len(text) >= TABLE
        for line in text.splitlines()[1:]:
            p = line.split()
            local, far = (_SOCKET.match(p[1]), _SOCKET.match(p[2])) if len(p) > 3 else (None, None)
            if local and far:
                rows.append((local.group(1), int(local.group(2), 16), far.group(1), int(far.group(2), 16), p[3]))
    waiting = {port for _, port, _, _, state in rows if state == LISTENING}
    to: dict = {}
    came: dict = {}
    for _, port, far, far_port, state in rows:
        if state == ESTABLISHED and not _is_this_computer(far):
            side, key = (came, port) if port in waiting else (to, far_port)
            side[key] = side.get(key, 0) + 1
    outside = {port for addr, port, _, _, state in rows if state == LISTENING and not _is_this_computer(addr)}

    def table(counts):
        return [{"port": p, "count": n} for p, n in sorted(counts.items(), key=lambda x: (-x[1], x[0]))[:MAX_ITEMS]]
    return {"out": table(to), "in": table(came), "waiting": sorted(outside)[:MAX_ITEMS], "cut": cut}


def read(root: str = "/") -> dict:
    return {"networks": networks(root), "radios": radios(root), "bluetooth": bluetooth(root), "usb": usb(root),
            "traffic": traffic(root)}
