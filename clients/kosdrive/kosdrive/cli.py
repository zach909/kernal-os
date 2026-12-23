"""``python -m kosdrive pair HOST PORT`` once, then ``python -m kosdrive open HOST PORT FOLDER``."""

from __future__ import annotations

import argparse
import getpass
import platform
import sys
import threading
import webbrowser
from pathlib import Path

from . import __version__, keys, link
from .drive import Drive
from .web import DriveServer


def _platform() -> str:
    return {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")


def _port(text: str) -> int:
    if not (text.isascii() and text.isdigit() and 1 <= int(text) <= 65535):
        raise argparse.ArgumentTypeError("a port is a whole number from 1 to 65535")
    return int(text)


def pair(a) -> int:
    file = Path(a.keys)
    if file.exists():
        password = getpass.getpass("Password for this computer's key file: ")
        data = keys.load(file, password)
    else:
        print("This computer needs a key of its own. Choose a password for it (not your KOS password).")
        password = getpass.getpass("New password: ")
        if len(password) < 8:
            raise SystemExit("Use at least 8 characters.")
        if getpass.getpass("Again: ") != password:
            raise SystemExit("The two passwords differ.")
        data = keys.new()
    name = link.clean(a.name or platform.node(), 40).strip() or "computer"
    offer = link.start_pairing(link.connect(a.host, a.port), bytes.fromhex(data["seed"]), name, _platform())
    print(f"\nThe other computer calls itself '{offer.name}'. Code: {offer.code}\n")
    same = input("Does the KOS computer show exactly this code? Type yes or no: ").strip().lower() == "yes"
    if same:
        print("Now answer on the KOS computer ...")
    if not link.finish_pairing(offer, same):
        print("Not linked." if same else "Not linked: different codes mean someone is in between.")
        return 1
    data["peers"][link.device_id(offer.public)] = {"name": offer.name, "public": offer.public.hex()}
    keys.save(file, password, data)
    print(f"Linked with '{offer.name}'.")
    return 0


def _peer(data: dict, want: str) -> dict:
    hits = [p for pid, p in data["peers"].items() if not want or p["name"] == want or pid.startswith(want)]
    if len(hits) != 1:
        names = ", ".join(f"{p['name']} ({pid[:8]})" for pid, p in data["peers"].items())
        raise SystemExit(f"Which KOS computer? Say it with --computer: {names}" if names else "Not linked yet: run 'pair' first.")
    return hits[0]


def open_drive(a) -> int:
    data = keys.load(Path(a.keys), getpass.getpass("Password for this computer's key file: "))
    peer = _peer(data, a.computer)
    channel, _public, _code = link.handshake(link.connect(a.host, a.port), bytes.fromhex(data["seed"]),
                                             bytes.fromhex(peer["public"]))
    client = link.Client(channel)
    try:
        drive = Drive(client, a.folder, read_only=a.read_only)
        print(f"Connected to '{peer['name']}'. It is asking its owner for the password ...", flush=True)
        drive.stat("")
        server = DriveServer(drive, a.local_port)
        print(f"\nThe drive is open at:\n  {server.url}\n\n"
              "Open it in a browser to see its pages, or give the same address to your file manager\n"
              "(Connect to Server, or Map network drive) to use it as a drive. Only this computer can open it.\n"
              "Press Ctrl-C to close it.", flush=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        if not a.no_browser:
            webbrowser.open(server.url)
        try:
            server.ended.wait()
            print("The connection to the KOS computer ended. The drive is closed.")
            return 1
        except KeyboardInterrupt:
            print("\nClosed.")
            return 0
        finally:
            server.shutdown()
            server.server_close()
    finally:
        client.close()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="kosdrive", description="Use a folder on a KOS computer as a drive on this one.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--keys", default=str(keys.default_file()), help="this computer's key file")
    sub = p.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("pair", help="link this computer with a KOS computer (once, with both screens in view)")
    q.add_argument("host")
    q.add_argument("port", type=_port)
    q.add_argument("--name", default="", help="what the KOS computer should call this one")
    q.set_defaults(run=pair)
    q = sub.add_parser("open", help="open a shared folder as a drive")
    q.add_argument("host")
    q.add_argument("port", type=_port)
    q.add_argument("folder", help="the name the folder was shared under")
    q.add_argument("--computer", default="", help="which linked KOS computer, if there are several")
    q.add_argument("--read-only", action="store_true")
    q.add_argument("--local-port", type=_port, default=0, help="port on this computer (default: any free one)")
    q.add_argument("--no-browser", action="store_true")
    q.set_defaults(run=open_drive)
    a = p.parse_args(argv)
    try:
        return a.run(a)
    except (link.LinkDead, link.Refused, keys.KeyFileError) as e:
        print(f"kosdrive: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 1
