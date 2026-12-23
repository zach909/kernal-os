"""kosdrive: a folder on a KOS computer used as a drive on another one (clients/kosdrive, kos/syncer.py).

The KOS side here is the real one (LinkHost, the password, the audit log, the sync handlers) and the other side is
the real client, over a real socket; HTTP goes to the real server on 127.0.0.1. No browser is started: what a
browser does with the policy these tests check was looked at by hand (clients/kosdrive/README.md)."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for extra in (ROOT, ROOT / "tests", ROOT / "clients" / "kosdrive"):
    sys.path.insert(0, str(extra))

from kos import linkdev, syncer  # noqa: E402
from kosdrive import cli, keys, link, web  # noqa: E402
from kosdrive.drive import Drive  # noqa: E402
from test_linkdev import Device  # noqa: E402

PW = "drive owner password"
SEED = bytes(range(32))


class Base(unittest.TestCase):
    """A KOS computer sharing one folder as 'drive', and a laptop already linked with it."""

    answers = (PW, PW)               # one password to look, one to change files

    def setUp(self):
        self.kos = Device(self, "kosbox", PW)
        self.kos.make_identity()
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        me = linkdev.Identity(SEED, "laptop", "linux")
        linkdev.LinkStore(self.kos.paths).add(self.kos.key(), linkdev.Peer(
            me.device_id, "laptop", "linux", me.public.hex(), "all", 1_700_000_000))
        self.store_key = self.kos.key()

    def folder(self, name):
        if name != "drive":
            raise syncer.SyncError(f"no shared folder called {name!r}")
        return self.root

    def connect(self, folder="drive", read_only=False, seed=SEED, answers=None):
        ours, theirs = socket.socketpair()
        self.authority = self.kos.authority(*(self.answers if answers is None else answers))

        def serve():
            try:
                linkdev.serve_socket(self.kos.paths, self.authority, self.kos.identity, theirs,
                                     syncer.make_handlers(self.folder), self.store_key)
            except linkdev.LinkError:
                pass
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        channel, _pub, _code = link.handshake(ours, seed, self.kos.identity.public)
        client = link.Client(channel)
        self.addCleanup(thread.join, 10)
        self.addCleanup(client.close)
        return Drive(client, folder, read_only)


class TestDrive(Base):
    def test_look_save_change_rename_and_delete_with_one_password_each_for_looking_and_changing(self):
        d = self.connect()
        (self.root / "a.txt").write_bytes(b"one")
        self.assertEqual([(i.name, i.is_dir, i.size) for i in d.list("")], [("a.txt", False, 3)])
        d.mkdir("New folder")
        d.rename("New folder", "pics")
        big = os.urandom(500_000)                                       # more than two chunks
        self.assertTrue(d.write("pics/b.bin", big))
        self.assertEqual((self.root / "pics" / "b.bin").read_bytes(), big)
        self.assertEqual(b"".join(d.read("pics/b.bin", 190_000, 200_000)), big[190_000:390_000])
        self.assertFalse(d.write("a.txt", b"two"))
        self.assertTrue(d.write("empty", b""))
        self.assertEqual((self.root / "empty").read_bytes(), b"")
        old = self.root / ".kos-trash" / hashlib.sha256(b"one").hexdigest()
        self.assertEqual(old.read_bytes(), b"one")                      # the old version is kept
        d.remove("pics")
        self.assertFalse((self.root / "pics").exists())
        self.assertEqual((self.root / ".kos-trash" / hashlib.sha256(big).hexdigest()).read_bytes(), big)
        self.assertNotIn(".kos-trash", [i.name for i in d.list("")])
        self.assertEqual(len(self.authority.prompter.asked), 2, self.authority.prompter.asked)

    def test_a_listing_in_pages_is_whole(self):
        for i in range(1203):
            (self.root / f"f{i:05d}").touch()
        self.assertEqual([i.name for i in self.connect().list("")], [f"f{i:05d}" for i in range(1203)])

    def test_paths_out_of_the_folder_symlinks_and_other_folders_are_refused(self):
        secret = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, secret, True)
        (secret / "key").write_text("secret")
        (self.root / "way-out").symlink_to(secret)
        (self.root / "ok").write_text("x")
        d = self.connect(answers=(PW, PW, PW))                          # another folder is another question
        self.assertEqual([i.name for i in d.list("")], ["ok"])
        for path in ("../x", "/etc", "way-out", "way-out/key", ".kos-trash", "a//b", "C:x", "a\\b"):
            for act in (d.stat, d.list, lambda p: list(d.read(p, 0, 6)), d.mkdir, d.remove,
                        lambda p: d.write(p, b"x"), lambda p: d.rename("ok", p), lambda p: d.rename(p, "y")):
                with self.assertRaises(link.Refused, msg=path):
                    act(path)
        self.assertEqual((secret / "key").read_text(), "secret")
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["ok", "way-out"])
        with self.assertRaises(link.Refused):
            Drive(d.client, "other").list("")

    def test_rename_never_replaces_and_a_full_folder_is_not_removed(self):
        (self.root / "a").write_text("a")
        (self.root / "b").write_text("b")
        (self.root / "dir").mkdir()
        (self.root / "dir" / "link").symlink_to("/etc")
        d = self.connect()
        for a, b in (("a", "b"), ("dir", "dir/in"), ("gone", "x"), ("a", "no/where")):
            with self.assertRaises(link.Refused):
                d.rename(a, b)
        with self.assertRaises(link.Refused):                          # holds a symlink the listing does not show
            d.remove("dir")
        self.assertEqual(((self.root / "a").read_text(), (self.root / "b").read_text()), ("a", "b"))
        self.assertTrue((self.root / "dir" / "link").is_symlink())

    def test_the_owner_saying_no_shows_nothing_and_changes_nothing(self):
        (self.root / "a").write_text("a")
        with self.assertRaises(link.Refused) as e:
            self.connect(answers=(None,)).list("")
        self.assertIn("said no", str(e.exception))
        d = self.connect(answers=(PW, None))
        self.assertEqual(len(d.list("")), 1)
        with self.assertRaises(link.Refused):
            d.write("a", b"changed")
        self.assertEqual((self.root / "a").read_text(), "a")

    def test_a_computer_that_is_not_linked_gets_nothing_and_asks_the_owner_nothing(self):
        with self.assertRaises(link.LinkDead):
            self.connect(seed=bytes(32))
        self.assertEqual(self.authority.prompter.asked, [])

    def test_a_different_kos_computer_is_refused(self):
        a, b = socket.socketpair()
        fake = linkdev.Identity(os.urandom(32), "fake", "kos")

        def serve():
            try:
                linkdev.handshake(b, fake, False)
            except linkdev.LinkError:
                pass
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        with self.assertRaises(link.LinkDead) as e:
            link.handshake(a, SEED, self.kos.identity.public)
        self.assertIn("not the KOS computer", str(e.exception))
        t.join(10)

    def test_a_file_changed_while_it_is_being_saved_is_not_overwritten(self):
        d = self.connect()
        (self.root / "a").write_text("old")
        apply = d._apply

        def race(op, path, **args):
            if op == "end":
                (self.root / "a").write_text("someone else")
            return apply(op, path, **args)
        with mock.patch.object(d, "_apply", race), self.assertRaises(link.Refused):
            d.write("a", b"mine")
        self.assertEqual((self.root / "a").read_text(), "someone else")

    def test_hostile_names_from_the_other_side_are_refused(self):
        class Liar:
            dead = False

            def call(self, *_a):
                return {"items": [{"name": self.name, "dir": False, "n": 1, "m": 1}], "next": ""}
        liar = Liar()
        for liar.name in ("../x", "a/b", "..", "a\nb", "a\\b", "\udcff", 5):
            with self.assertRaises(link.Refused):
                Drive(liar, "drive").list("")


class TestWeb(Base):
    def open(self, **kw):
        self.drive = self.connect(**kw)
        self.server = web.DriveServer(self.drive)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, method, path, body=None, raw=False, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=20)
        self.addCleanup(c.close)
        c.request(method, path if raw else f"/{self.server.token}/{path}", body,
                  {k.replace("_", "-"): v for k, v in headers.items()})
        r = c.getresponse()
        return r.status, r.headers, r.read()

    def test_an_html_file_put_in_the_folder_is_shown_in_a_frame_that_only_this_server_fills(self):
        self.open()
        (self.root / "demo").mkdir()
        (self.root / "demo" / "index.html").write_text("<h1>hello</h1>")
        for path in ("demo/", "demo/index.html"):
            for headers in ({"Sec_Fetch_Dest": "document"}, {"Accept": "text/html,*/*"}):
                code, h, body = self.ask("GET", path, **headers)
                self.assertEqual(code, 200)
                self.assertIn(b'<iframe src="index.html?kos-page"', body)
                self.assertIn(f"frame-src {self.server.url};", h["Content-Security-Policy"])
        code, h, body = self.ask("GET", "demo/index.html?kos-page", Sec_Fetch_Dest="iframe")
        self.assertEqual((code, body, h["Content-Type"]), (200, b"<h1>hello</h1>", "text/html; charset=utf-8"))
        rules = dict(r.strip().partition(" ")[::2] for r in h["Content-Security-Policy"].split(";"))
        self.assertEqual(rules["default-src"], "'none'")
        self.assertEqual(rules["connect-src"], f"{self.server.url}demo/ data: blob:")   # its own folder, no network
        self.assertNotIn("allow-same-origin", rules["sandbox"])
        self.assertNotIn("allow-top-navigation", rules["sandbox"])
        self.assertEqual(self.ask("GET", "demo/index.html?kos-page", Sec_Fetch_Dest="document")[0], 302)

    def test_only_the_secret_address_on_this_computer_opens_it(self):
        self.open()
        (self.root / "a").write_text("a")
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertEqual(self.ask("GET", "a")[0], 200)
        self.assertEqual(self.ask("GET", "/a", raw=True)[0], 404)
        self.assertEqual(self.ask("GET", "/" + "x" * 32 + "/a", raw=True)[0], 404)
        self.assertEqual(self.ask("GET", "a", Host="evil.example")[0], 403)
        for path in ("../a", "%2e%2e/a", "x/%2e%2e/a", "a%00", "%ff"):
            self.assertIn(self.ask("GET", path)[0], (404, 409), path)

    def test_a_page_cannot_change_the_drive(self):
        self.open()
        (self.root / "a").write_text("a")
        for method in ("PUT", "DELETE", "MKCOL", "MOVE", "COPY", "PROPFIND", "LOCK", "POST"):
            for h in ({"Origin": "null"}, {"Origin": "https://evil.example"}, {"Sec_Fetch_Site": "cross-site"}):
                self.assertIn(self.ask(method, "a", Destination=self.server.url + "b", **h)[0], (403, 501), method)
        self.assertEqual([p.name for p in self.root.iterdir()], ["a"])
        self.assertEqual(self.ask("GET", "a", Origin="null")[1]["Access-Control-Allow-Origin"], "null")
        self.assertIsNone(self.ask("GET", "a", Origin="https://evil.example")[1]["Access-Control-Allow-Origin"])

    def test_names_are_text_in_the_listing(self):
        self.open()
        name = "<img src=x onerror=alert(1)>&\".txt"
        (self.root / name).write_text("x")
        _c, h, body = self.ask("GET", "", Sec_Fetch_Dest="document")
        self.assertNotIn(b"<img", body)
        self.assertIn(b"&lt;img", body)
        self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        ET.fromstring(self.ask("PROPFIND", "", Depth="1")[2])

    def test_a_line_break_cannot_add_a_header(self):
        self.open()
        for path in ("a%0d%0aX-Evil:%201", "a%0d%0aX-Evil:%201/", "%0d%0aX-Evil:%201/b.html"):
            for method in ("GET", "PROPFIND", "HEAD"):
                self.assertIsNone(self.ask(method, path, Depth="0", Accept="text/html")[1]["X-Evil"], path)
        with mock.patch.object(web, "content_type", lambda _n: "text/plain\r\nX-Evil: 1"):     # a caller that forgot
            (self.root / "a").write_text("a")
            code, h, _body = self.ask("GET", "a")
        self.assertEqual((code, h["X-Evil"], h["Content-Type"]), (200, None, "text/plainX-Evil: 1"))

    def test_ranges(self):
        self.open()
        (self.root / "v").write_bytes(bytes(range(100)))
        for want, code, data in (("bytes=10-19", 206, bytes(range(10, 20))), ("bytes=90-", 206, bytes(range(90, 100))),
                                 ("bytes=-5", 206, bytes(range(95, 100))), ("bytes=100-", 416, b""),
                                 ("bytes=90-500", 206, bytes(range(90, 100))), ("junk", 200, bytes(range(100)))):
            c, h, body = self.ask("GET", "v", Range=want)
            self.assertEqual((c, body), (code, data), want)
        self.assertEqual(self.ask("HEAD", "v")[1]["Content-Length"], "100")

    def test_a_file_manager_can_use_it_as_a_drive(self):
        self.open()
        self.assertIn("2", self.ask("OPTIONS", "")[1]["DAV"])
        self.assertEqual(self.ask("MKCOL", "New%20folder")[0], 201)
        self.assertEqual(self.ask("MKCOL", "New%20folder")[0], 405)
        self.assertEqual(self.ask("MOVE", "New%20folder", Destination=self.server.url + "docs")[0], 201)
        self.assertEqual(self.ask("LOCK", "docs/a.txt", b"<x/>")[0], 200)
        self.assertEqual(self.ask("PUT", "docs/a.txt", b"hello")[0], 201)
        self.assertEqual(self.ask("PUT", "docs/a.txt", iter([b"hel", b"lo 2"]))[0], 204)
        self.assertEqual((self.root / "docs" / "a.txt").read_bytes(), b"hello 2")
        code, _h, body = self.ask("PROPFIND", "docs", b"<propfind/>", Depth="1")
        self.assertEqual(code, 207)
        hrefs = [e.text for e in ET.fromstring(body).iter("{DAV:}href")]
        self.assertEqual(hrefs, [f"/{self.server.token}/docs/", f"/{self.server.token}/docs/a.txt"])
        self.assertEqual(self.ask("COPY", "docs/a.txt", Destination=self.server.url + "b.txt")[0], 201)
        self.assertEqual(self.ask("MOVE", "b.txt", Destination=self.server.url + "docs/a.txt", Overwrite="F")[0], 412)
        self.assertEqual(self.ask("MOVE", "b.txt", Destination="https://evil.example/x")[0], 502)
        self.assertEqual(self.ask("DELETE", "docs")[0], 204)
        self.assertEqual(self.ask("PROPFIND", "docs", Depth="0")[0], 404)
        self.assertEqual(self.ask("DELETE", "")[0], 403)
        self.assertEqual((self.root / "b.txt").read_bytes(), b"hello 2")

    def test_read_only_and_too_large(self):
        self.open(read_only=True)
        (self.root / "a").write_text("a")
        self.assertEqual(self.ask("PUT", "a", b"b")[0], 409)
        self.assertEqual(self.ask("DELETE", "a")[0], 409)
        with mock.patch.object(web, "MAX_WRITE", 3):
            self.assertEqual(self.ask("PUT", "a", b"four")[0], 413)
        self.assertEqual((self.root / "a").read_text(), "a")

    def test_when_the_link_ends_the_drive_says_so_and_a_cut_file_is_not_passed_off_as_whole(self):
        self.open()
        (self.root / "big").write_bytes(bytes(600_000))
        read, server = self.drive.read, self.server

        def cut(path, start, length):
            it = read(path, start, length)
            yield next(it)
            server.drive.client.channel.sock.shutdown(socket.SHUT_RDWR)
            yield from it
        with mock.patch.object(self.drive, "read", cut), self.assertRaises(http.client.IncompleteRead):
            self.ask("GET", "big")
        self.assertTrue(server.ended.wait(5))
        self.assertEqual(self.ask("GET", "big")[0], 502)


class TestKeysAndPairing(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.file = self.dir / "sub" / "keys.bin"
        patch = mock.patch.object(keys, "COST", 1 << 10)
        patch.start()
        self.addCleanup(patch.stop)

    def test_the_key_file_is_sealed_and_every_failure_is_one_error(self):
        data = keys.new()
        keys.save(self.file, "right password", data)
        self.assertEqual(keys.load(self.file, "right password"), data)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        raw = self.file.read_bytes()
        self.assertNotIn(data["seed"].encode(), raw)
        said = set()
        for blob, pw in ((raw, "wrong"), (raw[:-1] + bytes([raw[-1] ^ 1]), "right password"), (raw[:20], "right password"),
                         (b"", "right password")):
            self.file.write_bytes(blob)
            with self.assertRaises(keys.KeyFileError) as e:
                keys.load(self.file, pw)
            said.add(str(e.exception))
        self.assertEqual(len(said), 1)

    def pair(self, answer):
        kos = Device(self, "kosbox", PW)
        kos.make_identity()
        srv = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(srv.close)
        seen = {}

        def side():
            conn, _ = srv.accept()
            offer = linkdev.start_pairing(conn, kos.identity, False)
            seen["code"] = offer.sas
            try:
                linkdev.finish_pairing(kos.paths, kos.authority(PW), offer, True)
            except linkdev.LinkError:
                pass
        t = threading.Thread(target=side, daemon=True)
        t.start()
        shown = []
        with mock.patch("getpass.getpass", return_value="laptop password"), mock.patch("builtins.input", return_value=answer), \
                mock.patch("builtins.print", lambda *a, **k: shown.append(" ".join(map(str, a)))):
            code = cli.main(["--keys", str(self.file), "pair", "127.0.0.1", str(srv.getsockname()[1]), "--name", "laptop"])
        t.join(10)
        self.assertIn(seen["code"], "\n".join(shown))                 # the same six digits on both screens
        return code, kos

    def test_pairing_with_the_real_other_side_pins_both_keys(self):
        code, kos = self.pair("yes")
        self.assertEqual(code, 0)
        mine = keys.load(self.file, "laptop password")
        self.assertEqual(list(mine["peers"]), [kos.identity.device_id])
        self.assertEqual([p.device_id for p in kos.peers()],
                         [linkdev.Identity(bytes.fromhex(mine["seed"]), "x", "linux").device_id])

    def test_different_codes_link_nothing(self):
        code, kos = self.pair("no")
        self.assertEqual((code, self.file.exists(), kos.peers()), (1, False, []))


if __name__ == "__main__":
    unittest.main()
