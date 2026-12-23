"""The assistant's own model (kos/localmodel.py): download at install, check, start.

Under test: the pinned catalogue is well formed; the right size is picked for the memory; a download needs the
password first, shows progress, resumes after a break, and keeps nothing that does not match its pinned size and
SHA-256 (also when Hugging Face itself announces another hash); redirects go only to https on Hugging Face's
hosts; offline skips the install step with one line instead of failing it; a file from a USB stick is checked the
same way; ``start`` runs a server bound to 127.0.0.1 and registers it as the one ``kos ai`` endpoint; ``stop``
does not kill a process that merely reused the pid.

Not tested here: a real download from huggingface.co (this sandbox cannot reach it) or a real llama-server. The
server is a small Python stand-in that speaks the two URLs KOS uses (/health and /v1/chat/completions)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import textwrap
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kos import ai, localmodel as lm  # noqa: E402
from kos.auth import AuthorizationDenied  # noqa: E402
from test_linkdev import Device  # noqa: E402

PW = "model owner password"
BLOB = bytes(range(256)) * 41 + b"tail"           # 10,500 bytes standing in for a model file


def fake_model(data: bytes = BLOB, size: str = "standard") -> lm.Model:
    real = lm.by_size(size)
    return lm.Model(size, real.label, real.repo, real.file, len(data), hashlib.sha256(data).hexdigest(), 0, "test")


class Resp(io.BytesIO):
    def __init__(self, data: bytes, status: int = 200, announced: str = "", ctype: str = "application/octet-stream"):
        super().__init__(data)
        self.status, self.announced = status, announced
        self.headers = {"Content-Type": ctype}


class Server:
    """A fake Hugging Face: serves ``data``, honours Range, can break after ``cut`` bytes."""

    def __init__(self, data: bytes, cut: int | None = None, announced: str = "", fail: Exception | None = None):
        self.data, self.cut, self.announced, self.fail = data, cut, announced, fail
        self.requests: list[urllib.request.Request] = []

    def __call__(self, req, timeout):
        self.requests.append(req)
        if self.fail:
            raise self.fail
        start = 0
        rng = req.get_header("Range")
        if rng:
            start = int(re.match(r"bytes=(\d+)-", rng).group(1))
        body = self.data[start:]
        if self.cut is not None:
            body, self.cut = body[:self.cut], None
            return Broken(body, 206 if start else 200, self.announced)
        return Resp(body, 206 if start else 200, self.announced)


class Broken(Resp):
    """Delivers its bytes, then the connection drops."""

    def read(self, n=-1):
        b = super().read(n)
        if not b:
            raise ConnectionResetError("reset")
        return b


class Base(unittest.TestCase):
    def setUp(self):
        self.d = Device(self, "box", PW)
        self.ticks: list[tuple[int, int]] = []

    def progress(self, done, total):
        self.ticks.append((done, total))

    def fetch(self, m, server, *answers):
        return lm.fetch(self.d.paths, self.d.authority(*answers or (PW,)), m, opener=server, progress=self.progress)


class TestTheCatalogue(unittest.TestCase):
    def test_every_entry_is_pinned_and_https(self):
        self.assertEqual(lm.SIZES, ("fast", "tiny", "small", "standard", "large"))
        for m in lm.CATALOG:
            self.assertRegex(m.sha256, r"^[0-9a-f]{64}$", m.size)
            self.assertIsInstance(m.bytes, int)
            self.assertGreater(m.bytes, 100_000_000)
            self.assertTrue(m.url.startswith("https://huggingface.co/unsloth/"), m.url)
            self.assertTrue(m.file.endswith(".gguf"))
            self.assertTrue(lm._host_ok(m.url))
        self.assertEqual(len({m.sha256 for m in lm.CATALOG}), len(lm.CATALOG))
        mins = [m.min_ram_mib for m in lm.CATALOG]
        self.assertEqual(mins, sorted(mins))

    def test_the_model_fits_the_memory(self):
        cases = {0: "tiny", 2048: "tiny", 3900: "small", 7600: "standard", 8192: "standard",
                 15_800: "large", 64_000: "large", 6000: "small"}
        for ram, want in cases.items():
            self.assertEqual(lm.pick(ram).size, want, ram)

    def test_auto_is_the_quickest_and_best_is_what_fits(self):
        with mock.patch.object(lm, "total_ram_mib", lambda: 8192):
            self.assertEqual((lm.choose("auto").size, lm.choose("best").size, lm.choose("small").size),
                             ("fast", "standard", "small"))
        self.assertEqual(lm.quickest().bytes, min(m.bytes for m in lm.CATALOG))

    def test_memory_is_read_from_meminfo_and_a_bad_file_means_zero(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("MemFree: 1 kB\nMemTotal:       16314720 kB\n")
        self.addCleanup(os.unlink, f.name)
        self.assertEqual(lm.total_ram_mib(f.name), 16314720 // 1024)
        self.assertEqual(lm.total_ram_mib("/nonexistent/meminfo"), 0)

    def test_sizes_are_written_with_whole_numbers(self):
        self.assertEqual(lm.human(2_740_937_888), "2.7 GB")
        self.assertEqual(lm.human(811_843_840), "811 MB")
        self.assertIn(" 50%", lm.progress_line(50, 100))
        self.assertIn("100%", lm.progress_line(200, 100))


class TestRedirects(unittest.TestCase):
    def follow(self, url, headers=None):
        r = lm._Redirects()
        req = urllib.request.Request("https://huggingface.co/x")
        return r, r.redirect_request(req, None, 302, "Found", headers or {}, url)

    def test_only_https_on_hugging_faces_hosts_is_followed(self):
        r, new = self.follow("https://cas-bridge.xethub.hf.co/file?sig=1", {"X-Linked-Etag": '"' + "a" * 64 + '"'})
        self.assertEqual(new.full_url, "https://cas-bridge.xethub.hf.co/file?sig=1")
        self.assertEqual(r.announced, "a" * 64)
        for bad in ("http://cdn-lfs.huggingface.co/f", "https://evil.example/f", "https://huggingface.co.evil.example/f",
                    "https://user:pw@huggingface.co/f", "ftp://huggingface.co/f", "https://nothf.co/f"):
            with self.assertRaises(lm.ModelError, msg=bad):
                self.follow(bad)


class TestDownload(Base):
    def test_the_password_comes_first_and_names_what_is_fetched(self):
        srv = Server(BLOB)
        m = fake_model()
        with self.assertRaises(AuthorizationDenied):
            self.fetch(m, srv, "wrong", "wrong", "wrong")
        self.assertEqual(srv.requests, [])                             # nothing was connected
        self.fetch(m, srv)
        self.assertIn("download the assistant's model", self.d.prompter.asked[0])
        self.assertIn("from huggingface.co", self.d.prompter.asked[0])

    def test_a_good_download_is_kept_with_progress_and_becomes_active(self):
        m = fake_model()
        with mock.patch.object(lm, "by_size", lambda s: m):
            path = self.fetch(m, Server(BLOB))
            self.assertEqual(path.read_bytes(), BLOB)
            self.assertEqual(lm.active(self.d.paths), m)
        self.assertEqual(self.ticks[-1], (len(BLOB), len(BLOB)))
        self.assertFalse((path.parent / (m.file + ".part")).exists())
        outcomes = [(r["action"], r["outcome"]) for r in self.d.audit(20)]
        self.assertIn(("net.model", "allowed"), outcomes)

    def test_a_break_is_resumed_from_where_it_stopped(self):
        m = fake_model()
        srv = Server(BLOB, cut=4000)
        with self.assertRaises(lm.ModelError) as cm:
            self.fetch(m, srv)
        self.assertIn("run the same command again to resume", str(cm.exception))
        part = lm.models_dir(self.d.paths) / (m.file + ".part")
        self.assertEqual(part.stat().st_size, 4000)
        self.fetch(m, srv)
        self.assertEqual(srv.requests[-1].get_header("Range"), "bytes=4000-")
        self.assertEqual((lm.models_dir(self.d.paths) / m.file).read_bytes(), BLOB)

    def test_wrong_bytes_are_deleted_not_kept(self):
        m = fake_model()
        evil = BLOB[:-4] + b"EVIL"                                     # same size, different content
        with self.assertRaises(lm.ModelError) as cm:
            self.fetch(m, Server(evil))
        self.assertIn("SHA-256", str(cm.exception))
        self.assertEqual(sorted(p.name for p in lm.models_dir(self.d.paths).iterdir()), [])
        self.assertIsNone(lm.active(self.d.paths))
        self.assertIn(("net.model", "refused"), [(r["action"], r["outcome"]) for r in self.d.audit(20)])

    def test_too_many_bytes_are_refused_before_they_fill_the_disk(self):
        m = fake_model()
        with self.assertRaises(lm.ModelError):
            self.fetch(m, Server(BLOB + b"x" * 5000))
        self.assertFalse((lm.models_dir(self.d.paths) / (m.file + ".part")).exists())

    def test_a_different_hash_announced_by_hugging_face_is_refused_before_a_byte_is_kept(self):
        m = fake_model()
        with self.assertRaises(lm.ModelError) as cm:
            self.fetch(m, Server(BLOB, announced="b" * 64))
        self.assertIn("different file", str(cm.exception))
        self.assertFalse((lm.models_dir(self.d.paths) / (m.file + ".part")).exists())

    def test_no_network_is_offline_not_a_failure(self):
        m = fake_model()
        with self.assertRaises(lm.Offline):
            self.fetch(m, Server(BLOB, fail=urllib.error.URLError("no route")))

    def test_a_symlink_in_place_of_the_file_is_refused(self):
        m = fake_model()
        d = lm.models_dir(self.d.paths)
        d.mkdir(parents=True)
        os.symlink("/etc/passwd", d / (m.file + ".part"))
        with self.assertRaises(lm.ModelError):
            self.fetch(m, Server(BLOB))

    def test_a_file_from_a_usb_stick_is_checked_the_same_way(self):
        m = fake_model()
        src = Path(tempfile.mkdtemp()) / "model.gguf"
        src.write_bytes(BLOB)
        path = lm.fetch(self.d.paths, self.d.authority(PW), m, src=src, progress=self.progress)
        self.assertEqual(path.read_bytes(), BLOB)
        self.assertIn(str(src), self.d.prompter.asked[0])
        src.write_bytes(BLOB[:-1] + b"!")
        with self.assertRaises(lm.ModelError):
            lm.fetch(self.d.paths, self.d.authority(PW), m, src=src, progress=self.progress)


class TestTheInstallStep(Base):
    def offer(self, choice, answers=(), *, tty=True, server=None, online=True, said=None, asked=()):
        asked = list(asked)
        said = said if said is not None else []
        m = fake_model()
        opener = server or Server(BLOB)
        with mock.patch.object(lm, "quickest", lambda: m), mock.patch.object(lm, "by_size", lambda s: m), \
                mock.patch.object(lm, "online", lambda op=None: online), mock.patch.object(lm, "find_server", lambda: None):
            out = lm.offer_at_setup(self.d.paths, self.d.authority(*answers), choice, ask=lambda q: asked.pop(0),
                                    tty=tty, opener=opener, say=said.append, progress=self.progress)
        return out, said

    def test_enter_means_yes_and_the_model_is_downloaded(self):
        out, said = self.offer("ask", (PW,), asked=[""])
        self.assertEqual(out, "fetched")
        self.assertTrue(any("install llama.cpp" in s for s in said))

    def test_no_means_no_and_nothing_is_asked_or_connected(self):
        srv = Server(BLOB)
        out, said = self.offer("ask", (), asked=["n"], server=srv)
        self.assertEqual(out, "skipped")
        self.assertEqual(srv.requests, [])

    def test_offline_skips_with_one_line_and_no_password(self):
        out, said = self.offer("auto", (), online=False)
        self.assertEqual(out, "offline")
        self.assertTrue(any("offline" in s and "kos model fetch" in s for s in said))

    def test_no_terminal_means_no_question_and_no_download(self):
        out, _ = self.offer("ask", (), tty=False)
        self.assertEqual(out, "skipped")
        self.assertEqual(self.offer("none", ())[0], "skipped")

    def test_a_bad_download_does_not_stop_the_install(self):
        out, said = self.offer("auto", (PW,), server=Server(b"x" * len(BLOB)))
        self.assertEqual(out, "failed")
        self.assertTrue(any("not downloaded" in s for s in said))

    def test_kos_setup_offers_it_after_the_password(self):
        from kos import cli
        args = cli.build_parser().parse_args(["setup", "--model", "none"])
        self.assertEqual(args.model, "none")
        self.assertEqual(cli.build_parser().parse_args(["setup"]).model, "ask")
        self.assertIn("model", cli.COMMANDS)


FAKE_SERVER = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, sys
    from http.server import BaseHTTPRequestHandler, HTTPServer
    args = sys.argv[1:]
    host, port = args[args.index("--host") + 1], int(args[args.index("--port") + 1])
    assert host == "127.0.0.1", host
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/health" else 404); self.end_headers(); self.wfile.write(b"{}")
        def do_POST(self):
            n = int(self.headers["content-length"]); body = json.loads(self.rfile.read(n))
            out = json.dumps({"choices": [{"message": {"content": "local says hi to " + body["model"]}}]}).encode()
            self.send_response(200); self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out))); self.end_headers(); self.wfile.write(out)
        def log_message(self, *a): pass
    HTTPServer((host, port), H).serve_forever()
    ''')


class TestTheServer(Base):
    def setUp(self):
        super().setUp()
        self.m = fake_model()
        self.p = mock.patch.object(lm, "by_size", lambda s: self.m)
        self.p.start()
        self.addCleanup(self.p.stop)
        self.fetch(self.m, Server(BLOB))
        self.bin = Path(tempfile.mkdtemp()) / "llama-server"
        self.bin.write_text(f"#!{sys.executable}\n" + FAKE_SERVER.split("\n", 1)[1])
        self.bin.chmod(0o755)

    def free_port(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def test_start_binds_loopback_registers_the_endpoint_and_stop_ends_it(self):
        port = self.free_port()
        url = lm.start(self.d.paths, self.d.authority(PW), port, server=str(self.bin), wait=20, say=lambda s: None)
        self.addCleanup(lambda: lm.stop(self.d.paths, self.d.authority(PW)))
        self.assertEqual(url, f"http://127.0.0.1:{port}/v1/chat/completions")
        ep = ai.load(self.d.paths)
        self.assertEqual((ep.url, ep.provider, ep.model, ep.local), (url, "openai", lm.ALIAS, True))
        self.assertEqual(ai.send(ep, "hi", "", ""), ["local says hi to kos-local"])
        self.assertIn("start the assistant's model", self.d.prompter.asked[0])
        self.assertTrue(any("running : yes" in l for l in lm.status(self.d.paths)))
        self.assertTrue(lm.stop(self.d.paths, self.d.authority(PW)))
        self.assertFalse(lm.stop(self.d.paths, self.d.authority(PW)))

    def test_the_command_line_is_loopback_only_with_thinking_off(self):
        cmd = lm.server_command("/x/llama-server", Path("/m.gguf"), 8088)
        self.assertEqual(cmd[cmd.index("--host") + 1], "127.0.0.1")
        self.assertEqual(cmd[cmd.index("--reasoning-budget") + 1], "0")
        self.assertIn("--jinja", cmd)

    def test_one_conversation_at_a_time_and_the_tuned_threads(self):
        cmd = lm.server_command("/x/llama-server", Path("/m.gguf"), 8088, 3)
        self.assertEqual((cmd[cmd.index("-np") + 1], cmd[cmd.index("-t") + 1]), ("1", "3"))
        self.assertNotIn("-t", lm.server_command("/x/llama-server", Path("/m.gguf"), 8088))

    def test_tune_keeps_the_fastest_and_start_uses_it(self):
        port, seen = self.free_port(), []

        def measure(p):                                       # 2 threads are the fastest here
            n = int(Path(f"/proc/{lm.running(self.d.paths)['pid']}/cmdline").read_bytes().split(b"\0-t\0")[1].split(b"\0")[0])
            seen.append(n)
            return 100 + 10 * abs(n - 2)
        with mock.patch.object(lm, "cores", lambda: (4, 4)):
            best = lm.tune(self.d.paths, self.d.authority(PW), port, server=str(self.bin), say=lambda s: None, measure=measure)
            self.assertEqual((best, sorted(set(seen))), (2, [2, 3, 4]))
            self.assertIsNone(lm.running(self.d.paths))                    # nothing is left running
            self.assertEqual(lm.tuned_threads(self.d.paths, self.m), 2)
        with mock.patch.object(lm, "cores", lambda: (8, 8)):              # another computer: tune again
            self.assertEqual(lm.tuned_threads(self.d.paths, self.m), 0)

    def test_tune_needs_the_password_and_a_broken_record_is_ignored(self):
        with self.assertRaises(AuthorizationDenied):
            lm.tune(self.d.paths, self.d.authority("no", "no", "no"), self.free_port(), server=str(self.bin),
                    measure=lambda p: self.fail("measured without the password"))
        for bad in ("", "[]", '{"threads": 2}', json.dumps({"sha256": self.m.sha256, "cpus": lm.cores()[0], "threads": 10 ** 6})):
            lm._tuned_file(self.d.paths).write_text(bad)
            self.assertEqual(lm.tuned_threads(self.d.paths, self.m), 0, bad)

    def test_the_thread_counts_tried(self):
        self.assertEqual(lm.candidates(1, 1), [1])
        self.assertEqual(lm.candidates(4, 4), [2, 3, 4])
        self.assertEqual(lm.candidates(16, 8), [4, 6, 8, 16])

    def test_no_model_or_no_server_is_a_clear_refusal(self):
        with mock.patch.object(lm, "find_server", lambda: None):
            with self.assertRaises(lm.ModelError) as cm:
                lm.start(self.d.paths, self.d.authority(PW), self.free_port())
            self.assertIn("llama.cpp", str(cm.exception))
        lm.remove(self.d.paths, self.d.authority(PW))
        self.assertIsNone(lm.active(self.d.paths))
        with self.assertRaises(lm.ModelError):
            lm.start(self.d.paths, self.d.authority(PW), self.free_port(), server=str(self.bin))

    def test_a_reused_pid_is_not_killed(self):
        f = lm._pid_file(self.d.paths)
        f.write_text(json.dumps({"pid": os.getpid(), "port": 8088, "exe": "/opt/kos/llama/llama-server"}))
        self.assertIsNone(lm.running(self.d.paths))
        self.assertFalse(lm.stop(self.d.paths, self.d.authority(PW)))              # this test process is still alive

    def test_a_tampered_active_record_means_no_model(self):
        rec = lm._active_file(self.d.paths)
        d = json.loads(rec.read_text())
        rec.write_text(json.dumps(dict(d, sha256="0" * 64)))
        self.assertIsNone(lm.active(self.d.paths))


if __name__ == "__main__":
    unittest.main()
