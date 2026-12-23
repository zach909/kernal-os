"""The Text Opener app and the ``files.text`` service (kos/textfile.py).
Run with: python3 -m unittest tests.test_text_opener

What is checked: a file comes back whole when its parts are put together, forwards and backwards, whatever the size,
line endings or encoding; line numbers stay right across parts; nothing that is not an ordinary text file is read;
the password prompt names the file a link really leads to; and nothing in a file can reach the terminal as a control."""

import json
import os
import random
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import textfile  # noqa: E402
from kos.auth import AuditLog  # noqa: E402
from kos.office.pack_system import text_kind  # noqa: E402
from kos.services import MAX_REPLY, ServiceHost  # noqa: E402
import test_system_apps  # noqa: E402
from test_system_apps import PW, Os  # noqa: E402

SMALL = textfile.SMALLEST


class Files(Os):
    def file(self, data, name="file"):
        p = Path(os.path.realpath(self.root)) / name
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
        return str(p)

    def part(self, data, **kw):
        return textfile.read_part(self.file(data), **kw)

    def service(self, answers=(PW,), groups=("files",), **args):
        host = ServiceHost(self.paths, "text-opener", frozenset(groups))
        return host.call({"cmd": "service", "id": 1, "name": "files.text", "args": args}, self.authority(*answers))


class TestReading(Files):
    def test_line_endings_are_named_and_never_shown(self):
        for raw, ends in ((b"a\nb\n", "Unix (LF)"), (b"a\r\nb\r\n", "Windows (CRLF)"), (b"a\rb\r", "old Mac (CR)"),
                          (b"a\r\nb\n", "mixed (LF and CRLF)")):
            d = self.part(raw)
            self.assertEqual((d["lines"], d["endings"]), (["a", "b"], ends))
        self.assertEqual(self.part(b"no end")["lines"], ["no end"])
        self.assertEqual(self.part(b"a\n\n")["lines"], ["a", ""])
        self.assertEqual(self.part(b"")["lines"], [])
        self.assertEqual(self.part("a\x0cb\u2028c\n")["lines"], ["a\x0cb\u2028c"])       # only line endings end a line

    def test_encodings(self):
        for raw, name in ((b"plain", "ASCII"), ("caf\u00e9".encode(), "UTF-8"), (b"\xef\xbb\xbfcaf\xc3\xa9", "UTF-8"),
                          (b"caf\xe9", "Latin-1 (it is not UTF-8)"), ("\ufeffcaf\u00e9\nx".encode("utf-16-le"), "UTF-16"),
                          ("\ufeffcaf\u00e9\nx".encode("utf-16-be"), "UTF-16")):
            d = self.part(raw)
            self.assertEqual((d["lines"][0], d["encoding"]), ("plain" if raw == b"plain" else "caf\u00e9", name))

    def test_tabs_stop_every_eight_columns(self):
        self.assertEqual(self.part(b"ab\tc\n")["lines"], ["ab      c"])

    def test_colour_codes_and_man_page_bold_are_left_out_and_counted_or_shown(self):
        raw = b"\x1b[1;31mred\x1b[0m N\bNA\bAM\bME\bE _\bx\n"
        d = self.part(raw)
        self.assertEqual((d["lines"], d["hidden"]), (["red NAME x"], 7))
        self.assertIn("\x1b[1;31m", self.part(raw, codes=True)["lines"][0])
        d = self.part(b"\x1b]0;title\x07 \x1b[2J\n")                 # anything else is not colour: it stays, and shows
        self.assertEqual(d["hidden"], 0)

    def test_many_backspaces_take_no_time(self):
        self.assertEqual(self.part(b"a" * 100_000 + b"\b" * 100_000)["lines"], [])

    def test_a_file_with_no_text_is_named_and_none_of_it_is_sent(self):
        for raw, looks in ((b"\x7fELF\x02\x01", "compiled"), (b"\x1f\x8b\x08\x00abc", "gzip"), (b"a\x00b", "zero bytes")):
            d = self.part(raw)
            self.assertTrue(d["binary"])
            self.assertIn(looks, d["looks"])
            self.assertEqual(d["lines"], [])
        self.assertTrue(self.part(b"text\n" * 1000 + b"\x00")["binary"])         # not only at the start

    def test_only_ordinary_files_are_opened(self):
        fifo = os.path.join(os.path.realpath(self.root), "pipe")
        os.mkfifo(fifo)
        for p, why in ((fifo, "pipe"), ("/dev/null", "device"), (os.path.realpath(self.root), "folder")):
            with self.assertRaisesRegex(textfile.TextFileError, why):
                textfile.read_part(p)
        link = os.path.join(os.path.realpath(self.root), "link")
        os.symlink(self.file("x"), link)
        with self.assertRaises(OSError):
            textfile.read_part(link)                                # read_part takes real paths: it follows no link
        for p in ("notes.txt", "../x", ""):
            with self.assertRaises(textfile.TextFileError):
                textfile.real_path(p)

    def test_a_folder_swapped_for_a_link_is_refused(self):
        base = Path(os.path.realpath(self.root))
        (base / "real").mkdir()
        (base / "real" / "f").write_text("secret")
        os.symlink(base / "real", base / "swapped")
        with self.assertRaisesRegex(textfile.TextFileError, "changed"):
            textfile.read_part(str(base / "swapped" / "f"))

    def test_kernel_files_that_say_they_are_empty_are_read(self):
        status = textfile.real_path("/proc/self/status")
        d = textfile.read_part(status)
        self.assertTrue(d["lines"][0].startswith("Name:"))
        self.assertGreater(d["size"], 0)
        self.assertEqual(textfile.read_part(status, -1, back=True)["lines"][-1].split(":")[0],
                         d["lines"][-1].split(":")[0])


class TestParts(Files):
    def walk(self, path, back):
        """Every part of a file, in file order."""
        parts, at = [], -1 if back else 0
        while True:
            d = textfile.read_part(path, at, back, True, SMALL)
            parts.append(d)
            if (d["start"] == 0) if back else (d["end"] >= d["size"]):
                return parts[::-1] if back else parts
            self.assertLess(d["start"], d["end"])
            at = d["start"] if back else d["end"]

    def test_the_parts_put_together_are_the_file_both_ways(self):
        rnd = random.Random(7)
        words = ["log", "\u00e9t\u00e9", "\u65e5\u672c", "\U0001f600", "x" * 40, ""]
        for case in range(60):
            end = rnd.choice(["\n", "\r\n"])
            longest = rnd.choice([3, 30, 3000])
            text = end.join(" ".join(rnd.choice(words) for _ in range(rnd.randrange(longest))) for _ in range(rnd.randrange(1, 400)))
            text = text[:60_000] + rnd.choice(["", end])
            codec, bom = rnd.choice([("utf-8", ""), ("utf-8", "\ufeff"), ("utf-16-le", "\ufeff"), ("utf-16-be", "\ufeff")])
            path = self.file((bom + text).encode(codec, "ignore"))
            want = textfile._lines(text)[0]
            for back in (False, True):
                got, joined = [], False
                parts = self.walk(path, back)
                for a, b in zip(parts, parts[1:]):
                    self.assertEqual(a["end"], b["start"])
                    self.assertEqual(a["ends_line"], b["starts_line"])
                for d in parts:
                    new = list(d["lines"])
                    if joined and new:
                        got[-1] += new.pop(0)
                    got += new
                    joined = not d["ends_line"]
                self.assertEqual(got, want, (case, back, codec))

    def test_the_end_of_a_very_big_file_opens_at_once(self):
        p = self.file(b"")
        with open(p, "r+b") as f:
            f.truncate(40 << 30)                        # 40 GB, and none of it on the disk
            f.seek(0, 2)
            f.write(b"\nlast line\n")
        with mock.patch.object(textfile, "PART", SMALL):
            with mock.patch.object(textfile.os, "pread", wraps=os.pread) as read:
                textfile.read_part(p, -1, back=True)
        self.assertLess(sum(c.args[1] for c in read.call_args_list), 100_000)


class TestTheService(Files):
    def test_the_password_comes_first_and_the_app_must_have_asked_for_files(self):
        p = self.file("hello\n")
        self.assertFalse(self.service(("no", "no", "no"), path=p)["ok"])
        self.assertIn("service:files", self.service(groups=("audit",), path=p)["detail"])
        r = self.service(path=p)
        self.assertEqual(r["data"]["lines"], ["hello"])

    def test_the_prompt_names_the_file_a_link_leads_to(self):
        p = self.file("hello\n")
        link = str(Path(os.path.realpath(self.root)) / "link")
        os.symlink(p, link)
        self.assertEqual(self.service(path=link)["data"]["path"], p)
        self.assertTrue(any(p in a and link in a for a in self.prompter.asked), self.prompter.asked)
        last = [e for e in AuditLog(self.paths).entries() if e["action"] == "file.view"][-1]
        self.assertTrue(last["target"].startswith(p))

    def test_a_links_own_words_cannot_draw_on_the_prompt(self):
        bad = str(Path(os.path.realpath(self.root)) / "x\x1b[2Jy")
        Path(bad).write_text("t")
        os.symlink(bad, self.root / "link")
        self.service(path=str(self.root / "link"))
        self.assertNotIn("\x1b", "".join(self.prompter.asked))

    def test_nothing_in_a_file_is_a_control_when_it_arrives(self):
        r = self.service(path=self.file("\x1b[2J\x07\u202eevil\n"), codes=True)
        line = r["data"]["lines"][0]
        self.assertTrue(line.isprintable(), line)
        self.assertIn("\\x1b[2J", line)

    def test_a_part_that_is_long_to_write_is_cut_down_instead_of_refused(self):
        for raw in ("\u202e\n" * 200_000, "\x01" * 600_000, "\u65e5" * 300_000, "\t\n" * 300_000):
            r = self.service(path=self.file(raw))
            self.assertTrue(r["ok"], r["detail"])
            self.assertLess(len(json.dumps(r["data"])), MAX_REPLY)
            self.assertGreater(r["data"]["end"], 0)

    def test_a_missing_file_is_a_reason(self):
        self.assertTrue(self.service(path="/nope/nothing")["detail"])


class TestTheApp(Files):
    def open(self, path, *keys, **kw):
        return self.drive("text-opener", ["o", *path, "enter", *keys], **kw)

    def test_it_opens_a_script_with_no_ending_and_says_what_it_is(self):
        h = self.open(self.file("#!/usr/bin/env python3\nprint(1)\n", "tool"))
        self.assertIn("Python program", h.text)
        self.assertIn("1  #!/usr/bin/env python3", h.text)
        self.assertIn("2  print(1)", h.text)

    def big(self):
        return self.file("".join(f"entry {i}\n" for i in range(1, 60_001)), "syslog.1")

    def test_line_numbers_are_right_across_parts_both_ways(self):
        for keys in (["]"], ["]", "]"], ["]", "]", "["], ["]", "]", "[", "["]):
            h = self.open(self.big(), *keys)
            rows = [l.split() for l in h.frames[-1][1][2:] if l.strip()]
            self.assertGreater(len(rows), 5)
            for number, word, entry in rows:
                self.assertEqual((word, entry), ("entry", number), keys)

    def test_the_end_of_a_log(self):
        h = self.open(self.big(), "G")
        self.assertIn("entry 60000", h.frames[-1][1][-1])
        self.assertIn("of this part", h.text)                # nobody counted the lines before it, and it says so
        self.assertIn("entry 1", self.open(self.big(), "G", "g").frames[-1][1][2])

    def test_reading_a_log_again_shows_what_was_added(self):
        p = self.file("one\n")
        h = self.open(p)
        self.assertNotIn("two", h.text)
        real, calls = textfile.read_part, []

        def grow(*a, **kw):
            calls.append(a)
            if len(calls) == 2:
                with open(p, "a") as f:
                    f.write("two\n")
            return real(*a, **kw)
        with mock.patch.object(textfile, "read_part", grow):
            self.assertIn("two", self.open(p, "r").text)

    def test_find_forwards_backwards_and_in_the_next_part(self):
        p = self.file("".join(f"line {i} {'Needle' if i in (50, 90) else ''}\n" for i in range(1, 200)))
        find = ["/", *"needle", "enter"]
        self.assertIn("line 50 Needle", self.open(p, *find).frames[-1][1][2])
        self.assertIn("line 90 Needle", self.open(p, *find, "n").frames[-1][1][2])
        self.assertIn("no more 'needle'", self.open(p, *find, "n", "n").text)
        self.assertIn("line 50 Needle", self.open(p, *find, "n", "N").frames[-1][1][2])
        self.assertIn("no 'NEEDLE'", self.open(p, "/", *"NEEDLE", "enter").text)
        self.assertIn("] reads the next", self.open(self.big(), "/", *"entry 60000", "enter").text)

    def test_go_to_a_line(self):
        self.assertIn("entry 777", self.open(self.big(), ":", *"777", "enter").frames[-1][1][2])
        self.assertIn("this part has lines", self.open(self.big(), ":", *"59999", "enter").text)

    def test_a_long_line_wraps_and_loses_nothing(self):
        long = "".join(chr(97 + i % 26) for i in range(500))
        p = self.file(long + "\nnext\n")
        h = self.open(p)
        self.assertIn(long, "".join(l[3:] for l in h.frames[-1][1][2:]))
        self.assertNotIn("next", "".join(self.open(p, "w").frames[-1][1][2]))
        self.assertTrue(self.open(p, "w", "right").frames[-1][1][2][3:].startswith(long[20:40]))

    def test_about_shows_the_unix_facts(self):
        p = self.file("a\r\nb\r\n", "run.sh")
        os.chmod(p, 0o750)
        text = self.open(p, "i").text
        for want in ("-rwxr-x---", "Windows (CRLF)", "ASCII", "shell script"):
            self.assertIn(want, text)

    def test_refusals_and_files_that_are_not_text(self):
        self.assertIn("Refused", self.open("/nope").text)
        self.assertIn("whole path", self.open("notes.txt").text)
        h = self.open(self.file(b"\x7fELF\x00\x00"))
        self.assertIn("compiled program", h.text)
        self.assertEqual(json.loads(h.get("recent") or "[]"), [])
        self.assertIn("Refused", self.open(self.file("x"), answers=["no", "no", "no"]).text)

    def test_the_list_keeps_paths_only_newest_first(self):
        a, b = self.file("secret a", "a"), self.file("secret b", "b")
        h = self.open(a, "q", "o", *b, "enter", "q", "o", *a, "enter", "q")
        self.assertEqual(json.loads(h.get("recent")), [a, b])
        self.assertNotIn("secret", json.dumps(h.data))
        h = self.open(a, "q", "x")
        self.assertEqual(json.loads(h.get("recent")), [])

    def test_browsing_opens_a_file_from_a_folder(self):
        home = Path(os.path.realpath(self.root))
        (home / "tree").mkdir()
        (home / "tree" / "deep.conf").write_text("port = 22\n")
        # walk down from / to the folder by where each name is in the listing
        keys, at = ["f"], Path("/")
        for name in [*home.parts[1:], "tree", "deep.conf"]:
            names = sorted((p.name for p in at.iterdir()), key=str.lower)
            keys += ["home"] + ["down"] * (names.index(name) + 1) + ["enter"]
            at = at / name
        h = self.drive("text-opener", keys)
        self.assertIn("port = 22", h.text)
        self.assertIn("settings", h.text)

    def test_the_files_app_shows_lines_as_lines(self):
        self.tree()
        h = self.drive("files", ["g", *["backspace"], *str(self.root / "tree"), "enter", *["down"] * 5, "enter"])
        self.assertIn("hello from a note", h.frames[-1][1])
        self.assertIn("second line", h.frames[-1][1])


class TestTheScreenFont(unittest.TestCase):
    def test_every_character_a_unix_file_uses_has_its_own_letter(self):
        from kos import font
        seen = {}
        for c in map(chr, range(33, 127)):
            self.assertIsNot(font.glyph(c), font._UNKNOWN, c)
            self.assertNotIn(tuple(font.glyph(c)), seen, c)
            seen[tuple(font.glyph(c))] = c


class TestInTheSandbox(Files):
    def test_the_installed_app_opens_a_real_file_after_the_password(self):
        p = self.file("#!/bin/sh\necho from-the-file\n", "job")
        seen = test_system_apps.TestARealInstalledOsApp.run_installed(self, "text-opener", ["o", *p, "enter"], "from-the-file")
        self.assertIn("view file", seen["modal"])
        self.assertIn("from-the-file", seen["text"])
        self.assertIn("shell script", seen["text"])


class TestKinds(unittest.TestCase):
    def test_what_a_file_is(self):
        for path, first, want in (("/bin/x", "#!/bin/sh -e", "shell script"), ("/x", "#!/usr/bin/env -S python3.12 -u", "Python program"),
                                  ("/x", "#!", "script"), ("/etc/fstab", "", "disks to mount at start"),
                                  ("/var/log/kern.log.2", "", "log"), ("/etc/ssh/sshd_config", "", "text"),
                                  ("/etc/fstab.bak", "", "disks to mount at start"), ("/x/Makefile", "", "build steps (make)"),
                                  ("/x/a.service", "", "systemd service"), ("/x/.hidden", "", "text"), ("/", "", "text")):
            self.assertEqual(text_kind(path, first), want, path)


if __name__ == "__main__":
    unittest.main()
