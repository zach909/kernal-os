"""The assistant's own model, on this computer: downloaded at install, checked, started on request.

``kos model`` is one command with one job: get a small language model onto this machine, prove the file is the
one KOS asked for, and run it so the built-in assistant (``kos ai`` and the agent runner, kos/agentrun.py) can
answer with no internet and with nothing leaving the computer.

    kos model status                      what is downloaded, checked and running (no password)
    kos model list                        the models KOS knows, and which one fits this computer (no password)
    kos model fetch [--size auto|...]     download one (password); a progress bar, resumes after a break.
                                          auto is the fastest one, best the most accurate this computer can hold
    kos model fetch --file PATH.gguf      take one from a USB stick or another folder instead (password)
    kos model start [--port 8088]         run it on 127.0.0.1 and point the assistant at it (password)
    kos model tune                        find the setting this computer answers fastest with, and keep it (password)
    kos model stop                        stop it (password)
    kos model remove                      delete the file (password)

``kos setup`` offers the download right after the password is chosen, so a new install ends with a working
assistant. With no internet the step is skipped with one line saying how to do it later; nothing waits.

How it keeps the rules
----------------------
* **Verified** (rule 1). Every form but ``status`` and ``list`` needs the password, typed for that action, before
  anything is read, opened or connected. The file is accepted only if its size and SHA-256 are exactly the ones
  pinned in ``CATALOG`` below (taken from the model's Hugging Face listing); if Hugging Face itself announces a
  different hash for the file, the download is refused before a byte is kept. A mismatch deletes the partial
  file: there is no "keep it anyway".
* **Encrypted and verifiable connections** (rule 4). ``https`` only, the certificate and host name checked with
  no off switch. Redirects are followed only to ``https`` on Hugging Face's own hosts (its file CDN), never to
  plain ``http`` and never anywhere else. The connection is logged as ``net.model``.
* **Blocked by default** (rule 3). Nothing is fetched unless the owner asks, with the password. *Gap:* this is
  the OS's own connection, which the kernel firewall does not confine (see kos/firewall.py); the password and
  the host allow-list are the guard.
* **Nothing starts by itself.** The model server runs only after ``kos model start``. It listens on 127.0.0.1
  only (the bytes never leave the computer) and is registered as the ``kos ai`` endpoint, the one place the OS
  sends text to a model. *Gap:* the server is llama.cpp's ``llama-server``, a native program, not a sandboxed
  ``.kapp``; KOS does not ship or download it. Install your distribution's ``llama.cpp`` package, or put the
  binary at ``/opt/kos/llama/llama-server`` (or point ``KOS_LLAMA_SERVER`` at it).
* **At rest.** The weights are public, not secrets; they sit under ``<state>/models`` on the encrypted root
  volume (LUKS2) of a real install, like every other file there, and are not sealed separately.

Whole numbers only (sizes in bytes, percentages with ``//``). Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .auth import AuditLog
from .paths import Paths, atomic_write

DEFAULT_PORT = 8088
ALIAS = "kos-local"                 # the name the assistant asks the server for
CTX = 16384                         # tokens of context: the agent runner's budget (60,000 characters) fits
CACHE_MIB = 512                     # memory for prompts already read, so they are not read again
TUNE_WORDS, TUNE_TOKENS, TUNE_RUNS = 60, 24, 3
CHUNK = 1 << 20
TIMEOUT = 30                        # seconds without a byte before a download gives up (it can be resumed)
START_WAIT = 180                    # seconds to wait for the server to load the model
ALLOWED_HOSTS = ("huggingface.co", "hf.co")         # and their subdomains (the file CDN): https only
SERVER_NAMES = ("llama-server",)
SERVER_PATHS = ("/opt/kos/llama/llama-server", "/usr/local/bin/llama-server", "/usr/bin/llama-server")
SPARE_DISK = 512 << 20              # keep this much free after a download


class ModelError(Exception):
    """A refusal or a failure, with a reason fit to show the owner."""


class Offline(ModelError):
    """Hugging Face could not be reached at all: the download is skipped, not failed."""


@dataclass(frozen=True)
class Model:
    size: str                       # the name the owner types: tiny | small | standard | large
    label: str
    repo: str
    file: str
    bytes: int
    sha256: str
    min_ram_mib: int                # the least memory this model is offered on
    note: str

    @property
    def url(self) -> str:
        return f"https://huggingface.co/{self.repo}/resolve/main/{urllib.parse.quote(self.file)}"


# Qwen3.5 (Apache-2.0), quantised by Unsloth. Sizes and SHA-256 are the "lfs" entries of each repository's file
# listing (https://huggingface.co/api/models/REPO/tree/main), read on 2026-12-11. Change them together or not at all.
# "fast" was read from its file pointer in the same listing (a copy dated 2026-11-11).
CATALOG: tuple[Model, ...] = (
    Model("fast", "Qwen3.5 0.8B (Q4_0)", "unsloth/Qwen3.5-0.8B-GGUF", "Qwen3.5-0.8B-Q4_0.gguf", 507_154_688,
          "444406ddd926550c724ec18d5120a9d40ded44908a063b0e66e9a7e5464c652c", 0,
          "the default: the quickest answers on any computer, and the most mistakes"),
    Model("tiny", "Qwen3.5 0.8B (Q8_0)", "unsloth/Qwen3.5-0.8B-GGUF", "Qwen3.5-0.8B-Q8_0.gguf", 811_843_840,
          "0ad885ffd4bb022fc4f0d33a3308fa108ef8613159d3b3a67e23abca056b7a6c", 0,
          "for computers with under 4 GB of memory; short answers, weak at using tools"),
    Model("small", "Qwen3.5 2B (Q4_K_M)", "unsloth/Qwen3.5-2B-GGUF", "Qwen3.5-2B-Q4_K_M.gguf", 1_280_835_840,
          "aaf42c8b7c3cab2bf3d69c355048d4a0ee9973d48f16c731c0520ee914699223", 4096,
          "4 to 8 GB of memory; can use the agent's tools for simple tasks"),
    Model("standard", "Qwen3.5 4B (Q4_K_M)", "unsloth/Qwen3.5-4B-GGUF", "Qwen3.5-4B-Q4_K_M.gguf", 2_740_937_888,
          "00fe7986ff5f6b463e62455821146049db6f9313603938a70800d1fb69ef11a4", 8192,
          "8 to 16 GB of memory; good at following the agent's tool format"),
    Model("large", "Qwen3.5 9B (Q4_K_M)", "unsloth/Qwen3.5-9B-GGUF", "Qwen3.5-9B-Q4_K_M.gguf", 5_680_522_464,
          "03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8", 16384,
          "16 GB of memory or more; the best answers and tool use, slower without a graphics card"),
)
SIZES = tuple(m.size for m in CATALOG)


def by_size(size: str) -> Model:
    for m in CATALOG:
        if m.size == size:
            return m
    raise ModelError(f"no model called {size!r}: choose one of {', '.join(SIZES)}")


# ---- this computer --------------------------------------------------------------------------------

def total_ram_mib(meminfo: str = "/proc/meminfo") -> int:
    """MemTotal in MiB, or 0 if it cannot be read (then only the tiny model is offered)."""
    try:
        with open(meminfo, encoding="ascii", errors="replace") as f:
            for line in f:
                m = re.match(r"^MemTotal:\s+(\d+)\s+kB", line)
                if m:
                    return int(m.group(1)) // 1024
    except OSError:
        pass
    return 0


def quickest() -> Model:
    """What ``auto`` means: speed before accuracy (zach, 2026-12-23)."""
    return CATALOG[0]


def choose(size: str) -> Model:
    """A size name, ``auto`` (the quickest) or ``best`` (the most accurate that fits this computer's memory)."""
    return quickest() if size == "auto" else pick(total_ram_mib()) if size == "best" else by_size(size)


def pick(ram_mib: int) -> Model:
    """The largest model this much memory is offered. A machine sold as "8 GB" reports a little less, so the
    thresholds allow 1/8 under (7,168 MiB still counts as 8 GB)."""
    best = CATALOG[0]
    for m in CATALOG:
        if ram_mib >= m.min_ram_mib - m.min_ram_mib // 8:
            best = m
    return best


def human(n: int) -> str:
    """Bytes as a short whole-number-only text: 2.7 GB, 812 MB."""
    if n >= 1_000_000_000:
        tenths = n // 100_000_000
        return f"{tenths // 10}.{tenths % 10} GB"
    if n >= 1_000_000:
        return f"{n // 1_000_000} MB"
    return f"{n // 1000} kB"


# ---- where things live ----------------------------------------------------------------------------

def models_dir(paths: Paths) -> Path:
    return paths.state.joinpath("models")


def _active_file(paths: Paths) -> Path:
    return models_dir(paths).joinpath("active.json")


def _pid_file(paths: Paths) -> Path:
    return models_dir(paths).joinpath("server.json")


def active(paths: Paths) -> Optional[Model]:
    """The model the owner chose, if its file is present and the record is intact. Fails closed."""
    try:
        d = json.loads(_active_file(paths).read_bytes())
        m = by_size(d["size"])
    except (OSError, ValueError, KeyError, TypeError, ModelError):
        return None
    if d.get("sha256") != m.sha256:
        return None
    f = models_dir(paths).joinpath(m.file)
    try:
        if f.is_symlink() or f.stat().st_size != m.bytes:
            return None
    except OSError:
        return None
    return m


def _set_active(paths: Paths, m: Model) -> None:
    atomic_write(_active_file(paths), json.dumps({"size": m.size, "file": m.file, "sha256": m.sha256}).encode(), 0o644)


# ---- the download ---------------------------------------------------------------------------------

def _host_ok(url: str) -> bool:
    p = urllib.parse.urlsplit(url)
    host = (p.hostname or "").lower().rstrip(".")
    if p.scheme != "https" or p.username or p.password:
        return False
    return any(host == h or host.endswith("." + h) for h in ALLOWED_HOSTS)


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https on Hugging Face's own hosts; remember the hash Hugging Face announces."""
    max_redirections = 5

    def __init__(self):
        super().__init__()
        self.announced: str = ""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        etag = (headers.get("X-Linked-Etag") or headers.get("ETag") or "").strip().strip('"').lower()
        if re.fullmatch(r"[0-9a-f]{64}", etag):
            self.announced = etag
        if not _host_ok(newurl):
            raise ModelError(f"refused: the download was redirected to {urllib.parse.urlsplit(newurl).hostname or '?'} "
                             "(only https on Hugging Face's own hosts is followed)")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener(redirects: _Redirects):
    ctx = ssl.create_default_context()          # certificate + host name verified; no way to relax it
    ctx.check_hostname, ctx.verify_mode = True, ssl.CERT_REQUIRED
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), redirects)


Opener = Callable[[urllib.request.Request, int], object]       # (request, timeout) -> a response


def online(opener: Optional[Opener] = None, host: str = "huggingface.co") -> bool:
    """Can Hugging Face be reached at all? One HEAD request, ten seconds. Any failure means offline."""
    req = urllib.request.Request(f"https://{host}/", method="HEAD")
    try:
        if opener is not None:
            opener(req, 10)
        else:
            with _opener(_Redirects()).open(req, timeout=10):
                pass
        return True
    except urllib.error.HTTPError:
        return True                      # it answered: that is online
    except (urllib.error.URLError, OSError, TimeoutError, ModelError):
        return False


def progress_line(done: int, total: int, width: int = 30) -> str:
    total = max(total, 1)
    pct = min(100, done * 100 // total)
    fill = min(width, done * width // total)
    return f"  [{'#' * fill}{'.' * (width - fill)}] {pct:3d}%  {human(done)} of {human(total)}"


def _tty_progress(done: int, total: int) -> None:
    sys.stderr.write("\r" + progress_line(done, total))
    if done >= total:
        sys.stderr.write("\n")
    sys.stderr.flush()


def download(paths: Paths, m: Model, *, opener: Optional[Opener] = None,
             progress: Callable[[int, int], None] = _tty_progress) -> Path:
    """Fetch ``m`` into ``<state>/models``, resuming a ``.part`` left by a break. Returns the checked file.
    The caller has already asked for the password (``model.fetch``)."""
    folder = models_dir(paths)
    folder.mkdir(parents=True, exist_ok=True)
    final, part = folder.joinpath(m.file), folder.joinpath(m.file + ".part")
    for p in (final, part):
        if p.is_symlink():
            raise ModelError(f"{p} is a symlink; remove it first")
    if final.exists() and final.stat().st_size == m.bytes and _sha256(final) == m.sha256:
        progress(m.bytes, m.bytes)
        return final
    have = part.stat().st_size if part.exists() else 0
    if have > m.bytes:
        part.unlink()
        have = 0
    free = shutil.disk_usage(folder).free
    if free < m.bytes - have + SPARE_DISK:
        raise ModelError(f"not enough disk space: {m.label} needs {human(m.bytes - have)} more and "
                         f"{human(free)} is free")
    redirects = _Redirects()
    req = urllib.request.Request(m.url, headers={"User-Agent": "kos-model/1", "Accept-Encoding": "identity"})
    if have:
        req.add_header("Range", f"bytes={have}-")
    log = AuditLog(paths)
    try:
        resp = opener(req, TIMEOUT) if opener is not None else _opener(redirects).open(req, timeout=TIMEOUT)
    except ModelError:
        log.record("net.model", "huggingface.co", "blocked")
        raise
    except urllib.error.HTTPError as e:
        log.record("net.model", "huggingface.co", "failed")
        if e.code == 416 and have == m.bytes:          # already complete
            resp = None
        else:
            raise ModelError(f"Hugging Face answered HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, TimeoutError):
        log.record("net.model", "huggingface.co", "failed")
        raise Offline("could not reach Hugging Face (is this computer online?)") from None
    announced = getattr(resp, "announced", "") or redirects.announced
    if announced and announced != m.sha256:
        log.record("net.model", "huggingface.co", "refused")
        raise ModelError("refused: Hugging Face announces a different file than the one KOS pinned "
                         f"({announced[:12]}... instead of {m.sha256[:12]}...); nothing was kept")
    h = hashlib.sha256()
    if resp is not None:
        status = getattr(resp, "status", 200)
        mode = "ab" if (have and status == 206) else "wb"
        if mode == "wb":
            have = 0
        else:
            with open(part, "rb") as f:
                for block in iter(lambda: f.read(CHUNK), b""):
                    h.update(block)
        done = have
        try:
            with open(part, mode) as out:
                while True:
                    block = resp.read(CHUNK)
                    if not block:
                        break
                    done += len(block)
                    if done > m.bytes:
                        raise ModelError("the download is larger than the pinned size; nothing was kept")
                    h.update(block)
                    out.write(block)
                    progress(done, m.bytes)
        except ModelError:
            part.unlink(missing_ok=True)
            log.record("net.model", "huggingface.co", "refused")
            raise
        except (OSError, TimeoutError):
            log.record("net.model", "huggingface.co", "failed")
            raise ModelError(f"the download stopped at {human(done)} of {human(m.bytes)}; "
                             "run the same command again to resume") from None
        finally:
            close = getattr(resp, "close", None)
            if close:
                close()
    else:
        with open(part, "rb") as f:
            for block in iter(lambda: f.read(CHUNK), b""):
                h.update(block)
    size = part.stat().st_size
    if size < m.bytes:
        log.record("net.model", "huggingface.co", "failed")
        raise ModelError(f"the download stopped at {human(size)} of {human(m.bytes)}; run the same command again to resume")
    if h.hexdigest() != m.sha256:
        part.unlink(missing_ok=True)
        log.record("net.model", "huggingface.co", "refused")
        raise ModelError("refused: the file does not match its pinned SHA-256; it was deleted")
    os.chmod(part, 0o644)
    os.replace(part, final)
    log.record("net.model", f"huggingface.co {m.file}", "allowed")
    return final


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def import_file(paths: Paths, m: Model, src: Path, progress: Callable[[int, int], None] = _tty_progress) -> Path:
    """Copy a model file from somewhere on this computer (a USB stick), checked against the same pin."""
    src = Path(src)
    if src.is_symlink() or not src.is_file():
        raise ModelError(f"{src} is not a regular file")
    if src.stat().st_size != m.bytes:
        raise ModelError(f"{src.name} is not {m.label}: the size is {src.stat().st_size} bytes, not {m.bytes}")
    folder = models_dir(paths)
    folder.mkdir(parents=True, exist_ok=True)
    part, final = folder.joinpath(m.file + ".part"), folder.joinpath(m.file)
    h, done = hashlib.sha256(), 0
    with open(src, "rb") as f, open(part, "wb") as out:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
            out.write(block)
            done += len(block)
            progress(done, m.bytes)
    if h.hexdigest() != m.sha256:
        part.unlink(missing_ok=True)
        raise ModelError("refused: the file does not match its pinned SHA-256; nothing was kept")
    os.chmod(part, 0o644)
    os.replace(part, final)
    return final


def fetch(paths: Paths, authority, m: Model, *, src: Optional[Path] = None, opener: Optional[Opener] = None,
          progress: Callable[[int, int], None] = _tty_progress) -> Path:
    """The password for ``model.fetch`` (naming the model, its size and where it comes from), then the download or
    the copy, then this model becomes the active one."""
    where = str(src) if src else "huggingface.co"
    with authority.authorize("model.fetch", f"{m.label}, {human(m.bytes)} from {where}"):
        pass
    path = import_file(paths, m, src, progress) if src else download(paths, m, opener=opener, progress=progress)
    _set_active(paths, m)
    return path


def remove(paths: Paths, authority) -> list[str]:
    with authority.authorize("model.remove", str(models_dir(paths))):
        pass
    gone = []
    for m in CATALOG:
        for name in (m.file, m.file + ".part"):
            p = models_dir(paths).joinpath(name)
            if p.exists() and not p.is_symlink():
                p.unlink()
                gone.append(name)
    _active_file(paths).unlink(missing_ok=True)
    return gone


# ---- the server -----------------------------------------------------------------------------------

def find_server() -> Optional[str]:
    env = os.environ.get("KOS_LLAMA_SERVER", "")
    if env:
        return env if os.path.isfile(env) and os.access(env, os.X_OK) else None
    for n in SERVER_NAMES:
        p = shutil.which(n)
        if p:
            return p
    for p in SERVER_PATHS:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def endpoint_url(port: int) -> str:
    return f"http://127.0.0.1:{port}/v1/chat/completions"


def server_command(server: str, model_file: Path, port: int, threads: int = 0) -> list[str]:
    """llama.cpp's server, bound to loopback only. ``--reasoning-budget 0`` turns Qwen's thinking mode off so a
    reply is the answer (the agent runner also strips a stray <think> block). ``-np 1``: one conversation at a time
    gets the whole computer. ``--cache-ram``: prompts already read are kept, so the agent and the quick assistant
    do not make each other start over. ``threads``: what ``tune`` found; 0 leaves it to llama.cpp."""
    return [server, "-m", str(model_file), "--host", "127.0.0.1", "--port", str(port), "-c", str(CTX), "-np", "1",
            "--cache-ram", str(CACHE_MIB), "--jinja", "--reasoning-budget", "0", "--alias", ALIAS,
            *(["-t", str(threads), "-tb", str(threads)] if threads else [])]


# ---- the fastest setting ---------------------------------------------------------------------------

def _tuned_file(paths: Paths) -> Path:
    return models_dir(paths).joinpath("tuned.json")


def cores() -> tuple[int, int]:
    """(processors this program may use, how many of them are not a second thread of the same core)."""
    mine = os.sched_getaffinity(0)
    whole = set()
    for cpu in mine:
        try:
            with open(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list", encoding="ascii") as f:
                whole.add(f.read().strip())
        except OSError:
            whole.add(str(cpu))
    return len(mine), len(whole)


def candidates(logical: int, physical: int) -> list[int]:
    """Thread counts worth trying. More is not always faster: memory is often the limit, and slow cores hold up
    fast ones."""
    half, most = physical // 2, physical - physical // 4
    return sorted({n for n in (half, most, physical, logical) if n >= 1})


def tuned_threads(paths: Paths, m: Model) -> int:
    """What ``tune`` found for this model on this computer, or 0."""
    try:
        d = json.loads(_tuned_file(paths).read_bytes())
        if d["sha256"] == m.sha256 and d["cpus"] == cores()[0] and type(d["threads"]) is int \
                and 1 <= d["threads"] <= d["cpus"]:
            return d["threads"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return 0


def _time_answer(port: int) -> int:
    """Milliseconds for a fixed job: read a page nobody asked before, then write ``TUNE_TOKENS`` tokens."""
    words = " ".join(f"{os.urandom(2).hex()} step" for _ in range(TUNE_WORDS))
    body = json.dumps({"prompt": words, "n_predict": TUNE_TOKENS, "ignore_eos": True, "cache_prompt": False}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/completion", data=body,
                                 headers={"Content-Type": "application/json"})
    began = time.monotonic_ns()
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=START_WAIT) as r:
            json.loads(r.read(1 << 20))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ModelError(f"the model server did not finish the speed test ({e})") from None
    return (time.monotonic_ns() - began) // 1_000_000


def tune(paths: Paths, authority, port: int = DEFAULT_PORT, *, server: Optional[str] = None,
         say: Callable[[str], None] = print, measure: Callable[[int], int] = _time_answer) -> int:
    """Try each thread count on the real model and keep the fastest for every later ``start``."""
    m, server = _ready(paths, server, port)
    if running(paths) is not None:
        raise ModelError("the model is running: stop it first (kos model stop), so nothing else slows the test down")
    logical, physical = cores()
    best, best_ms = 0, 0
    with authority.authorize("model.start", f"{m.label} on 127.0.0.1:{port}, to find its fastest setting"):
        for n in candidates(logical, physical):
            proc = _launch(paths, server, m, port, n, START_WAIT)
            try:
                measure(port)                                    # the first run also pays for loading: not counted
                ms = min(measure(port) for _ in range(TUNE_RUNS))
            finally:
                _halt(paths, proc)
            say(f"  {n} threads: {ms} ms")
            if not best or ms < best_ms:
                best, best_ms = n, ms
        atomic_write(_tuned_file(paths), json.dumps({"sha256": m.sha256, "cpus": logical, "threads": best}).encode(), 0o644)
    return best


def _halt(paths: Paths, proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    _pid_file(paths).unlink(missing_ok=True)


def running(paths: Paths) -> Optional[dict]:
    """The server KOS started, if it is still that process. A reused pid is not believed."""
    try:
        d = json.loads(_pid_file(paths).read_bytes())
        pid, port = int(d["pid"]), int(d["port"])
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmd = f.read().split(b"\0")
    except (OSError, ValueError, KeyError, TypeError):
        return None
    # the program KOS started is argv[0]; a script started through its #! line has the interpreter first
    if not cmd or d.get("exe") not in [c.decode("utf-8", "replace") for c in cmd[:2]]:
        return None
    return {"pid": pid, "port": port}


def _healthy(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.sendall(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            head = s.recv(64)
        return head.startswith(b"HTTP/1.") and b" 200" in head[:16]
    except OSError:
        return False


def _ready(paths: Paths, server: Optional[str], port: int) -> tuple[Model, str]:
    """The active model and the server program, or why there is none."""
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ModelError("the port must be 1024 to 65535")
    m = active(paths)
    if m is None:
        raise ModelError("no model is downloaded yet (run: kos model fetch)")
    server = server or find_server()
    if not server:
        raise ModelError("llama-server (from llama.cpp) is not installed. Install your distribution's llama.cpp "
                         "package, or put the binary at /opt/kos/llama/llama-server, then run: kos model start")
    return m, server


def _launch(paths: Paths, server: str, m: Model, port: int, threads: int, wait: int) -> subprocess.Popen:
    """Start the server and return once it answers."""
    log = open(models_dir(paths).joinpath("server.log"), "ab")
    try:
        proc = subprocess.Popen(server_command(server, models_dir(paths).joinpath(m.file), port, threads),
                                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True, close_fds=True)
    finally:
        log.close()
    atomic_write(_pid_file(paths), json.dumps({"pid": proc.pid, "port": port, "exe": server}).encode(), 0o600)
    deadline = time.monotonic_ns() + wait * 1_000_000_000
    while not _healthy(port):
        if proc.poll() is not None:
            _pid_file(paths).unlink(missing_ok=True)
            raise ModelError(f"the model server stopped while loading (see {models_dir(paths).joinpath('server.log')})")
        if time.monotonic_ns() > deadline:
            raise ModelError(f"the model server did not answer within {wait} seconds "
                             f"(see {models_dir(paths).joinpath('server.log')}); it is still loading or stuck")
        time.sleep(1)
    return proc


def start(paths: Paths, authority, port: int = DEFAULT_PORT, *, server: Optional[str] = None,
          wait: int = START_WAIT, say: Callable[[str], None] = print) -> str:
    """Run the active model on 127.0.0.1:``port`` and make it the ``kos ai`` endpoint. Returns the endpoint."""
    from . import ai, quickai
    m, server = _ready(paths, server, port)
    url = endpoint_url(port)
    with authority.authorize("model.start", f"{m.label} on 127.0.0.1:{port}") as grant:
        run = running(paths)
        if run is None:
            say(f"starting {m.label} on 127.0.0.1:{port} (loading the model can take a minute)")
            _launch(paths, server, m, port, tuned_threads(paths, m), wait)
            try:
                quickai.Client(port).read("")          # the command table, so the first question need not wait for it
            except quickai.QuickError:
                pass                                   # not needed to run: the first question reads it then
        elif run["port"] != port:
            raise ModelError(f"the model server is already running on port {run['port']}")
        ai.save(paths, url, "openai", ALIAS, "", grant)
    AuditLog(paths).record("model.start", f"{m.file} 127.0.0.1:{port}", "running")
    return url


def stop(paths: Paths, authority) -> bool:
    with authority.authorize("model.stop", "the local model server"):
        pass
    run = running(paths)
    _pid_file(paths).unlink(missing_ok=True)
    if run is None:
        return False
    try:
        os.kill(run["pid"], signal.SIGTERM)
    except ProcessLookupError:
        return False
    return True


def status(paths: Paths) -> list[str]:
    m = active(paths)
    lines = [f"model   : {m.label} ({human(m.bytes)}, SHA-256 checked) in {models_dir(paths)}" if m else
             "model   : none downloaded (run: kos model fetch)"]
    for c in CATALOG:
        part = models_dir(paths).joinpath(c.file + ".part")
        if part.exists():
            lines.append(f"partial : {c.label}, {human(part.stat().st_size)} of {human(c.bytes)} "
                         "(run kos model fetch again to resume)")
    srv = find_server()
    lines.append(f"server  : {srv}" if srv else "server  : llama-server not installed (install llama.cpp)")
    run = running(paths)
    lines.append(f"running : yes, pid {run['pid']}, {endpoint_url(run['port'])}" if run else "running : no (kos model start)")
    if m:
        n = tuned_threads(paths, m)
        lines.append(f"speed   : tuned, {n} threads" if n else "speed   : not tuned (kos model tune finds the fastest setting)")
    ram = total_ram_mib()
    lines.append(f"fits    : up to {pick(ram).label} for {ram // 1024} GB of memory; {quickest().label} is the quickest")
    return lines


# ---- the install step -----------------------------------------------------------------------------

def offer_at_setup(paths: Paths, authority, choice: str = "ask", *, ask: Callable[[str], str] = input,
                   tty: Optional[bool] = None, opener: Optional[Opener] = None, say: Callable[[str], None] = print,
                   start_server: bool = True,
                   progress: Callable[[int, int], None] = _tty_progress) -> str:
    """Called by ``kos setup`` after the password is chosen. Returns what happened: skipped | offline | fetched |
    started | failed. Never raises for a network problem: an install must not stop because the internet is down.

    ``choice``: ``ask`` (the default: offer the model that fits, Enter means yes), ``auto`` (no question), ``none``,
    ``best``, or a size name."""
    if choice == "none":
        return "skipped"
    tty = sys.stdin.isatty() if tty is None else tty
    m = quickest() if choice == "ask" else choose(choice)
    if choice == "ask":
        if not tty:
            say("Assistant model: skipped (no terminal to ask). Later: kos model fetch")
            return "skipped"
        say("")
        say("The built-in assistant can run on this computer, so it works with no internet and nothing you")
        say(f"ask it leaves the machine. KOS suggests the quickest one, {m.label}: {human(m.bytes)} download.")
        say("(More accurate and slower: kos model fetch --size best)")
        ans = ask("Download it now? [Y/n] ").strip().lower()
        if ans not in ("", "y", "yes"):
            say("Skipped. Later: kos model fetch")
            return "skipped"
    if not online(opener):
        say("Assistant model: skipped, this computer is offline. Later: kos model fetch "
            "(or kos model fetch --file PATH from a USB stick)")
        return "offline"
    try:
        fetch(paths, authority, m, opener=opener, progress=progress)
    except Offline:
        say("Assistant model: skipped, Hugging Face could not be reached. Later: kos model fetch")
        return "offline"
    except ModelError as e:
        say(f"Assistant model: not downloaded: {e}")
        return "failed"
    say(f"{m.label} downloaded and checked.")
    if not start_server:
        return "fetched"
    if not find_server():
        say("To use it, install llama.cpp (llama-server), then run: kos model start")
        return "fetched"
    if tty and ask("Start the assistant's model now? [Y/n] ").strip().lower() not in ("", "y", "yes"):
        say("Later: kos model start")
        return "fetched"
    try:
        url = start(paths, authority, say=say)
    except ModelError as e:
        say(f"The model is downloaded but did not start: {e}")
        return "fetched"
    say(f"The assistant now uses {m.label} at {url}.")
    return "started"


# ---- the command ----------------------------------------------------------------------------------

def add_parser(sub) -> None:
    s = sub.add_parser("model", help="the assistant's own model on this computer: status | list | fetch | start | tune | stop | remove")
    s.add_argument("action", choices=["status", "list", "fetch", "start", "tune", "stop", "remove"])
    s.add_argument("--size", default="auto", choices=("auto", "best") + SIZES,
                   help="fetch: which model (auto: the quickest; best: the most accurate that fits this computer)")
    s.add_argument("--file", help="fetch: take the model from this file instead of downloading it")
    s.add_argument("--port", type=int, default=DEFAULT_PORT, help="start, tune: the loopback port (default 8088)")


def cmd_model(args, paths: Paths) -> int:
    from .prompt import TTYPrompter
    from .auth import Authority
    if args.action == "status":
        print("\n".join(status(paths)))
        return 0
    if args.action == "list":
        fit = pick(total_ram_mib())
        for m in CATALOG:
            print(f"{'*' if m is fit else ' '} {m.size:9} {m.label:22} {human(m.bytes):>7}  {m.note}")
        print("\n* the most accurate that fits this computer (--size best). The first one is the quickest (--size auto).")
        print("Download one with: kos model fetch --size NAME")
        return 0
    authority = Authority(paths, TTYPrompter())
    try:
        if args.action == "fetch":
            m = choose(args.size)
            path = fetch(paths, authority, m, src=Path(args.file) if args.file else None)
            print(f"{m.label}: downloaded and checked ({path}). Next: kos model start")
            return 0
        if args.action == "tune":
            print(f"Fastest: {tune(paths, authority, args.port)} threads. Kept for every start. Next: kos model start")
            return 0
        if args.action == "start":
            print(f"The assistant now uses the model at {start(paths, authority, args.port)}")
            return 0
        if args.action == "stop":
            print("stopped" if stop(paths, authority) else "it was not running")
            return 0
        gone = remove(paths, authority)
        print(("removed: " + ", ".join(gone)) if gone else "nothing to remove")
        return 0
    except Offline as e:
        print(f"offline: {e}", file=sys.stderr)
        return 5
    except ModelError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
