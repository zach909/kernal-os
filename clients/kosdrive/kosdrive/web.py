"""The drive on this computer: a small server on 127.0.0.1 that a browser and a file manager can both open.

* A **browser** gets the folder's pages. This computer's browser runs them, so the graphics and the
  computing happen here; the KOS computer only hands over the file.
* A **file manager** gets WebDAV at the same address, so the folder can be mounted like any network drive.

Who can reach it: only programs on this computer, and only with the address's secret part (new every time).

What a page can reach: the files in its own folder (and below) on the drive. The browser refuses it every web
request to anywhere else, any change to the drive, and any file outside its folder. It is shown inside a frame
that only this server may fill, so it cannot send what it read away by "going to" another site either. Not
covered: WebRTC, which browsers have no switch for here (README, "What it does not do").
"""

from __future__ import annotations

import html
import mimetypes
import secrets
import threading
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlsplit
from xml.sax.saxutils import escape

from .drive import MAX_WRITE, Drive, Item, LinkDead, Refused

DAV_METHODS = "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY, PROPFIND, PROPPATCH, LOCK, UNLOCK"
PAGE_TYPES = ("text/html", "application/xhtml+xml")
FRAME = "kos-page"               # the query that marks "this is the page inside the frame"
MAX_XML = 1 << 20
# the types a browser needs right; everything else is asked of mimetypes, then sent as plain bytes
TYPES = {".html": "text/html", ".htm": "text/html", ".js": "text/javascript", ".mjs": "text/javascript",
         ".css": "text/css", ".json": "application/json", ".wasm": "application/wasm", ".svg": "image/svg+xml",
         ".txt": "text/plain", ".md": "text/plain", ".glsl": "text/plain", ".wgsl": "text/plain"}


def content_type(name: str) -> str:
    dot = name.rfind(".")
    kind = TYPES.get(name[dot:].lower()) if dot >= 0 else None
    kind = kind or mimetypes.guess_type(name)[0] or "application/octet-stream"
    return kind + "; charset=utf-8" if kind.startswith("text/") or kind == "application/json" else kind


def page_policy(folder_url: str) -> str:
    """What a file from the drive may do once this browser runs it. ``folder_url`` is its own folder."""
    here = f"{folder_url} data: blob:"
    return "; ".join((
        "default-src 'none'",
        f"script-src {here} 'unsafe-inline' 'unsafe-eval'", f"worker-src {here}",
        f"style-src {here} 'unsafe-inline'", f"img-src {here}", f"media-src {here}", f"font-src {here}",
        f"connect-src {here}", f"frame-src {folder_url}", "object-src 'none'", "base-uri 'none'",
        "form-action 'none'",
        "sandbox allow-scripts allow-pointer-lock allow-modals"))


def parse_range(text, size: int):
    """One ``bytes=a-b`` range as (start, length); None when there is none; "bad" when it cannot be met."""
    if not text or not text.startswith("bytes=") or "," in text:
        return None
    first, dash, last = text[6:].strip().partition("-")
    if not dash or not (first or last) or not all(p == "" or (p.isascii() and p.isdigit()) for p in (first, last)):
        return None
    if not first:
        n = min(int(last), size)
        return (size - n, n) if n else "bad"
    start, end = int(first), min(int(last), size - 1) if last else size - 1
    if start >= size:
        return "bad"
    return (start, end - start + 1) if end >= start else None


class DriveServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, drive: Drive, port: int = 0):
        self.drive = drive
        self.token = secrets.token_urlsafe(24)
        super().__init__(("127.0.0.1", port), Handler)
        self.port = self.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.url = f"{self.origin}/{self.token}/"
        self.ended = threading.Event()               # set when the link to the KOS computer is gone

    def handle_error(self, request, client_address):  # a browser that hangs up is not news
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "kosdrive"
    sys_version = ""
    timeout = 120

    def log_message(self, *_args):                    # the address holds the secret: never log it
        pass

    # ---- the door ---------------------------------------------------------------------------------
    def _enter(self):
        """The path on the drive this request is for, or None after answering no."""
        hosts = (f"127.0.0.1:{self.server.port}", f"localhost:{self.server.port}")
        if self.headers.get("Host") not in hosts:      # a web site that points its own name at 127.0.0.1
            return self._fail(403, "wrong address")
        rel = self._relative(self.path)
        if rel is None:
            return self._fail(404, "not found")
        if self.command not in ("GET", "HEAD") and (self.headers.get("Origin") or self.headers.get("Sec-Fetch-Site")):
            return self._fail(403, "a page cannot change the drive")
        return rel

    def _relative(self, url: str):
        try:
            path = unquote(urlsplit(url).path, errors="strict")
        except (UnicodeDecodeError, ValueError):
            return None
        token, _slash, rel = path.lstrip("/").partition("/")
        if not secrets.compare_digest(token.encode("utf-8"), self.server.token.encode("ascii")):
            return None
        rel = rel.rstrip("/")
        if any(p in ("", ".", "..") for p in rel.split("/")) and rel:
            return None
        return rel

    def _run(self, work) -> None:
        self._started = False
        self._body_read = False
        try:
            rel = self._enter()
            if rel is not None:
                work(rel)
        except (LinkDead, Refused) as e:
            if isinstance(e, LinkDead) or self.server.drive.dead:
                self.server.ended.set()
            if self._started:                          # part of a file went out: cut it, never end it as if whole
                self.close_connection = True
            else:
                self._fail(502 if isinstance(e, LinkDead) else 404 if str(e).endswith(": gone") else 409, str(e))
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    # ---- answers ----------------------------------------------------------------------------------
    def _head(self, code: int, kind: str, length: int, **extra) -> None:
        self._started = True
        self.send_response(code)
        if code not in (204, 304):
            self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")   # nothing from the drive stays on this computer
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-DNS-Prefetch-Control", "off")
        for k, v in extra.items():
            self.send_header(k.replace("_", "-"), v)
        if self._has_body() and not self._body_read:    # an unread body would be taken for the next request
            self.close_connection = True
            self.send_header("Connection", "close")
        self.end_headers()

    def send_header(self, keyword: str, value: str) -> None:
        """Every header goes through here: a line break in one would let a name write headers of its own. Names are
        already percent-encoded before they get this far; this holds even if one day a caller forgets."""
        super().send_header(keyword, str(value).replace("\r", "").replace("\n", ""))

    def _has_body(self) -> bool:
        return self.headers.get("Content-Length", "0") != "0" or "Transfer-Encoding" in self.headers

    def _send(self, code: int, kind: str, body: bytes, **extra) -> None:
        self._head(code, kind, len(body), **extra)
        if self.command != "HEAD":
            self.wfile.write(body)

    def _fail(self, code: int, why: str) -> None:
        self._send(code, "text/plain; charset=utf-8", (why + "\n").encode("utf-8", "replace"))

    def _none(self, code: int = 204, **extra) -> None:
        self._head(code, "text/plain", 0, **extra)

    def _body(self, limit: int):
        """The request's body, or None after answering that it is too big or malformed."""
        out = bytearray()
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            while True:
                line = self.rfile.readline(100).split(b";")[0].strip()
                try:
                    size = int(line, 16)
                except ValueError:
                    return self._fail(400, "bad body")
                if size < 0 or len(out) + size > limit:
                    return self._fail(413, f"larger than {limit >> 20} MiB")
                if size == 0:
                    while self.rfile.readline(1000).strip():
                        pass
                    break
                part = self.rfile.read(size)
                if len(part) != size:
                    raise ConnectionError
                out += part
                self.rfile.readline(4)
        else:
            text = self.headers.get("Content-Length", "0")
            if not (text.isascii() and text.isdigit()):
                return self._fail(400, "bad length")
            if int(text) > limit:
                return self._fail(413, f"larger than {limit >> 20} MiB")
            out = self.rfile.read(int(text))
            if len(out) != int(text):
                raise ConnectionError                  # cut off: nothing is saved
        self._body_read = True
        return bytes(out)

    def _href(self, rel: str, is_dir: bool = False) -> str:
        return f"/{self.server.token}/" + quote(rel) + ("/" if is_dir and rel else "")

    # ---- the browser ------------------------------------------------------------------------------
    def do_GET(self):
        self._run(self._get)

    do_HEAD = do_GET

    def _get(self, rel: str) -> None:
        drive, url = self.server.drive, urlsplit(self.path)
        item = drive.stat(rel)
        top = self._is_top(url.query)
        if item.is_dir:
            if not url.path.endswith("/"):
                return self._none(301, Location=self._href(rel, True))
            items = drive.list(rel)
            if top and url.query != "list" and any(i.name == "index.html" and not i.is_dir for i in items):
                return self._frame("index.html", rel or drive.folder)
            return self._listing(rel, items)
        name = rel.rpartition("/")[2]
        kind = content_type(name)
        if top and url.query != FRAME and kind.split(";")[0] in PAGE_TYPES:
            return self._frame(quote(name), name)
        if top and url.query == FRAME:                  # the page itself, outside its frame: put it back in
            return self._none(302, Location=self._href(rel))
        self._file(rel, item, kind)

    def _is_top(self, query: str) -> bool:
        """Is this a browser opening the address itself (not a frame, image, script or a file manager)? A browser
        that does not say what it wants the file for is given the frame too: the safe answer."""
        dest = self.headers.get("Sec-Fetch-Dest")
        if dest is None:
            return "text/html" in self.headers.get("Accept", "") and query != FRAME
        return dest == "document"

    def _file(self, rel: str, item: Item, kind: str) -> None:
        parent = rel.rpartition("/")[0]
        extra = {"Accept_Ranges": "bytes", "Last_Modified": formatdate(item.mtime, usegmt=True),
                 "Content_Security_Policy": page_policy(self.server.origin + self._href(parent, True))}
        if self.headers.get("Origin") == "null":        # a drive page asking for a file with fetch() or import
            extra["Access_Control_Allow_Origin"] = "null"
        span = parse_range(self.headers.get("Range"), item.size)
        if span == "bad":
            return self._none(416, Content_Range=f"bytes */{item.size}")
        start, length = span or (0, item.size)
        if span:
            extra["Content_Range"] = f"bytes {start}-{start + length - 1}/{item.size}"
        blocks = self.server.drive.read(rel, start, length) if self.command != "HEAD" else iter(())
        first = next(blocks, b"")                       # a refusal still gets a proper answer
        self._head(206 if span else 200, kind, length, **extra)
        self.wfile.write(first)
        for block in blocks:
            self.wfile.write(block)

    def _frame(self, src: str, title: str) -> None:
        body = (f"<!doctype html><meta charset=utf-8><title>{html.escape(title)}</title>"
                "<style>html,body,iframe{margin:0;border:0;width:100%;height:100%;display:block;overflow:hidden}</style>"
                f'<iframe src="{html.escape(src)}?{FRAME}" allow="fullscreen; autoplay" '
                'sandbox="allow-scripts allow-pointer-lock allow-modals"></iframe>'
                "<script>document.querySelector('iframe').focus()</script>").encode("utf-8")
        policy = (f"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                  f"frame-src {self.server.url}; frame-ancestors {self.server.origin}; base-uri 'none'; form-action 'none'")
        self._send(200, "text/html; charset=utf-8", body, Content_Security_Policy=policy)

    def _listing(self, rel: str, items: list) -> None:
        rows = []
        if rel:
            rows.append('<tr><td><a href="../?list">Up one folder</a><td>')
        for i in sorted(items, key=lambda i: (not i.is_dir, i.name.lower())):
            href = "./" + quote(i.name) + ("/" if i.is_dir else "")
            size = "folder" if i.is_dir else f"{i.size} bytes" if i.size < 4096 else f"{i.size >> 10} KiB"
            rows.append(f'<tr><td><a href="{html.escape(href)}">{html.escape(i.name)}</a><td>{size}')
        name = html.escape(self.server.drive.folder + ("/" + rel if rel else ""))
        body = ("<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'>"
                f"<title>{name}</title><style>:root{{color-scheme:light dark}}body{{font:16px system-ui,sans-serif;"
                "max-width:48rem;margin:2rem auto;padding:0 1rem}table{width:100%;border-collapse:collapse}"
                "td{padding:.5rem 0;border-bottom:1px solid #8884;overflow-wrap:anywhere}"
                "td+td{text-align:right;white-space:nowrap;padding-left:1rem}</style>"
                f"<h1>{name}</h1><table>{''.join(rows)}</table>"
                + ("" if items else "<p>This folder is empty. Put an HTML file in it on the KOS computer, then reload.")
                ).encode("utf-8")
        self._send(200, "text/html; charset=utf-8", body, Content_Security_Policy=(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"))

    # ---- the file manager (WebDAV, RFC 4918, the part a mounted drive uses) ------------------------
    def do_OPTIONS(self):
        self._run(lambda rel: self._none(200, DAV="1, 2", Allow=DAV_METHODS, MS_Author_Via="DAV"))

    def do_PROPFIND(self):
        self._run(self._propfind)

    def _propfind(self, rel: str) -> None:
        if self._body(MAX_XML) is None:                 # which properties were asked for: all of ours are sent
            return
        depth = self.headers.get("Depth", "infinity")
        if depth not in ("0", "1"):
            return self._fail(403, "one folder at a time")
        item = self.server.drive.stat(rel)
        out = [self._props(rel, item)]
        if depth == "1" and item.is_dir:
            out += [self._props(f"{rel}/{i.name}" if rel else i.name, i) for i in self.server.drive.list(rel)]
        self._multi(out)

    def _props(self, rel: str, i: Item) -> str:
        kind = "<D:resourcetype><D:collection/></D:resourcetype>" if i.is_dir else (
            f"<D:resourcetype/><D:getcontentlength>{i.size}</D:getcontentlength>"
            f"<D:getcontenttype>{escape(content_type(i.name))}</D:getcontenttype>")
        return (f"<D:response><D:href>{escape(self._href(rel, i.is_dir))}</D:href><D:propstat><D:prop>"
                f"<D:displayname>{escape(i.name or self.server.drive.folder)}</D:displayname>{kind}"
                f"<D:getlastmodified>{formatdate(i.mtime, usegmt=True)}</D:getlastmodified>"
                "<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/>"
                "</D:locktype></D:lockentry></D:supportedlock>"
                "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")

    def _multi(self, responses: list) -> None:
        body = '<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">' + "".join(responses) + "</D:multistatus>"
        self._send(207, "application/xml; charset=utf-8", body.encode("utf-8"))

    def do_PROPPATCH(self):
        self._run(self._proppatch)

    def _proppatch(self, rel: str) -> None:
        if self._body(MAX_XML) is not None:             # KOS keeps no extra properties: say so, do not pretend
            self._fail(403, "extra properties are not kept")

    def do_PUT(self):
        self._run(self._put)

    def _put(self, rel: str) -> None:
        if not rel or self.headers.get("Content-Range"):
            return self._fail(400, "whole files only")
        data = self._body(MAX_WRITE)
        if data is None:
            return
        self._none(201 if self.server.drive.write(rel, data) else 204)

    def do_DELETE(self):
        self._run(self._delete)

    def _delete(self, rel: str) -> None:
        if not rel:
            return self._fail(403, "the drive itself cannot be deleted")
        self.server.drive.remove(rel)
        self._none()

    def do_MKCOL(self):
        self._run(self._mkcol)

    def _mkcol(self, rel: str) -> None:
        if self._has_body():
            return self._fail(415, "no body expected")
        if not rel or self.server.drive.find(rel):
            return self._fail(405, "already exists")
        self.server.drive.mkdir(rel)
        self._none(201)

    def do_MOVE(self):
        self._run(self._move)

    def do_COPY(self):
        self._run(self._move)

    def _move(self, rel: str) -> None:
        drive, target = self.server.drive, urlsplit(self.headers.get("Destination", ""))
        if target.netloc and target.netloc != self.headers.get("Host"):
            return self._fail(502, "only within this drive")
        to = self._relative(target.path)
        if not rel or not to:
            return self._fail(403, "not possible")
        if to == rel or to.startswith(rel + "/"):
            return self._fail(403, "into itself")
        there = drive.find(to)
        if there and self.headers.get("Overwrite", "T").upper() == "F":
            return self._fail(412, "already exists")
        item = drive.stat(rel)
        if self.command == "COPY":
            if item.is_dir or (there and there.is_dir):
                return self._fail(403, "copy the files, not the folder")
            if item.size > MAX_WRITE:
                return self._fail(413, f"larger than {MAX_WRITE >> 20} MiB")
            drive.write(to, b"".join(drive.read(rel, 0, item.size)))
        else:
            if there:
                drive.remove(to)                        # to the trash, not gone
            drive.rename(rel, to)
        self._none(204 if there else 201)

    # One person, one connection: a lock is always given. It is there because Finder and Windows only write to a
    # drive that offers locks. What protects a file is the hash check on the KOS computer, not this.
    def do_LOCK(self):
        self._run(self._lock)

    def _lock(self, rel: str) -> None:
        if self._body(MAX_XML) is None:
            return
        if self.server.drive.read_only:
            return self._fail(403, "this drive was opened read-only")
        token = "urn:uuid:" + secrets.token_hex(16)
        body = ('<?xml version="1.0" encoding="utf-8"?><D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>'
                "<D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth>"
                f"<D:timeout>Second-3600</D:timeout><D:locktoken><D:href>{token}</D:href></D:locktoken>"
                f"<D:lockroot><D:href>{escape(self._href(rel))}</D:href></D:lockroot>"
                "</D:activelock></D:lockdiscovery></D:prop>").encode("utf-8")
        self._send(200, "application/xml; charset=utf-8", body, Lock_Token=f"<{token}>")

    def do_UNLOCK(self):
        self._run(lambda rel: self._none())
