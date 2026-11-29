from __future__ import annotations
import qnum
import base64
import binascii
import csv
import html
import io
import json
import re
import struct
import zlib
from collections import Counter
from xml.etree import ElementTree as ET
from ui import Editor, Menu, Message, Screen, TextView
MAXTEXT = 200000
MAXVAULT = 390000
MAXROWS, MAXCOLS = (5000, 100)
MAXPX = 65536

def put_safe(host, key: str, value: str) -> str:
    """Store in the vault if it fits; return a short status for the screen."""
    if len(value) > MAXVAULT:
        return 'too big to save'
    return f'saved {key}' if host.put(key, value) else 'could not save'

def chunk_lines(text: str, n: int=100) -> list:
    out = []
    for line in text.split('\n')[:4000]:
        out += [line[i:i + n] for i in range(0, len(line), n)] or ['']
    return out
_SIG = b'\x89PNG\r\n\x1a\n'

def png_encode(rows: list) -> bytes:
    """rows: list of rows of (r,g,b). 8-bit RGB PNG."""
    h, w = (len(rows), len(rows[0]))
    raw = b''.join((b'\x00' + bytes((v for px in r for v in px)) for r in rows))

    def chunk(t, d):
        return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 4294967295)
    return _SIG + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')

def png_decode(data: bytes) -> list:
    """-> rows of (r,g,b). 8-bit grey / RGB / RGBA, not interlaced; alpha is dropped. Raises ValueError."""
    if data[:8] != _SIG:
        raise ValueError('not a PNG file')
    pos, ihdr, idat = (8, None, [])
    while pos + 12 <= len(data):
        n, = struct.unpack('>I', data[pos:pos + 4])
        t, d = (data[pos + 4:pos + 8], data[pos + 8:pos + 8 + n])
        crc = data[pos + 8 + n:pos + 12 + n]
        if len(d) != n or len(crc) != 4 or struct.pack('>I', zlib.crc32(t + d) & 4294967295) != crc:
            raise ValueError('damaged PNG chunk')
        pos += 12 + n
        if t == b'IHDR':
            ihdr = d
        elif t == b'IDAT':
            idat.append(d)
        elif t == b'IEND':
            break
    if not ihdr or len(ihdr) != 13 or (not idat):
        raise ValueError('PNG has no header or no image data')
    w, h, depth, ct, _c, _f, interlace = struct.unpack('>IIBBBBB', ihdr)
    if depth != 8 or ct not in (0, 2, 6) or interlace:
        raise ValueError('only 8-bit grey/RGB/RGBA, non-interlaced PNG is supported')
    if w < 1 or h < 1 or w * h > MAXPX:
        raise ValueError(f'image must be at most {MAXPX} pixels')
    bpp = {0: 1, 2: 3, 6: 4}[ct]
    stride = w * bpp
    try:
        raw = zlib.decompressobj().decompress(b''.join(idat), (stride + 1) * h)
    except zlib.error:
        raise ValueError('damaged PNG data') from None
    if len(raw) != (stride + 1) * h:
        raise ValueError('PNG data has the wrong length')
    prev, out = (bytearray(stride), [])
    for y in range(h):
        ft, line = (raw[y * (stride + 1)], bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)]))
        for i in range(stride):
            a = line[i - bpp] if i >= bpp else 0
            b, c = (prev[i], prev[i - bpp] if i >= bpp else 0)
            if ft == 1:
                p = a
            elif ft == 2:
                p = b
            elif ft == 3:
                p = a + b >> 1
            elif ft == 4:
                pa, pb, pc = (abs(b - c), abs(a - c), abs(a + b - 2 * c))
                p = a if pa <= pb and pa <= pc else b if pb <= pc else c
            elif ft == 0:
                p = 0
            else:
                raise ValueError('unknown PNG filter')
            line[i] = line[i] + p & 255
        prev = line
        if ct == 0:
            out.append([(v, v, v) for v in line])
        else:
            out.append([tuple(line[i:i + 3]) for i in range(0, stride, bpp)])
    return out

def ppm_parse(text: str) -> list:
    """ASCII PPM (P3) text -> rows of (r,g,b). Raises ValueError."""
    toks = re.sub('#[^\\n]*', '', text).split()
    if len(toks) < 4 or toks[0] != 'P3':
        raise ValueError('expected ASCII PPM text starting with P3')
    try:
        w, h, mx = (int(toks[1]), int(toks[2]), int(toks[3]))
        vals = [int(t) for t in toks[4:4 + w * h * 3]] if 0 < w * h <= MAXPX else None
    except ValueError:
        raise ValueError('PPM numbers must be whole numbers') from None
    if vals is None or not 0 < mx < 65536 or len(vals) != w * h * 3 or (min(vals) < 0) or (max(vals) > mx):
        raise ValueError(f'PPM header/values are wrong (at most {MAXPX} pixels, values 0..maxval)')
    vals = [v * 255 // mx for v in vals]
    return [[tuple(vals[(y * w + x) * 3:(y * w + x) * 3 + 3]) for x in range(w)] for y in range(h)]

def ppm_text(rows: list) -> str:
    return f'P3\n{len(rows[0])} {len(rows)}\n255\n' + '\n'.join((' '.join((str(v) for px in r for v in px)) for r in rows)) + '\n'

def _cell(v) -> str:
    if v is None:
        return ''
    if isinstance(v, str):
        return v
    return qnum.jdumps(v, ensure_ascii=False)

def _unique(names: list) -> list:
    seen, out = (Counter(), [])
    for n in names:
        seen[n] += 1
        out.append(n if seen[n] == 1 else f'{n}_{seen[n]}')
    return out

def _check_rows(rows: list) -> list:
    if len(rows) > MAXROWS or any((len(r) > MAXCOLS for r in rows)):
        raise ValueError(f'at most {MAXROWS} rows and {MAXCOLS} columns')
    return rows

def _from_dicts(items: list) -> list:
    head: list = []
    for d in items:
        if not isinstance(d, dict):
            raise ValueError('expected an object per row')
        head += [k for k in d if k not in head]
    return _check_rows([head] + [[_cell(d.get(k)) for k in head] for d in items])

def rows_from(text: str, fmt: str) -> list:
    """Text in `fmt` -> rows (first row = header). Raises ValueError."""
    if len(text) > MAXTEXT:
        raise ValueError(f'input is longer than {MAXTEXT} characters')
    try:
        if fmt in ('csv', 'tsv'):
            rows = [r for r in csv.reader(io.StringIO(text), delimiter=',' if fmt == 'csv' else '\t') if r]
        elif fmt == 'json':
            data = qnum.jloads(text)
            if not isinstance(data, list):
                raise ValueError('expected a JSON array')
            if data and all((isinstance(r, list) for r in data)):
                rows = [[_cell(c) for c in r] for r in data]
            else:
                return _from_dicts(data)
        elif fmt == 'jsonl':
            return _from_dicts([qnum.jloads(l) for l in text.splitlines() if l.strip()])
        elif fmt == 'xml':
            if re.search('<!\\s*(DOCTYPE|ENTITY)', text, re.I):
                raise ValueError('DOCTYPE/ENTITY is not allowed')
            root = ET.fromstring(text)
            if root.tag != 'table':
                raise ValueError('expected a <table> element')
            items = [{f.get('name', ''): f.text or '' for f in r.findall('field')} for r in root.findall('row')]
            return _from_dicts(items)
        else:
            raise ValueError('unknown format ' + fmt)
    except (csv.Error, json.JSONDecodeError, ET.ParseError, RecursionError) as e:
        raise ValueError(f'cannot read {fmt}: {e}') from None
    return _check_rows(rows)

def rows_to(rows: list, fmt: str) -> str:
    if not rows:
        return ''
    if fmt in ('csv', 'tsv'):
        buf = io.StringIO()
        csv.writer(buf, delimiter=',' if fmt == 'csv' else '\t', lineterminator='\n').writerows(rows)
        return buf.getvalue()
    head = _unique([str(h) for h in rows[0]])
    recs = [dict(zip(head, r + [''] * (len(head) - len(r)))) for r in rows[1:]]
    if fmt == 'json':
        return qnum.jdumps(recs, indent=2, ensure_ascii=False) + '\n'
    if fmt == 'jsonl':
        return ''.join((qnum.jdumps(r, ensure_ascii=False) + '\n' for r in recs))
    if fmt == 'xml':
        bad = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]')
        esc = lambda s: html.escape(bad.sub('', s), quote=True)
        out = ['<?xml version="1.0" encoding="UTF-8"?>', '<table>']
        for r in recs:
            out.append('<row>' + ''.join((f'<field name="{esc(k)}">{esc(v)}</field>' for k, v in r.items())) + '</row>')
        return '\n'.join(out + ['</table>']) + '\n'
    raise ValueError('unknown format ' + fmt)
_URL_OK = ('http://', 'https://', 'mailto:')

def md_inline(s: str) -> str:
    """Escape everything, then add a few tags. Links only for http(s), mailto or relative paths."""

    def link(m):
        raw = html.unescape(m.group(2))
        low = re.sub('[\\x00-\\x20]', '', raw).lower()
        if low.startswith('//') or not (low.startswith(_URL_OK) or ':' not in low):
            return m.group(0)
        return f'<a href="{m.group(2)}" rel="noopener noreferrer">{m.group(1)}</a>'
    out = []
    for seg in re.split('(`[^`]+`)', s):
        if len(seg) > 2 and seg[0] == '`' and (seg[-1] == '`'):
            out.append('<code>' + html.escape(seg[1:-1]) + '</code>')
            continue
        e = html.escape(seg)
        e = re.sub('\\*\\*(.+?)\\*\\*', '<strong>\\1</strong>', e)
        e = re.sub('\\*(.+?)\\*', '<em>\\1</em>', e)
        out.append(re.sub('\\[([^\\]]+)\\]\\(([^)\\s]+)\\)', link, e))
    return ''.join(out)

def md_to_html(text: str) -> str:
    """Headings, paragraphs, lists, quotes, rules, code fences, bold/italic/code/links. No raw HTML ever."""
    if len(text) > MAXTEXT:
        raise ValueError(f'input is longer than {MAXTEXT} characters')
    out, para, lst, code = ([], [], None, None)

    def flush():
        nonlocal para, lst
        if para:
            out.append('<p>' + md_inline(' '.join(para)) + '</p>')
        if lst:
            out.append(f'</{lst}>')
        para, lst = ([], None)
    for line in text.splitlines():
        if code is not None:
            if line.strip().startswith('```'):
                out.append('<pre><code>' + html.escape('\n'.join(code)) + '</code></pre>')
                code = None
            else:
                code.append(line)
            continue
        s = line.strip()
        m, ul, ol = (re.match('(#{1,6})\\s+(.*)', s), re.match('[-*+]\\s+(.*)', s), re.match('\\d+[.)]\\s+(.*)', s))
        if s.startswith('```'):
            flush()
            code = []
        elif not s:
            flush()
        elif m:
            flush()
            out.append(f'<h{len(m.group(1))}>{md_inline(m.group(2))}</h{len(m.group(1))}>')
        elif re.fullmatch('(-{3,}|\\*{3,}|_{3,})', s):
            flush()
            out.append('<hr>')
        elif s.startswith('>'):
            flush()
            out.append('<blockquote>' + md_inline(s.lstrip('> ')) + '</blockquote>')
        elif ul or ol:
            kind = 'ul' if ul else 'ol'
            if lst != kind:
                flush()
                out.append(f'<{kind}>')
                lst = kind
            out.append('<li>' + md_inline((ul or ol).group(1)) + '</li>')
        else:
            if lst:
                flush()
            para.append(s)
    if code is not None:
        out.append('<pre><code>' + html.escape('\n'.join(code)) + '</code></pre>')
    flush()
    return '\n'.join(out) + '\n'

def _b64_dec(t: str) -> str:
    try:
        return base64.b64decode(''.join(t.split()), validate=True).decode('utf-8', 'replace')
    except (binascii.Error, ValueError):
        raise ValueError('not valid base64') from None

def _hex_dec(t: str) -> str:
    try:
        return bytes.fromhex(''.join(t.split())).decode('utf-8', 'replace')
    except ValueError:
        raise ValueError('not valid hex') from None

def _png_to_ppm(t: str) -> str:
    try:
        data = base64.b64decode(''.join(t.split()), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError('expected a base64-encoded PNG') from None
    return ppm_text(png_decode(data))

def _ppm_to_png(t: str) -> str:
    return base64.b64encode(png_encode(ppm_parse(t))).decode()
TABLES = ['csv', 'tsv', 'json', 'jsonl', 'xml']
CONVERSIONS: dict = {}
for _a in TABLES:
    for _b in TABLES:
        if _a != _b:
            CONVERSIONS[f'{_a} > {_b}'] = lambda t, a=_a, b=_b: rows_to(rows_from(t, a), b)
CONVERSIONS.update({'markdown > html': md_to_html, 'text > base64': lambda t: base64.b64encode(t[:MAXTEXT].encode()).decode(), 'base64 > text': _b64_dec, 'text > hex': lambda t: t[:MAXTEXT].encode().hex(), 'hex > text': _hex_dec, 'ppm (P3 text) > png (base64)': _ppm_to_png, 'png (base64) > ppm (P3 text)': _png_to_ppm})

def convert(name: str, text: str) -> str:
    if name not in CONVERSIONS:
        raise ValueError('unknown conversion')
    return CONVERSIONS[name](text)

def make_converter(host, entry) -> Screen:

    def result(ed, name):
        try:
            out = convert(name, ed.area.text)
        except ValueError as e:
            return ('push', Message('Cannot convert', [str(e)]))
        note = put_safe(host, 'last-output', out)
        return ('push', TextView(f'Result ({note})', chunk_lines(out)))

    def editor(name):
        hint = 'Ctrl-R convert'
        ed = Editor(name, host.get('input') or '', on_save=lambda t: host.put('input', t[:MAXVAULT]), extra_keys={'ctrl-r': lambda e, n=name: result(e, n)}, hint=hint)
        return ('push', ed)
    names = list(CONVERSIONS)
    return Menu('File Format Converter', [(n, lambda n=n: editor(n)) for n in names], ['Pick a conversion, paste text, Ctrl-R converts (Ctrl-S saves the input).', 'Text and small images only.'])
