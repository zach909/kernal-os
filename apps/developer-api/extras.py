from __future__ import annotations
import qnum
import urllib.error
import urllib.request
from records import Data, Field, RecordList, Spec
from ui import Confirm, Editor, ListNav, Message, Prompt, Screen, Store, TextInput, TextView, bar, now_stamp, table, wrap
API_SPEC = Spec('requests', 'API requests', 'request', [Field('name', 'Name', required=True), Field('method', 'Method', 'choice', ('GET', 'POST', 'PUT', 'PATCH', 'DELETE'), 'GET'), Field('url', 'URL', 'url', required=True), Field('headers', 'Headers (K: V per line)', 'long'), Field('body', 'Body', 'long'), Field('pick', 'Pick JSON path (a.b.0.c)')], list_cols=('name', 'method', 'url'), scope='Needs network permission. Sends exactly the request you wrote.')

def json_pick(obj, path: str):
    for part in [p for p in path.split('.') if p]:
        obj = obj[int(part)] if isinstance(obj, list) else obj[part]
    return obj

def snippets(r: dict) -> list:
    hs = [h.split(':', 1) for h in r.get('headers', '').replace('\\n', '\n').split('\n') if ':' in h]
    body = r.get('body', '').replace('\\n', '\n')
    curl = f"curl -X {r['method']} '{r['url']}'" + ''.join((f" -H '{k.strip()}: {v.strip()}'" for k, v in hs)) + (f" --data '{body}'" if body else '')
    py = ['import urllib.request', f"req = urllib.request.Request({r['url']!r}, method={r['method']!r}" + (f', data={body.encode()!r}' if body else '') + (f', headers={ {k.strip(): v.strip() for k, v in hs}!r}' if hs else '') + ')', 'print(urllib.request.urlopen(req).read().decode())']
    return ['curl:', '  ' + curl, '', 'python:'] + ['  ' + l for l in py]

class ApiTool(RecordList):

    def __init__(self, host, title='API'):
        super().__init__(Data(host, API_SPEC))
        self.title = title
        self.host = host
        self.help += '  S send  C code snippets'

    def key(self, k):
        cur = self.current()
        if k == 'S' and cur:
            return ('push', TextView('Response', self.send(cur)))
        if k == 'C' and cur:
            return ('push', TextView('Snippets', snippets(cur)))
        return super().key(k)

    def send(self, r: dict) -> list:
        hs = {k.strip(): v.strip() for k, v in (h.split(':', 1) for h in r.get('headers', '').replace('\\n', '\n').split('\n') if ':' in h)}
        body = r.get('body', '').replace('\\n', '\n').encode() or None
        req = urllib.request.Request(r['url'], data=body, headers=hs, method=r['method'])
        t = qnum.now()
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                status, hdrs, raw = (resp.status, dict(resp.headers), resp.read(100000))
        except urllib.error.HTTPError as e:
            status, hdrs, raw = (e.code, dict(e.headers), e.read(100000))
        except (urllib.error.URLError, OSError, ValueError) as e:
            return [f'request failed: {type(e).__name__} - does this app have network access?']
        text = raw.decode('utf-8', 'replace')
        out = [f'HTTP {status}   {int((qnum.now() - t) * 1000)} ms   {len(raw)} bytes', ''] + [f'{k}: {v}' for k, v in list(hdrs.items())[:12]] + ['']
        try:
            data = qnum.jloads(text)
            if r.get('pick'):
                try:
                    out += ['picked ' + r['pick'] + ':', qnum.jdumps(json_pick(data, r['pick']), indent=2)]
                except (KeyError, IndexError, ValueError, TypeError):
                    out.append(f"path {r['pick']} not found")
            else:
                out += qnum.jdumps(data, indent=2).split('\n')
        except ValueError:
            out += text.split('\n')
        return out[:400]
