from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R

def blog_index(items):
    live = sorted((r for r in items if r.get('status') == 'published'), key=lambda r: r.get('date') or '', reverse=True)
    return [f'{len(live)} published of {len(items)} post(s):', ''] + [f"  {r.get('date', '          ')}  {r.get('title', '?')}" for r in live]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
BLOG = _spec('blog', 'Blog Manager', 'post', 'title*; date: date; status: choice(draft|scheduled|published)=draft; tags: tags; body: long', status='status', done=('published',), list_cols=('title', 'date', 'status'), report=blog_index, report_label='Published index')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
