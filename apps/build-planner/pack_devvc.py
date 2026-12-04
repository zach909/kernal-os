from __future__ import annotations
import qnum
from packkit import shared_items
from ui import Editor, ListNav, Menu, Message, Confirm, Prompt, Screen, TextView
SHARED_TEXT = 50000

def _tv(title, lines):
    return ('push', TextView(title, list(lines)[:5000]))

def _ask(title, label, done, initial=''):
    return ('push', Prompt(title, label, initial, done))

def _edit(title, text, save, numbers=True):
    return ('push', Editor(title, text, save, numbers=numbers))

class Lister(Screen):
    """A cursor list; `keys` maps a key to fn(selected_index) -> Action."""

    def __init__(self, title, rows, keys, help, empty='(nothing here)'):
        self.title, self.rows, self.keys_, self.help, self.empty = (title, rows, keys, help, empty)
        self.nav, self.msg = (ListNav(0), '')

    def render(self, w, h):
        rows = self.rows()
        self.nav.resize(len(rows))
        top, end = self.nav.window(h - 1)
        return [('> ' if i == self.nav.sel else '  ') + rows[i][:w - 4] for i in range(top, end)] or ['  ' + self.empty]

    def status(self):
        return self.msg or self.help

    def key(self, k):
        if self.nav.key(k):
            return None
        if k == 'escape':
            return ('pop', None)
        fn = self.keys_.get(k)
        if fn:
            self.msg = ''
            return fn(self.nav.sel)

def _shared_files(host):
    """Records of the shared 'repos' folder as {label: text}; (files, granted-or-empty flag)."""
    out = {}
    for r in shared_items(host, 'repos'):
        p, t = (r.get('path'), r.get('text'))
        if isinstance(p, str) and isinstance(t, str):
            out[f"{r.get('branch', '')}:{p}"[:80]] = t[:SHARED_TEXT]
    return out

def _pick_shared(host, what, on_text):
    files = _shared_files(host)
    if not files:
        return ('push', Message('Shared files', ['No files from Version Control are readable here.', 'Either Version Control has not committed anything yet, or access was not granted (kos grant APP repos --level read). You can still paste text into ' + what + '.']))
    names = sorted(files)
    return ('push', Lister('Files from Version Control', lambda: names, {'enter': lambda i: ('pop', lambda: on_text(names[i], files[names[i]]))}, 'Enter pick   Esc back'))

def parse_rules(text):
    """'target: dep dep @3  # comment' lines -> ({target: {deps, dur, line}}, errors)."""
    g, errs = ({}, [])
    if len(text) > 200000:
        return ({}, ['rules too large (200 KB limit)'])
    edges = 0
    for n, raw in enumerate(text.split('\n')[:5000], 1):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        name, colon, rest = line.partition(':')
        name = name.strip()
        if not colon or not name or len(name.split()) != 1 or (len(name) > 100):
            errs.append(f"line {n}: expected 'target: dep dep @duration'")
            continue
        deps, dur = ([], qnum.Q(1, 1))
        for t in rest.split():
            if t.startswith('@'):
                try:
                    dur = qnum.Q(t[1:])
                except ValueError:
                    dur = -1
                if not 0 <= dur <= qnum.Q(1000000, 1):
                    errs.append(f'line {n}: bad duration {t[:20]!r}')
                    dur = qnum.Q(1, 1)
            elif len(t) > 100:
                errs.append(f'line {n}: name too long')
            else:
                deps.append(t)
        if name in g:
            errs.append(f'line {n}: duplicate target {name}')
            continue
        edges += len(deps)
        if edges > 5000 or len(g) >= 2000:
            return ({}, errs + [f'line {n}: too large (2000 targets, 5000 dependencies)'])
        g[name] = {'deps': list(dict.fromkeys(deps)), 'dur': dur, 'line': n}
    return (g, errs)

def find_cycle(g):
    color = {}
    for s in g:
        if color.get(s):
            continue
        color[s] = 1
        path, st = ([s], [iter(g[s]['deps'])])
        while st:
            for d in st[-1]:
                if d not in g:
                    continue
                c = color.get(d, 0)
                if c == 1:
                    return path[path.index(d):] + [d]
                if c == 0:
                    color[d] = 1
                    path.append(d)
                    st.append(iter(g[d]['deps']))
                    break
            else:
                color[path.pop()] = 2
                st.pop()
    return None

def needed(g, goal):
    seen, st = (set(), [goal])
    while st:
        t = st.pop()
        if t in seen or t not in g:
            continue
        seen.add(t)
        st += g[t]['deps']
    return {t: g[t] for t in g if t in seen}

def plan(g):
    """Waves (parallel groups), critical path and totals for an acyclic graph; {'cycle': [...]} if cyclic."""
    cyc = find_cycle(g)
    if cyc:
        return {'cycle': cyc}
    pos = {t: i for i, t in enumerate(g)}
    indeg = {t: len({d for d in g[t]['deps'] if d in g}) for t in g}
    rev = {}
    for t in g:
        for d in set(g[t]['deps']):
            if d in g:
                rev.setdefault(d, []).append(t)
    wave, waves, finish, pred = ([t for t in g if indeg[t] == 0], [], {}, {})
    while wave:
        waves.append(wave)
        nxt = []
        for t in wave:
            ds = [d for d in g[t]['deps'] if d in g]
            best = max(ds, key=lambda d: (finish[d], -pos[d]), default=None)
            finish[t] = g[t]['dur'] + (finish[best] if best else 0)
            pred[t] = best
            for r in rev.get(t, []):
                indeg[r] -= 1
                if indeg[r] == 0:
                    nxt.append(r)
        wave = sorted(nxt, key=pos.get)
    end = max(finish, key=lambda t: (finish[t], -pos[t]), default=None)
    path = []
    while end:
        path.append(end)
        end = pred[end]
    return {'cycle': None, 'waves': waves, 'order': [t for w in waves for t in w], 'critical': path[::-1], 'critical_time': max(finish.values(), default=0), 'serial_time': sum((v['dur'] for v in g.values()))}

def rebuild_set(g, changed):
    """Targets that must rebuild when the named files/targets change, in build order; plus unknown names."""
    names = set(g) | {d for v in g.values() for d in v['deps']}
    unknown = sorted((c for c in changed if c not in names))
    rev = {}
    for t, v in g.items():
        for d in v['deps']:
            rev.setdefault(d, []).append(t)
    hit, st = (set(), [c for c in changed if c in names])
    while st:
        for r in rev.get(st.pop(), []):
            if r not in hit:
                hit.add(r)
                st.append(r)
    p = plan(g)
    order = p['order'] if not p.get('cycle') else sorted(g)
    return ([t for t in order if t in hit], unknown)

def _fmt(x):
    return f'{x:g}'
SAMPLE_RULES = 'app: main.o util.o lib.a @2\nmain.o: main.c util.h @3\nutil.o: util.c util.h @2\nlib.a: util.o @1\ntest: app @4\n'

def _bp_app(host, entry):

    def rules():
        g, errs = parse_rules(host.get('rules') or SAMPLE_RULES)
        return (g, errs)

    def bad(errs):
        return _tv('Rules', ['Fix these first:', *errs[:30]])

    def show(goal=''):
        g, errs = rules()
        if errs:
            return bad(errs)
        goal = goal.strip()
        if goal:
            if goal not in g:
                return ('push', Message('Unknown target', [f"'{goal[:40]}' is not a target"]))
            g = needed(g, goal)
        p = plan(g)
        if p['cycle']:
            return _tv('Plan', ['CYCLE: ' + ' -> '.join(p['cycle']), 'No build order exists until it is broken.'])
        out = ['BUILD ORDER: ' + '  '.join(p['order']), '']
        out += [f"wave {i}: {'  '.join(w)}" + ('   (can run in parallel)' if len(w) > 1 else '') for i, w in enumerate(p['waves'], 1)]
        out += ['', 'CRITICAL PATH: ' + ' -> '.join(p['critical']), f"shortest possible time {_fmt(p['critical_time'])} (serial {_fmt(p['serial_time'])}); this plans only, nothing is run"]
        return _tv('Plan', out)

    def impact(txt):
        g, errs = rules()
        if errs:
            return bad(errs)
        r, unk = rebuild_set(g, txt.split())
        return _tv('Rebuild', [f'{len(r)} target(s) rebuild:', *r] + ([f"unknown names: {', '.join(unk)}"] if unk else []))
    return Menu('Build Planner', [('Edit rules', lambda: _edit('Rules', host.get('rules') or SAMPLE_RULES, lambda t: host.put('rules', t[:200000]))), ('Pick rules from a Version Control file', lambda: _pick_shared(host, 'the rules', lambda lab, t: _edit('Rules', t, lambda x: host.put('rules', x[:200000])))), ('Plan everything', lambda: show()), ('Plan one target (and what it needs)', lambda: _ask('Plan', 'Target:', show)), ('What rebuilds if these change?', lambda: _ask('Rebuild', 'Changed files/targets (space separated):', impact)), ('About and limits', lambda: ('push', Message('Build Planner', ["Rules look like 'target: dep dep @seconds' (# comments). Files that are not targets are sources. It computes order, parallel waves, the critical path and rebuild impact. It never runs a build or a command."])))])
