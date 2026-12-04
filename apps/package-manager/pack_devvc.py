from __future__ import annotations
import qnum
import re
from ui import Editor, ListNav, Menu, Message, Confirm, Prompt, Screen, Store, TextView

def _tv(title, lines):
    return ('push', TextView(title, list(lines)[:5000]))

def _ask(title, label, done, initial=''):
    return ('push', Prompt(title, label, initial, done))

def _edit(title, text, save, numbers=True):
    return ('push', Editor(title, text, save, numbers=numbers))
_SEMVER = re.compile('^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)(?:-((?:0|[1-9]\\d*|\\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\\.(?:0|[1-9]\\d*|\\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\\+([0-9a-zA-Z-]+(?:\\.[0-9a-zA-Z-]+)*))?$')
_PART = re.compile('^[v=]*(\\d+|[xX*])(?:\\.(\\d+|[xX*]))?(?:\\.(\\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\\+[0-9A-Za-z.-]+)?$')

def parse_version(s):
    """'1.2.3-rc.1+build' -> (1, 2, 3, ('rc', '1')). Strict semver 2.0.0; ValueError otherwise."""
    m = _SEMVER.match(s.strip()) if isinstance(s, str) and len(s) <= 100 else None
    if not m:
        raise ValueError(f'not a semantic version: {str(s)[:40]!r}')
    return (int(m[1]), int(m[2]), int(m[3]), tuple(m[4].split('.')) if m[4] else ())

def vkey(v):
    """Sort key implementing semver precedence (build metadata is ignored by parse_version)."""
    if isinstance(v, str):
        v = parse_version(v)
    return (v[0], v[1], v[2], 1 if not v[3] else 0, tuple(((0, int(i), '') if i.isdigit() else (1, 0, i) for i in v[3])))

def compare(a, b):
    ka, kb = (vkey(a), vkey(b))
    return (ka > kb) - (ka < kb)

def _partial(s):
    m = _PART.match(s)
    if not m:
        raise ValueError(f'bad version in range: {s[:30]!r}')
    n = [None if x is None or x in 'xX*' else int(x) for x in m.groups()[:3]]
    if n[0] is None:
        n = [None] * 3
    elif n[1] is None:
        n[2] = None
    pre = ()
    if m[4] and None not in n:
        pre = tuple(m[4].split('.'))
        if any((not p or (p.isdigit() and len(p) > 1 and (p[0] == '0')) for p in pre)):
            raise ValueError(f'bad pre-release in range: {s[:30]!r}')
    return (n, pre)
_ANY = (('>=', (0, 0, 0, ())),)
_NONE = (('<', (0, 0, 0, ('0',))),)

def _desugar(op, s):
    n, pre = _partial(s)
    M, m, p = n
    z = lambda a, b=None, c=None, pr=(): (a, b or 0, c or 0, pr)
    if M is None:
        return list(_NONE if op in ('>', '<') else _ANY)
    full = (M, m, p, pre) if p is not None else None
    if op in ('', '='):
        if m is None:
            return [('>=', z(M)), ('<', z(M + 1))]
        if p is None:
            return [('>=', z(M, m)), ('<', z(M, m + 1))]
        return [('=', full)]
    if op == '^':
        lo = full or z(M, m)
        if m is None or M > 0:
            hi = z(M + 1)
        elif p is None or m > 0:
            hi = z(0, m + 1)
        else:
            hi = z(0, 0, p + 1)
        return [('>=', lo), ('<', hi)]
    if op == '~':
        return [('>=', full or z(M, m)), ('<', z(M, m + 1) if m is not None else z(M + 1))]
    if op == '>':
        return [('>', full)] if full else [('>=', z(M + 1) if m is None else z(M, m + 1))]
    if op == '>=':
        return [('>=', full or z(M, m))]
    if op == '<':
        return [('<', full or z(M, m))]
    return [('<=', full)] if full else [('<', z(M + 1) if m is None else z(M, m + 1))]

def parse_range(s):
    """A range string -> list of comparator sets (OR of ANDs). ValueError if malformed."""
    if not isinstance(s, str) or len(s) > 200:
        raise ValueError('range too long')
    sets = []
    for part in s.split('||')[:20]:
        part = part.strip()
        h = re.fullmatch('(\\S+)\\s+-\\s+(\\S+)', part)
        if part in ('', '*', 'x', 'X'):
            cs = list(_ANY)
        elif h:
            (M, m, p), pre = _partial(h[1])
            lo = [] if M is None else [('>=', (M, m or 0, p or 0, pre if p is not None else ()))]
            cs = lo + (_desugar('<=', h[2]) if _partial(h[2])[0][0] is not None else [])
        else:
            toks = re.sub('(>=|<=|>|<|=|\\^|~>|~)\\s+', '\\1', part).split()
            if len(toks) > 10:
                raise ValueError('too many comparators')
            cs = []
            for t in toks:
                m = re.match('^(>=|<=|>|<|=|\\^|~>?|)(.*)$', t)
                cs += _desugar('~' if m[1] == '~>' else m[1], m[2])
        sets.append(cs)
    return sets

def satisfies(version, rng, include_pre=False):
    v = parse_version(version)
    k = vkey(v)
    for cs in parse_range(rng):
        ok = True
        for op, c in cs:
            ck = vkey(c)
            ok = ok and {'>=': k >= ck, '<=': k <= ck, '>': k > ck, '<': k < ck, '=': k == ck}[op]
        if ok and v[3] and (not include_pre) and (not any((c[3] and c[:3] == v[:3] for _, c in cs))):
            ok = False
        if ok:
            return True
    return False

def load_index(text):
    """JSON {name: {version: {dep: range}}} -> (index, errors)."""
    if len(text) > 200000:
        return ({}, ['index too large (200 KB limit)'])
    try:
        d = qnum.jloads(text)
    except (ValueError, RecursionError) as e:
        return ({}, [f'index is not valid JSON: {e}'])
    if not isinstance(d, dict) or len(d) > 200:
        return ({}, ['index must be an object of at most 200 packages'])
    errs = []
    for name, vs in d.items():
        if not isinstance(vs, dict) or len(vs) > 100:
            errs.append(f'{name}: versions must be an object (at most 100)')
            continue
        for v, deps in vs.items():
            try:
                parse_version(v)
            except ValueError:
                errs.append(f'{name}@{v}: not a semantic version')
            if not isinstance(deps, dict) or len(deps) > 50:
                errs.append(f'{name}@{v}: dependencies must be an object')
                continue
            for dn, dr in deps.items():
                try:
                    parse_range(dr)
                except (ValueError, TypeError):
                    errs.append(f'{name}@{v}: bad range for {dn}: {str(dr)[:30]!r}')
    return ({} if errs else d, errs)

def parse_roots(text):
    out, errs = ([], [])
    for n, raw in enumerate(text.split('\n')[:200], 1):
        line = raw.split('#')[0].strip()
        if not line:
            continue
        name, _, r = line.partition(' ')
        try:
            parse_range(r.strip())
        except ValueError as e:
            errs.append(f'line {n}: {e}')
            continue
        out.append((name, r.strip()))
    return (out, errs)

class _Limit(Exception):
    pass

def resolve(index, roots, max_steps=20000):
    """Backtracking resolver, newest version first, one version per package.
    Returns {"ok", "chosen", "lock" (lines), "problems" (lines)}."""
    vers = {n: sorted(v, key=vkey, reverse=True) for n, v in index.items()}
    steps, fails = ([0], [])

    def note(depth, msg):
        if not fails or depth >= fails[0][0]:
            fails[:] = [(depth, msg)]

    def go(chosen, cons, order):
        name = next((n for n in order if n not in chosen), None)
        if name is None:
            return chosen
        steps[0] += 1
        if steps[0] > max_steps:
            raise _Limit()
        wants = '; '.join((f'{r} (from {w})' for r, w in cons[name]))
        if name not in index:
            note(len(chosen), f"package '{name}' is not in the index; wanted: {wants}")
            return None
        cands = [v for v in vers[name] if all((satisfies(v, r) for r, _ in cons[name]))]
        if not cands:
            note(len(chosen), f"no version of {name} satisfies all of: {wants}. Available: {', '.join(vers[name]) or 'none'}")
            return None
        for v in cands:
            nch, ncons, ok = ({**chosen, name: v}, {k: list(x) for k, x in cons.items()}, True)
            for dn, dr in index[name][v].items():
                ncons.setdefault(dn, []).append((dr, f'{name}@{v}'))
                if dn in nch and (not satisfies(nch[dn], dr)):
                    note(len(chosen), f"{name}@{v} needs {dn} {dr} but {dn}@{nch[dn]} is already chosen ({'; '.join((f'{r} from {w}' for r, w in cons.get(dn, [])))})")
                    ok = False
                    break
            if ok:
                r = go(nch, ncons, order + [d for d in index[name][v] if d not in order])
                if r is not None:
                    return r
        return None
    cons = {}
    for n, r in roots:
        cons.setdefault(n, []).append((r, '(root)'))
    if not roots:
        return {'ok': True, 'chosen': {}, 'lock': ['(nothing requested)'], 'problems': []}
    if len(roots) > 100:
        return {'ok': False, 'chosen': {}, 'lock': [], 'problems': ['too many root requirements (100)']}
    try:
        res = go({}, cons, list(dict.fromkeys((n for n, _ in roots))))
    except _Limit:
        return {'ok': False, 'chosen': {}, 'lock': [], 'problems': [f'gave up after {max_steps} steps: the search is too large']}
    if res is None:
        return {'ok': False, 'chosen': {}, 'lock': [], 'problems': ['CONFLICT: ' + (fails[0][1] if fails else 'no solution')]}
    lock = [f'{n} {v}' + (f"   requires {', '.join((f'{d} {r}' for d, r in sorted(index[n][v].items())))}" if index[n][v] else '') for n, v in sorted(res.items())]
    return {'ok': True, 'chosen': res, 'lock': lock, 'problems': []}
SAMPLE_INDEX = qnum.jdumps({'app-lib': {'1.0.0': {'util': '^1.0.0'}, '2.0.0': {'util': '^2.0.0'}}, 'util': {'1.0.0': {}, '1.4.2': {}, '2.0.0-beta.1': {}, '2.0.0': {'core': '~1.2.0'}}, 'core': {'1.2.0': {}, '1.2.9': {}, '1.3.0': {}}}, indent=1)

def _pm_app(host, entry):
    st = Store(host)

    def get(k, d):
        return host.get(k) or d

    def edit(title, key, dflt):
        return lambda: _edit(title, get(key, dflt), lambda t: host.put(key, t[:200000]))

    def run():
        idx, errs = load_index(get('index', SAMPLE_INDEX))
        roots, rerrs = parse_roots(get('roots', 'app-lib ^1.0.0\n'))
        if errs or rerrs:
            return _tv('Resolve', ['Cannot resolve:', *errs[:20], *rerrs[:20]])
        r = resolve(idx, roots)
        host.put('lock', '\n'.join(r['lock']))
        return _tv('Resolve', (['RESOLVED (newest versions that satisfy every constraint):'] if r['ok'] else []) + r['problems'] + r['lock'] + ['', 'Nothing was downloaded or installed.'])

    def check(txt):
        v, _, r = txt.strip().partition(' ')
        try:
            return _tv('Satisfies?', [f"{v}  vs  '{r.strip()}'  ->  {('YES' if satisfies(v, r.strip()) else 'NO')}"])
        except ValueError as e:
            return ('push', Message('Not understood', [str(e)]))

    def cmp_(txt):
        p = txt.split()
        try:
            c = compare(p[0], p[1])
            return _tv('Compare', [f"{p[0]} {('<' if c < 0 else '>' if c > 0 else '=')} {p[1]}"])
        except (ValueError, IndexError) as e:
            return ('push', Message('Not understood', [str(e) or 'give two versions']))
    return Menu('Package Manager', [('Package index (JSON: name -> version -> deps)', edit('Index', 'index', SAMPLE_INDEX)), ("What I want (one 'name range' per line)", edit('Requirements', 'roots', 'app-lib ^1.0.0\n')), ('Resolve and show lock listing', run), ('Does a version satisfy a range?', lambda: _ask('Satisfies', 'version range  (e.g. 1.4.2 ^1.2.0 || >=3):', check)), ('Compare two versions', lambda: _ask('Compare', 'two versions, e.g. 1.0.0-rc.1 1.0.0:', cmp_)), ('About and limits', lambda: ('push', Message('Package Manager', ['Semantic versions and ranges, plus a dependency resolver over an index YOU paste. It cannot download, install or look anything up: there is no network.', 'One version per package; newest first with backtracking. Ranges: ^ ~ >= <= < > = *, x-ranges, hyphen, ||. Pre-releases match only a range that names the same major.minor.patch.'])))])
