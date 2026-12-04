from __future__ import annotations
import qnum
import difflib
import hashlib
import re
from ui import Editor, ListNav, Menu, Message, Confirm, Prompt, Screen, Store, TextView, now_stamp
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

class RepoError(Exception):
    pass
MAX_FILES, MAX_FILE, MAX_REPO, MAX_COMMITS = (200, 100000, 1000000, 500)

def _h(s):
    return hashlib.sha256(s.encode('utf-8')).hexdigest()

def has_markers(t):
    L = t.split('\n')
    return any((x.startswith('<<<<<<< ') for x in L)) and any((x.startswith('>>>>>>> ') for x in L))

def _hunks(base, new):
    sm = difflib.SequenceMatcher(None, base, new, autojunk=False)
    return [(i1, i2, new[j1:j2]) for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != 'equal']

def _apply(hunks, base, s, e):
    out, pos = ([], s)
    for i1, i2, rep in hunks:
        out += base[pos:i1] + rep
        pos = i2
    return out + base[pos:e]

def merge3(base, a, b, la='ours', lb='theirs'):
    """Three-way line merge. Lists of lines in, (lines, number of conflicts) out."""
    ha, hb = (_hunks(base, a), _hunks(base, b))
    out, pos, i, j, nconf = ([], 0, 0, 0, 0)
    while i < len(ha) or j < len(hb):
        starts = [h[0] for h in ha[i:i + 1] + hb[j:j + 1]]
        s = e = min(starts)
        ca, cb, grow = ([], [], True)
        while grow:
            grow = False
            if i < len(ha) and ha[i][0] <= e:
                ca.append(ha[i])
                e = max(e, ha[i][1])
                i += 1
                grow = True
            if j < len(hb) and hb[j][0] <= e:
                cb.append(hb[j])
                e = max(e, hb[j][1])
                j += 1
                grow = True
        out += base[pos:s]
        pos = e
        va = _apply(ca, base, s, e) if ca else None
        vb = _apply(cb, base, s, e) if cb else None
        if va is None or vb is None or va == vb:
            out += va if va is not None else vb
        else:
            nconf += 1
            out += [f'<<<<<<< {la}', *va, '=======', *vb, f'>>>>>>> {lb}']
    return (out + base[pos:], nconf)

def tree_merge(base, ours, theirs):
    """Merge three {path: text} maps. Returns (result, conflicted paths); conflicts carry markers."""
    res, bad = ({}, [])
    for p in sorted(set(base) | set(ours) | set(theirs)):
        b, o, t = (base.get(p), ours.get(p), theirs.get(p))
        if o == t:
            r = o
        elif o == b:
            r = t
        elif t == b:
            r = o
        elif o is None or t is None:
            ol = o.split('\n') if o is not None else []
            tl = t.split('\n') if t is not None else []
            r = '\n'.join(['<<<<<<< ours', *ol, '=======', *tl, '>>>>>>> theirs'])
            bad.append(p)
        else:
            lines, n = merge3(b.split('\n') if b is not None else [], o.split('\n'), t.split('\n'))
            r = '\n'.join(lines)
            if n:
                bad.append(p)
        if r is not None:
            res[p] = r
    return (res, bad)

class Repo:

    def __init__(self, data=None):
        d = data if isinstance(data, dict) else {}

        def dct(k):
            v = d.get(k)
            return {a: b for a, b in v.items() if isinstance(a, str)} if isinstance(v, dict) else {}
        self.objects, self.branches, self.tags = (dct('objects'), dct('branches'), dct('tags'))
        self.work = {k: v for k, v in dct('work').items() if isinstance(v, str)}
        c = d.get('commits')
        self.commits = [x for x in c if isinstance(x, str)] if isinstance(c, list) else []
        self.head = d.get('head') if isinstance(d.get('head'), str) else 'main'
        self.detached = d.get('detached') if isinstance(d.get('detached'), str) else None
        self.merge = d.get('merge') if isinstance(d.get('merge'), str) else None
        if not self.detached and self.head not in self.branches:
            self.branches.setdefault(self.head or 'main', None)
            self.head = self.head or 'main'

    def to_data(self):
        return {'objects': self.objects, 'branches': self.branches, 'tags': self.tags, 'work': self.work, 'commits': self.commits, 'head': self.head, 'detached': self.detached, 'merge': self.merge}

    def obj(self, i):
        t = self.objects.get(i)
        if not isinstance(t, str) or _h(t) != i:
            raise RepoError(f'object {str(i)[:10]} is missing or corrupted - refusing to use it')
        return t

    def commit_data(self, cid):
        if cid not in self.commits:
            raise RepoError(f'unknown commit {str(cid)[:10]}')
        try:
            c = qnum.jloads(self.obj(cid))
        except ValueError:
            raise RepoError(f'commit {cid[:10]} is corrupted')
        if not (isinstance(c, dict) and isinstance(c.get('tree'), dict) and isinstance(c.get('parents'), list)):
            raise RepoError(f'commit {cid[:10]} is malformed')
        return c

    def files_of(self, cid):
        if cid is None:
            return {}
        return {p: self.obj(b) for p, b in self.commit_data(cid)['tree'].items()}

    def tip(self):
        return self.detached if not self.head else self.branches.get(self.head)

    def ancestors(self, cid):
        seen, st = (set(), [cid] if cid else [])
        while st:
            c = st.pop()
            if c in seen:
                continue
            seen.add(c)
            st += [p for p in self.commit_data(c)['parents'] if isinstance(p, str)]
        return seen

    def resolve(self, ref):
        ref = (ref or '').strip()
        if ref in ('', 'HEAD'):
            if self.tip() is None:
                raise RepoError('no commits yet')
            return self.tip()
        for m in (self.branches, self.tags):
            if ref in m:
                if m[ref] is None:
                    raise RepoError(f'{ref} has no commits')
                return m[ref]
        hit = [c for c in self.commits if len(ref) >= 4 and c.startswith(ref)]
        if len(hit) == 1:
            return hit[0]
        raise RepoError(f"no branch, tag or commit matches '{ref[:40]}'" if not hit else f"'{ref}' matches several commits")

    @staticmethod
    def check_path(p):
        if not (isinstance(p, str) and re.fullmatch('[A-Za-z0-9._/ -]{1,100}', p)) or '..' in p or p[0] in '/ .' or p.endswith(('/', ' ')) or ('//' in p):
            raise RepoError("path must be 1-100 of letters, digits, . _ - / space; no '..', no leading '/' or '.'")

    @staticmethod
    def check_name(n):
        if not (isinstance(n, str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,39}', n)) or '..' in n:
            raise RepoError('name must be 1-40 of letters, digits, . _ - and start with a letter or digit')

    def size(self):
        return sum(map(len, self.objects.values())) + sum(map(len, self.work.values()))

    def set_file(self, p, text):
        self.check_path(p)
        if not isinstance(text, str) or '\x00' in text:
            raise RepoError('text files only (no NUL characters)')
        if len(text) > MAX_FILE:
            raise RepoError(f'file too large (limit {MAX_FILE} characters)')
        if p not in self.work and len(self.work) >= MAX_FILES:
            raise RepoError(f'too many files (limit {MAX_FILES})')
        if self.size() - len(self.work.get(p, '')) + len(text) > MAX_REPO:
            raise RepoError('repository size limit reached')
        self.work[p] = text

    def del_file(self, p):
        if p not in self.work:
            raise RepoError('no such file')
        del self.work[p]

    def status(self):
        base = self.files_of(self.tip())
        w = self.work
        return {'added': sorted(set(w) - set(base)), 'deleted': sorted(set(base) - set(w)), 'modified': sorted((p for p in w if p in base and w[p] != base[p])), 'conflicts': sorted((p for p in w if has_markers(w[p])))}

    def dirty(self):
        return any((self.status()[k] for k in ('added', 'deleted', 'modified')))

    def commit(self, msg, author, when):
        msg, author = ((msg or '').strip(), (author or '').strip())
        if not msg or len(msg) > 500:
            raise RepoError('message required (max 500 characters)')
        if not author or len(author) > 60 or '\n' in author:
            raise RepoError('author required (max 60 characters, one line)')
        if self.detached:
            raise RepoError('detached HEAD: make a branch first (Branches and tags)')
        if self.status()['conflicts']:
            raise RepoError('resolve the conflict markers first')
        if len(self.commits) >= MAX_COMMITS:
            raise RepoError(f'history limit reached ({MAX_COMMITS} commits)')
        tip = self.tip()
        tree = {p: _h(t) for p, t in self.work.items()}
        if not self.merge and tip and (tree == self.commit_data(tip)['tree']):
            raise RepoError('nothing to commit')
        if not self.merge and tip is None and (not tree):
            raise RepoError('nothing to commit')
        new = {_h(t): t for t in self.work.values()}
        parents = [x for x in (tip, self.merge) if x]
        body = qnum.jdumps({'tree': tree, 'parents': parents, 'msg': msg, 'author': author, 'time': str(when)[:40]}, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
        cid = _h(body)
        if sum((len(v) for k, v in new.items() if k not in self.objects)) + len(body) + sum(map(len, self.objects.values())) > MAX_REPO:
            raise RepoError('repository size limit reached')
        self.objects.update(new)
        self.objects[cid] = body
        self.commits.append(cid)
        self.branches[self.head] = cid
        self.merge = None
        return cid

    def log(self, limit=100):
        tip = self.tip()
        anc = self.ancestors(tip) if tip else set()
        return [c for c in reversed(self.commits) if c in anc][:limit]

    def diff_files(self, old, new, limit=2000):
        out = []
        for p in sorted(set(old) | set(new)):
            if old.get(p) == new.get(p):
                continue
            a = old[p].split('\n') if p in old else []
            b = new[p].split('\n') if p in new else []
            out += list(difflib.unified_diff(a, b, f'a/{p}' if p in old else '/dev/null', f'b/{p}' if p in new else '/dev/null', lineterm='', n=3))
            if len(out) > limit:
                return out[:limit] + ['... diff truncated']
        return out

    def diff_work(self):
        return self.diff_files(self.files_of(self.tip()), self.work)

    def diff_commit(self, cid):
        ps = self.commit_data(cid)['parents']
        return self.diff_files(self.files_of(ps[0]) if ps else {}, self.files_of(cid))

    def checkout(self, ref):
        cid = self.resolve(ref)
        if self.dirty() or self.merge:
            raise RepoError('uncommitted changes: commit them or restore the files first')
        files = self.files_of(cid)
        if ref.strip() in self.branches:
            self.head, self.detached = (ref.strip(), None)
        else:
            self.head, self.detached = ('', cid)
        self.work = files
        return f"now on {self.head or 'detached ' + cid[:8]}"

    def restore(self, path, ref=''):
        files = self.files_of(self.resolve(ref))
        if path in files:
            self.work[path] = files[path]
        elif path in self.work:
            del self.work[path]
        else:
            raise RepoError('file is in neither the commit nor the working tree')

    def branch(self, name, ref=''):
        self.check_name(name)
        if name in self.branches or len(self.branches) >= 50:
            raise RepoError('branch exists or too many branches (limit 50)')
        self.branches[name] = self.resolve(ref)

    def delete_branch(self, name):
        if name == self.head or name not in self.branches:
            raise RepoError('cannot delete the current or an unknown branch')
        del self.branches[name]

    def tag(self, name, ref=''):
        self.check_name(name)
        if name in self.tags or len(self.tags) >= 100:
            raise RepoError('tag exists (tags never move) or too many tags (limit 100)')
        self.tags[name] = self.resolve(ref)

    def revert(self, ref, author, when):
        cid = self.resolve(ref)
        ps = self.commit_data(cid)['parents']
        if len(ps) > 1:
            raise RepoError('cannot revert a merge commit')
        if self.dirty() or self.merge:
            raise RepoError('uncommitted changes: commit them first')
        res, bad = tree_merge(self.files_of(cid), self.files_of(self.tip()), self.files_of(ps[0]) if ps else {})
        if res == self.work and (not bad):
            raise RepoError('nothing to revert (already undone?)')
        self.work = res
        if bad:
            return f"conflicts in {', '.join(bad)}: fix the markers, then commit"
        msg = 'Revert: ' + self.commit_data(cid)['msg'].split('\n')[0][:200]
        return 'reverted as ' + self.commit(msg, author, when)[:8]

    def merge_branch(self, ref, author, when):
        other = self.resolve(ref)
        tip = self.tip()
        if self.dirty() or self.merge:
            raise RepoError('uncommitted changes: commit them first')
        if self.detached:
            raise RepoError('detached HEAD: check out a branch to merge into')
        if tip is None:
            self.branches[self.head] = other
            self.work = self.files_of(other)
            return 'fast-forwarded'
        mine, theirs = (self.ancestors(tip), self.ancestors(other))
        if other in mine:
            return 'already up to date'
        if tip in theirs:
            self.branches[self.head] = other
            self.work = self.files_of(other)
            return 'fast-forwarded'
        common = mine & theirs
        base = self.files_of(max(common, key=self.commits.index)) if common else {}
        res, bad = tree_merge(base, self.files_of(tip), self.files_of(other))
        self.work = res
        if bad:
            self.merge = other
            return f"CONFLICTS in {', '.join(bad)}: fix the markers, then commit"
        self.merge = other
        return 'merged as ' + self.commit(f'Merge {str(ref).strip()[:40]}', author, when)[:8]

    def verify(self):
        bad = [f'object {i[:10]} does not match its hash' for i, t in sorted(self.objects.items()) if not isinstance(t, str) or _h(t) != i]
        for c in self.commits:
            try:
                for b in self.commit_data(c)['tree'].values():
                    self.obj(b)
            except RepoError as e:
                bad.append(str(e))
        return bad

    def shared_records(self):
        tip = self.tip()
        branch = self.head or 'detached'
        return [{'path': p, 'text': t[:SHARED_TEXT], 'branch': branch} for p, t in sorted(self.files_of(tip).items())] if tip else []

def publish_repos(host, repo):
    """Mirror the current branch's committed files into the shared 'repos' folder (one record per path)."""
    try:
        d = qnum.jloads(host.get('records', 'repos') or 'null')
    except (ValueError, TypeError):
        d = None
    old = {r.get('path'): r.get('_id') for r in (d.get('items') if isinstance(d, dict) and isinstance(d.get('items'), list) else []) if isinstance(r, dict)}
    nxt = d.get('next') if isinstance(d, dict) and isinstance(d.get('next'), int) else 1
    items = []
    for r in repo.shared_records():
        i = old.get(r['path'])
        if not isinstance(i, int):
            i, nxt = (nxt, nxt + 1)
        items.append({**r, '_id': i, '_at': now_stamp()})
    return bool(host.put('records', qnum.jdumps({'next': nxt, 'items': items}, separators=(',', ':'), ensure_ascii=False), 'repos'))

class VC(Menu):

    def __init__(self, host):
        self.host, self.st, self.note = (host, Store(host), '')
        self.repo = Repo(self.st.load('repo'))
        super().__init__('Version Control', [('Files (add, edit, delete)', self.files), ('Status', self.show_status), ('Commit', self.commit), ('Log', self.log), ('Diff against last commit', lambda: _tv('Diff', self.repo.diff_work() or ['no changes'])), ('Branches and tags', self.refs), ('Checkout a branch, tag or commit', lambda: self.ask('Checkout', 'Branch, tag or commit id:', lambda r: self.do(self.repo.checkout, r))), ('Restore a file from the last commit', lambda: self.ask('Restore', 'File path:', lambda p: self.do(self.repo.restore, p))), ('Revert a commit', lambda: self.ask('Revert', 'Commit id or tag:', lambda r: self.do(self.repo.revert, r, self.author(), now_stamp()))), ('Merge a branch into this one', lambda: self.ask('Merge', 'Branch, tag or commit id:', lambda r: self.do(self.repo.merge_branch, r, self.author(), now_stamp()))), ('Verify every object (hashes)', lambda: self.do(lambda: 'repository OK' if not self.repo.verify() else 'PROBLEMS: ' + '; '.join(self.repo.verify()[:3]))), ('About and limits', self.about)])

    def ask(self, title, label, fn, initial=''):
        return _ask(title, label, fn, initial)

    def author(self):
        return self.host.get('author') or 'me'

    def render(self, w, h):
        r = self.repo
        s = r.status()
        self.intro = [f"  on {r.head or 'detached ' + str(r.tip())[:8]}  commits {len(r.commits)}  changed {len(s['added']) + len(s['modified']) + len(s['deleted'])}" + (f"  CONFLICTS {len(s['conflicts'])}" if s['conflicts'] else '') + ('  (merge pending: commit to finish)' if r.merge else '')]
        if self.note:
            self.intro.append('  ' + self.note[:w - 4])
        return super().render(w, h)

    def key(self, k):
        self.note = '' if k in ('up', 'down') else self.note
        return super().key(k)

    def save(self):
        ok = self.st.save('repo', self.repo.to_data())
        if ok and self.repo.tip():
            publish_repos(self.host, self.repo)
        return ok

    def do(self, fn, *a):
        try:
            msg = fn(*a)
        except RepoError as e:
            self.note = str(e)
            return None
        if not self.save():
            self.note = 'could not save: ' + (self.host.error or 'vault refused')
        elif isinstance(msg, str):
            self.note = msg
        return None

    def save_file(self, p, t):
        return self.do(self.repo.set_file, p, t)

    def files(self):
        r = self.repo

        def rows():
            s = r.status()
            return [('A ' if p in s['added'] else 'M ' if p in s['modified'] else '  ') + p for p in sorted(r.work)]

        def edit(i):
            ns = sorted(r.work)
            return _edit(ns[i], r.work[ns[i]], lambda t, p=ns[i]: self.save_file(p, t)) if ns else None

        def new(i):

            def got(p):
                try:
                    r.check_path(p)
                except RepoError as e:
                    return ('push', Message('Not allowed', [str(e)]))
                return _edit(p, r.work.get(p, ''), lambda t: self.save_file(p, t))
            return _ask('New file', 'Path (e.g. notes/todo.txt):', got)

        def rm(i):
            ns = sorted(r.work)
            if ns:
                self.do(r.del_file, ns[i])
        return ('push', Lister('Files', rows, {'enter': edit, 'a': new, 'd': rm}, 'Enter edit  a add  d delete from working copy (restore brings it back)', '(no files: press a)'))

    def show_status(self):
        s = self.repo.status()
        lines = [f"on {self.repo.head or 'detached'}"] + [f"{k}: {', '.join(s[k])}" for k in ('added', 'modified', 'deleted', 'conflicts') if s[k]]
        return _tv('Status', lines if len(lines) > 1 else lines + ['clean'])

    def commit(self):
        return _ask('Commit', 'Message:', lambda m: _ask('Commit', 'Author:', lambda a: (self.host.put('author', a[:60]), self.do(self.repo.commit, m, a, now_stamp()))[1], self.author()))

    def log(self):
        r = self.repo

        def rows():
            out = []
            for c in r.log():
                d = r.commit_data(c)
                out.append(f"{c[:8]} {d.get('time', '')} {d.get('author', '')}: {(str(d.get('msg', '')).splitlines()[0][:50] if d.get('msg') else '')}" + ('  (merge)' if len(d['parents']) > 1 else ''))
            return out

        def show(i):
            ids = r.log()
            if not ids:
                return None
            try:
                d = r.commit_data(ids[i])
                body = r.diff_commit(ids[i])
            except RepoError as e:
                return ('push', Message('Refused', [str(e)]))
            return _tv(ids[i][:8], [f'commit {ids[i]}', f"author {d.get('author')}", f"time   {d.get('time')}", '', *str(d.get('msg', '')).split('\n'), '', *body])
        return ('push', Lister('Log', rows, {'enter': show}, 'Enter show commit', '(no commits yet)'))

    def refs(self):
        r = self.repo

        def items():
            return [('branch', n) for n in sorted(r.branches)] + [('tag', n) for n in sorted(r.tags)]

        def rows():
            return [('* ' if k == 'branch' and n == r.head else '  ') + f"{k} {n} -> {str((r.branches if k == 'branch' else r.tags)[n])[:8]}" for k, n in items()]

        def co(i):
            it = items()
            if it:
                self.do(r.checkout, it[i][1])
                return ('pop', None)

        def rm(i):
            it = items()
            if it and it[i][0] == 'branch':
                self.do(r.delete_branch, it[i][1])
        return ('push', Lister('Branches and tags', rows, {'n': lambda i: _ask('New branch', 'Name (starts at the current commit):', lambda n: self.do(r.branch, n)), 't': lambda i: _ask('New tag', 'Name:', lambda n: self.do(r.tag, n)), 'c': co, 'd': rm}, 'n branch  t tag  c checkout  d delete branch'))

    def about(self):
        return ('push', Message('Version Control', ['A local, single-user history of text files kept in the vault. Objects are named by the SHA-256 of their content and re-checked on every read; a corrupted object is refused.', f'Limits: {MAX_FILES} files, {MAX_FILE} characters per file, {MAX_COMMITS} commits, about {MAX_REPO // 1000} KB in all.', 'Merge is a line-based three-way merge with conflict markers. No remotes: nothing is pushed or pulled, and it cannot read your real files; paste text in.', "The committed files of the current branch are shared read-only with Code Review, Config Editor and Build Planner (folder 'repos')."]))
