from __future__ import annotations
import qnum
import re
from ui import Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextInput, TextView, now_stamp, table
RBAC_SAMPLE = '# role NAME: [inherits A, B;] allow p1, p2; deny p3\nrole viewer: allow doc:read, report:read\nrole editor: inherits viewer; allow doc:write; deny doc:delete\nrole admin: allow *\n# user NAME: role, role\nuser ann: viewer, editor\nuser bob: admin\n'

def parse_rbac(text: str) -> tuple[dict, dict]:
    roles, users = ({}, {})
    for raw in text.split('\n'):
        line = raw.split('#')[0].strip()
        m = re.match('^role\\s+([\\w.-]+)\\s*:\\s*(.*)$', line)
        if m:
            r = {'inherits': [], 'allow': [], 'deny': []}
            for part in m.group(2).split(';'):
                k, _, v = part.strip().partition(' ')
                if k in r:
                    r[k] += [x.strip() for x in v.split(',') if x.strip()]
            roles[m.group(1)] = r
            continue
        m = re.match('^user\\s+([\\w.@-]+)\\s*:\\s*(.*)$', line)
        if m:
            users[m.group(1)] = [x.strip() for x in m.group(2).split(',') if x.strip()]
    return (roles, users)

def _pmatch(pat: str, action: str) -> bool:
    return pat == '*' or pat == action or (pat.endswith(':*') and action.startswith(pat[:-1]))

def role_closure(roles: dict, name: str, seen=None) -> list:
    seen = seen if seen is not None else []
    if name in seen or name not in roles:
        return seen
    seen.append(name)
    for p in roles[name]['inherits']:
        role_closure(roles, p, seen)
    return seen

def check(roles: dict, users: dict, user: str, action: str) -> tuple[bool, str]:
    if user not in users:
        return (False, f"unknown user '{user}'")
    chain = []
    for r in users[user]:
        chain += [x for x in role_closure(roles, r) if x not in chain]
    allow = deny = None
    for r in chain:
        for pat in roles[r]['deny']:
            if _pmatch(pat, action):
                deny = deny or f"role '{r}' denies {pat}"
        for pat in roles[r]['allow']:
            if _pmatch(pat, action):
                allow = allow or f"role '{r}' allows {pat}"
    if deny:
        return (False, deny + ' (deny overrides allow)')
    if allow:
        return (True, allow)
    return (False, 'no role grants it (default deny)' + ('' if chain else '; user has no roles'))

class RbacApp(Menu):

    def __init__(self, host, title='Access control'):
        self.host, self.st = (host, Store(host))
        self.src = self.st.load('policy', RBAC_SAMPLE)
        super().__init__(title, [('Edit policy', self.edit), ('Can USER do ACTION?', self.ask), ('Who can do ACTION?', self.who), ('Effective permissions of a user', self.effective), ('Review: users with wildcard access', self.review)], ['  Roles, inheritance, deny-overrides. Default deny.'])

    def edit(self):
        return ('push', Editor('Policy', self.src, on_save=self._save, hint='role / user lines'))

    def _save(self, t):
        self.src = t
        self.st.save('policy', t)

    def ask(self):
        return ('push', Prompt('Check', 'user action  (e.g. ann doc:delete):', '', self._ask))

    def _ask(self, v):
        p = v.split()
        if len(p) != 2:
            return ('push', Message('Check', ['format: user action']))
        roles, users = parse_rbac(self.src)
        ok, why = check(roles, users, p[0], p[1])
        return ('push', Message('ALLOW' if ok else 'DENY', [f'{p[0]} -> {p[1]}', why]))

    def who(self):
        return ('push', Prompt('Who', 'action:', '', lambda a: ('push', TextView('Who can ' + a, [u for u in parse_rbac(self.src)[1] if check(*parse_rbac(self.src), u, a.strip())[0]] or ['nobody']))))

    def effective(self):
        return ('push', Prompt('Effective', 'user:', '', self._eff))

    def _eff(self, u):
        roles, users = parse_rbac(self.src)
        u = u.strip()
        if u not in users:
            return ('push', Message('Effective', ['unknown user']))
        chain = []
        for r in users[u]:
            chain += [x for x in role_closure(roles, r) if x not in chain]
        return ('push', TextView(u, [f"roles (with inheritance): {', '.join(chain)}", '', *(f'allow {p}   [{r}]' for r in chain for p in roles[r]['allow']), *(f'deny  {p}   [{r}]' for r in chain for p in roles[r]['deny'])]))

    def review(self):
        roles, users = parse_rbac(self.src)
        return ('push', TextView('Wildcard access', [f"{u}: {', '.join(rs)}" for u, rs in users.items() if check(roles, users, u, 'anything:at-all')[0]] or ['nobody has wildcard access']))
