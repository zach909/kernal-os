from __future__ import annotations
import qnum
import base64
import hashlib
import hmac
import os
import re
import struct
from ui import ListNav, Menu, Message, Prompt, Screen, Store, TextInput, TextView, now_stamp, table

def totp(secret_b32: str, t: qnum.Q | None=None, step: int=30, digits: int=6) -> str:
    key = base64.b32decode(secret_b32.upper() + '=' * (-len(secret_b32) % 8))
    counter = int((qnum.now() if t is None else t) // step)
    h = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    o = h[-1] & 15
    return str((struct.unpack('>I', h[o:o + 4])[0] & 2147483647) % qnum.power(10, digits)).zfill(digits)

def totp_ok(secret: str, code: str, t: qnum.Q | None=None, window: int=1) -> bool:
    now = qnum.now() if t is None else t
    return any((hmac.compare_digest(totp(secret, now + d * 30), code.strip()) for d in range(-window, window + 1)))

def new_secret() -> str:
    return base64.b32encode(os.urandom(10)).decode().rstrip('=')

def hash_password(pw: str, n: int=2 ** 14) -> dict:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=n, r=8, p=1, dklen=32)
    return {'salt': salt.hex(), 'hash': h.hex(), 'n': n}

def verify_password(pw: str, rec: dict) -> bool:
    h = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(rec['salt']), n=rec['n'], r=8, p=1, dklen=32)
    return hmac.compare_digest(h.hex(), rec['hash'])
DEFAULT_POLICY = {'min_length': 10, 'classes': 3, 'max_fails': 5, 'lock_seconds': 900}

def policy_problems(pw: str, pol: dict) -> list:
    out = []
    if len(pw) < pol['min_length']:
        out.append(f"at least {pol['min_length']} characters")
    cls = sum((bool(re.search(rx, pw)) for rx in ('[a-z]', '[A-Z]', '\\d', '[^\\w\\s]')))
    if cls < pol['classes']:
        out.append(f"mix at least {pol['classes']} of: lower, upper, digit, symbol")
    if pw.lower() in ('password', 'password1', 'qwerty123', 'letmein123'):
        out.append('too common')
    return out

class AuthSystem(Menu):
    """User registry with scrypt-hashed passwords, optional TOTP, lockout and
    a login simulator. Passwords are never stored or shown."""

    def __init__(self, host, title='Authentication'):
        self.host, self.st = (host, Store(host))
        self.users: dict = self.st.load('users', {})
        self.pol: dict = {**DEFAULT_POLICY, **self.st.load('policy', {})}
        self.n = int(self.st.load('scrypt_n', 2 ** 14))
        super().__init__(title, [('Add user', self.add), ('Login test (simulate)', self.login), ('Enable TOTP for a user', self.enable), ('Unlock a user', self.unlock), ('Users', self.listing), ('Policy', self.policy)], ['  Credential registry & login simulator (scrypt, TOTP, lockout).'])

    def save(self):
        self.st.save('users', self.users)

    def add(self):
        return ('push', Prompt('Add user', 'Username:', '', self._add_name))

    def _add_name(self, u):
        u = u.strip().lower()
        if not u or u in self.users:
            return ('push', Message('Add user', ['empty or existing username']))
        return ('push', Prompt('Add user', f'Password for {u}:', '', lambda p: self._add_pw(u, p), secret=True))

    def _add_pw(self, u, p):
        probs = policy_problems(p, self.pol)
        if probs:
            return ('push', Message('Rejected by policy', probs))
        self.users[u] = {'pw': hash_password(p, self.n), 'totp': '', 'fails': 0, 'locked_until': 0, 'created': now_stamp()}
        self.save()
        return ('push', Message('Add user', [f'{u} created']))

    def login(self):
        return ('push', Prompt('Login', 'Username:', '', lambda u: ('push', Prompt('Login', 'Password:', '', lambda p: self._login(u.strip().lower(), p), secret=True))))

    def _login(self, u, p):
        rec = self.users.get(u)
        if not rec:
            return ('push', Message('Login', ['denied']))
        if rec['locked_until'] > qnum.now():
            return ('push', Message('Login', [f"locked for another {int(rec['locked_until'] - qnum.now())}s"]))
        if not verify_password(p, rec['pw']):
            rec['fails'] += 1
            if rec['fails'] >= self.pol['max_fails']:
                rec['locked_until'] = qnum.now() + self.pol['lock_seconds']
                rec['fails'] = 0
            self.save()
            return ('push', Message('Login', ['denied']))
        if rec['totp']:
            return ('push', Prompt('Login', '6-digit code:', '', lambda c: self._login2(u, c)))
        rec['fails'] = 0
        self.save()
        return ('push', Message('Login', ['granted (password only - consider enabling TOTP)']))

    def _login2(self, u, code):
        rec = self.users[u]
        ok = totp_ok(rec['totp'], code)
        if not ok:
            rec['fails'] += 1
            self.save()
        return ('push', Message('Login', ['granted' if ok else 'denied']))

    def enable(self):
        return ('push', Prompt('TOTP', 'Username:', '', self._enable))

    def _enable(self, u):
        rec = self.users.get(u.strip().lower())
        if not rec:
            return ('push', Message('TOTP', ['no such user']))
        rec['totp'] = new_secret()
        self.save()
        return ('push', Message('TOTP enabled', [f"secret: {rec['totp']}", f"otpauth://totp/KOS:{u.strip().lower()}?secret={rec['totp']}&issuer=KOS", '', 'Add it to an authenticator app now; it is not shown again.']))

    def unlock(self):
        return ('push', Prompt('Unlock', 'Username:', '', self._unlock))

    def _unlock(self, u):
        rec = self.users.get(u.strip().lower())
        if rec:
            rec['locked_until'] = 0
            rec['fails'] = 0
            self.save()

    def listing(self):
        return ('push', TextView('Users', table([[u, 'yes' if r['totp'] else 'no', 'LOCKED' if r['locked_until'] > qnum.now() else 'ok', r['created']] for u, r in sorted(self.users.items())], ['user', 'totp', 'state', 'created']) if self.users else ['no users']))

    def policy(self):
        return ('push', Prompt('Policy', 'min_length classes max_fails lock_seconds:', ' '.join((str(self.pol[k]) for k in ('min_length', 'classes', 'max_fails', 'lock_seconds'))), self._policy))

    def _policy(self, v):
        try:
            a, b, c, d = (int(x) for x in v.split())
            if min(a, b, c, d) < 1 or b > 4:
                raise ValueError
            self.pol.update(min_length=a, classes=b, max_fails=c, lock_seconds=d)
            self.st.save('policy', self.pol)
        except ValueError:
            return ('push', Message('Policy', ['four positive numbers; classes at most 4']))
