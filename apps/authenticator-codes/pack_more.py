from __future__ import annotations
import qnum
import base64
import binascii
import hashlib
import hmac
import re
import struct
from ui import Message, Prompt, Screen
MAX_TEXT = 200

def clean(s, n: int=MAX_TEXT) -> str:
    """Printable text only (control characters dropped), bounded."""
    return ''.join((c for c in s if c.isprintable()))[:n].strip() if isinstance(s, str) else ''

def hotp(secret: bytes, counter: int, digits: int=6, algo: str='sha1') -> str:
    """RFC 4226. `algo` is sha1, sha256 or sha512 (RFC 6238 allows all three)."""
    if algo not in ('sha1', 'sha256', 'sha512') or not 1 <= digits <= 10 or counter < 0 or (not secret):
        raise ValueError('bad code settings')
    mac = hmac.new(secret, struct.pack('>Q', counter), getattr(hashlib, algo)).digest()
    o = mac[-1] & 15
    return str((int.from_bytes(mac[o:o + 4], 'big') & 2147483647) % qnum.power(10, digits)).zfill(digits)

def totp(secret: bytes, now: int, period: int=30, digits: int=6, algo: str='sha1') -> str:
    if period < 1 or period > 3600 or now < 0:
        raise ValueError('bad code settings')
    return hotp(secret, now // period, digits, algo)

def b32(text: str) -> bytes:
    """A base32 secret as people paste it (spaces, dashes, lower case, missing padding)."""
    if not isinstance(text, str) or len(text) > 200:
        raise ValueError('not a base32 secret')
    t = re.sub('[\\s-]', '', clean(text, 200)).upper()
    if not t or not re.fullmatch('[A-Z2-7]+=*', t):
        raise ValueError('not a base32 secret')
    try:
        return base64.b32decode(t + '=' * (-len(t) % 8))
    except (binascii.Error, ValueError):
        raise ValueError('not a base32 secret')

class AuthScreen(Screen):
    title = 'Authenticator Codes'
    help = 's new secret   + / - digits   p period   a algorithm   Esc back'

    def __init__(self, host, now=qnum.now):
        self.now, self.secret, self.digits, self.period, self.algo, self.msg = (now, None, 6, 30, 'sha1', '')
        self.label = ''

    def code(self):
        t = int(self.now())
        return (totp(self.secret, t, self.period, self.digits, self.algo), self.period - t % self.period)

    def render(self, w, h):
        out = ['', '  Codes are worked out here from a secret you type. The secret is NOT saved anywhere', '  (a clear-text vault must not hold one) and is forgotten when you leave.', '']
        if self.secret is None:
            out.append('  No secret yet. Press s and type the base32 key from the site.')
        else:
            c, left = self.code()
            out += [f"  {self.label or 'account'}", '', f'      {c[:len(c) // 2]} {c[len(c) // 2:]}', '', f'  changes in {left} s   ({self.digits} digits, {self.period} s, {self.algo})']
        return out + ['', '  ' + self.msg]

    def key(self, k):
        self.msg = ''
        if k == 'escape':
            return ('pop', None)
        if k == 's':
            return ('push', Prompt('Secret', 'Base32 secret (e.g. JBSWY3DPEHPK3PXP):', '', self._set, secret=True))
        if k == '+':
            self.digits = min(10, self.digits + 1)
        elif k == '-':
            self.digits = max(6, self.digits - 1)
        elif k == 'a':
            self.algo = {'sha1': 'sha256', 'sha256': 'sha512', 'sha512': 'sha1'}[self.algo]
        elif k == 'p':
            self.period = {30: 60, 60: 15, 15: 30}.get(self.period, 30)

    def _set(self, text):
        try:
            self.secret = b32(text)
            self.label = 'account ' + hashlib.sha256(self.secret).hexdigest()[:4]
        except ValueError as e:
            self.msg = str(e)
