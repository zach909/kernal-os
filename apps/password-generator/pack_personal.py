from __future__ import annotations
import qnum
import secrets
from ui import Message, Prompt, Screen, wrap
AMBIG = set('Il1O0o')
CLASSES = {'lower': 'abcdefghijklmnopqrstuvwxyz', 'upper': 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'digits': '0123456789', 'symbols': '!@#$%^&*()-_=+[]{};:,.?/'}
WORDS = 'able acid aged also area army atom aunt back bake bald band bank barn base bath bead beam bean bear beef bell belt bend bike bird\nblue boat bold bolt bone book boot born bowl brim bulb burn cafe cake calm camp cane card cart cave chef chip city clay clip club coal coat\ncode coin cold cook cool cord corn cost crab crew crop cube curl dark dash dawn deck deep deer desk dice dish dive dock door dove down draw\ndrum dust duty each earn east easy edge fair farm fast fawn fern film fish flag flat flax flip foam fold folk food ford fork form fort frog\nfuel gale game gate gear gift glad glow goat gold golf gown grab gray grid grin gulf hail half hall hand harp hawk heap helm herb hill hint\nhome hood hook hope horn hull hunt idea inch iron isle jade jazz jolly jump keen kelp kind king kite knit lace lake lamp land lane lark leaf\nlend lens lily lime line lion list loaf lock loft long loop lost loud luck lump lush mail main male malt mane maps mark mast meal melt mesh\nmild mill mint mist moat moon moss moth nail navy neat nest nine node note oath oats oval oven pace pack page palm park path peak pear pine\npink plum pond pool port pump quay quiz race rain ramp reed ribs rice ride ring rock roof root rope rose ruby rush sage sail salt sand seal\nseed shed ship silk slim snow soap sock soil song soup spin spur star stem swan tail tank tape teal tent tide tile tint toad tool tour tree\ntrim tuba tune twin vase veil vest vine wade wake wall warm wave west wind wing wolf wood wool yarn yoke zero zest zinc'.split()
SEPS = ('-', '.', '_', ' ')

def pool_of(lower=True, upper=True, digits=True, symbols=True, avoid_ambiguous=False) -> dict:
    return {k: ''.join((c for c in v if not (avoid_ambiguous and c in AMBIG))) for k, v in CLASSES.items() if {'lower': lower, 'upper': upper, 'digits': digits, 'symbols': symbols}[k]}

def password_entropy(sizes: list, length: int) -> qnum.Q:
    """Exact bits when every class must appear at least once: log2 of the number of strings of this length over the
    union of the classes that contain at least one character of each class (inclusion-exclusion)."""
    total, n = (0, len(sizes))
    for mask in range(1 << n):
        left = sum(sizes) - sum((s for i, s in enumerate(sizes) if mask >> i & 1))
        total += qnum.power(-1, bin(mask).count('1')) * qnum.power(left, length)
    return qnum.log2(total) if total > 0 else qnum.Q(0, 1)

def gen_password(length=16, lower=True, upper=True, digits=True, symbols=True, avoid_ambiguous=False) -> tuple:
    classes = pool_of(lower, upper, digits, symbols, avoid_ambiguous)
    if not classes:
        raise ValueError('choose at least one character class')
    if not isinstance(length, int) or not len(classes) <= length <= 128:
        raise ValueError(f'length must be {len(classes)}-128')
    union = ''.join(classes.values())
    chars = [secrets.choice(v) for v in classes.values()] + [secrets.choice(union) for _ in range(length - len(classes))]
    secrets.SystemRandom().shuffle(chars)
    return (''.join(chars), password_entropy([len(v) for v in classes.values()], length))

def gen_passphrase(words=5, sep='-', capitalize=False) -> tuple:
    if not isinstance(words, int) or not 3 <= words <= 12:
        raise ValueError('words must be 3-12')
    if sep not in SEPS:
        raise ValueError('bad separator')
    ws = [secrets.choice(WORDS) for _ in range(words)]
    return (sep.join((w.capitalize() if capitalize else w for w in ws)), words * qnum.log2(len(WORDS)))
COMMON = set('password 123456 123456789 12345678 12345 1234567 qwerty qwertyuiop abc123 letmein welcome admin login iloveyou monkey dragon\nsunshine princess football baseball master shadow superman trustno1 passw0rd p@ssw0rd changeme default secret hello freedom whatever\nstarwars computer michael jessica charlie donald zaq12wsx qazwsx 111111 000000 654321 666666 121212 123123 1q2w3e4r 1qaz2wsx asdfgh asdfghjkl\nzxcvbnm mustang access batman ninja pass test guest root user hunter2 summer winter spring autumn'.split())

def check_strength(pw: str) -> dict:
    """Offline estimate. Every character costs log2(pool) bits, except one that repeats the previous character, extends an
    ascending/descending run, or was already used (those cost 1 bit). A common password is capped at 10 bits."""
    pw = pw[:256]
    reasons = []
    if not pw:
        return {'bits': qnum.Q(0, 1), 'rating': 'very weak', 'reasons': ['empty']}
    pool = (26 if any((c.islower() and c.isascii() for c in pw)) else 0) + (26 if any((c.isupper() and c.isascii() for c in pw)) else 0) + (10 if any((c.isdigit() and c.isascii() for c in pw)) else 0) + (33 if any((c.isascii() and (not c.isalnum()) for c in pw)) else 0) + (100 if any((not c.isascii() for c in pw)) else 0)
    per, bits, seen, runs = (qnum.log2(pool), qnum.Q(0, 1), set(), 0)
    for i, c in enumerate(pw):
        adj = bool(i) and abs(ord(c) - ord(pw[i - 1])) <= 1
        cheap = adj or c in seen
        runs += adj
        bits += 1 if cheap else per
        seen.add(c)
    if len(pw) < 8:
        reasons.append('shorter than 8 characters')
    elif len(pw) < 12:
        reasons.append('shorter than 12 characters')
    if pool and pool <= 36 and (not (any((c.isdigit() for c in pw)) and any((c.isalpha() for c in pw)))):
        reasons.append('uses a single kind of character')
    if len(set(pw)) < len(pw) * qnum.Q(3, 5):
        reasons.append('many repeated characters')
    if runs:
        reasons.append('contains repeats or sequences like aaa / abc / 123')
    if pw.lower().rstrip('0123456789!@#$%^&*.?') in COMMON or pw.lower() in COMMON:
        reasons.append('is a very common password')
        bits = min(bits, qnum.Q(10, 1))
    rating = 'very weak' if bits < 28 else 'weak' if bits < 36 else 'fair' if bits < 60 else 'good' if bits < 80 else 'strong'
    return {'bits': round(bits, 1), 'rating': rating, 'reasons': reasons or ['no problems found']}

class PasswordGen(Screen):

    def __init__(self, title):
        self.title = title
        self.o = {'mode': 'password', 'length': 16, 'lower': True, 'upper': True, 'digits': True, 'symbols': True, 'ambig': False, 'words': 5, 'sep': 0, 'cap': False}
        self.help = 'g new  up/down length  l u d s classes  a no-ambiguous  p phrase  w words  e sep  c check  Esc quit'
        self.value, self.bits = ('', qnum.Q(0, 1))
        self.new()

    def new(self):
        o = self.o
        try:
            if o['mode'] == 'password':
                self.value, self.bits = gen_password(o['length'], o['lower'], o['upper'], o['digits'], o['symbols'], o['ambig'])
            else:
                self.value, self.bits = gen_passphrase(o['words'], SEPS[o['sep']], o['cap'])
        except ValueError as e:
            self.value, self.bits = (f'({e})', qnum.Q(0, 1))

    def render(self, w, h):
        o = self.o
        yn = lambda k: 'x' if o[k] else ' '
        opts = f"  length {o['length']}   [{yn('lower')}] lower  [{yn('upper')}] UPPER  [{yn('digits')}] digits  [{yn('symbols')}] symbols  [{yn('ambig')}] avoid Il1O0o" if o['mode'] == 'password' else f"  words {o['words']}   separator '{SEPS[o['sep']]}'   [{yn('cap')}] Capitalise"
        return ['', f"  Mode: {o['mode']}", opts, '', f'  {self.value}', '', f'  Entropy: {self.bits:.1f} bits (from the choices made, not from looking at the result)', '', "  Generated with the operating system's secure random source. Shown once and never saved.", '  A password vault needs encryption KOS does not have yet, so this app keeps no passwords.'][:h]

    def key(self, k):
        o = self.o
        if k == 'escape':
            return ('pop', None)
        if k == 'c':
            return ('push', Prompt('Strength check', 'Type a password to check (hidden, not saved):', '', self._check, secret=True))
        if k == 'up':
            o['length'] = min(128, o['length'] + 1)
            o['words'] = min(12, o['words'] + (o['mode'] != 'password'))
        elif k == 'down':
            o['length'] = max(4, o['length'] - 1)
            o['words'] = max(3, o['words'] - (o['mode'] != 'password'))
        elif k == 'pageup':
            o['length'] = min(128, o['length'] + 8)
        elif k == 'pagedown':
            o['length'] = max(4, o['length'] - 8)
        elif k in ('l', 'u', 'd', 's'):
            name = {'l': 'lower', 'u': 'upper', 'd': 'digits', 's': 'symbols'}[k]
            if not o[name] or sum((o[x] for x in CLASSES)) > 1:
                o[name] = not o[name]
        elif k == 'a':
            o['ambig'] = not o['ambig']
        elif k == 'p':
            o['mode'] = 'passphrase' if o['mode'] == 'password' else 'password'
        elif k == 'w':
            o['words'] = 3 + (o['words'] - 2) % 10
        elif k == 'e':
            o['sep'] = (o['sep'] + 1) % len(SEPS)
        elif k == 'C':
            o['cap'] = not o['cap']
        elif k not in ('g', 'enter', ' '):
            return None
        self.new()

    def _check(self, pw):
        r = check_strength(pw)
        return ('push', Message('Strength', [f"Rating: {r['rating']}   Estimated {r['bits']} bits", '', *('- ' + x for x in r['reasons']), '', 'An offline estimate: length, character mix, repeats, sequences and a small list of common passwords. It cannot know if a password leaked.']))

def make_pw(host, entry):
    return PasswordGen(entry.title)
