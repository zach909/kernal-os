from __future__ import annotations
import qnum
import re

def luhn(digits: str) -> bool:
    d = [int(c) for c in digits][::-1]
    return len(d) >= 13 and (sum(d[0::2]) + sum((sum(divmod(x * 2, 10)) for x in d[1::2]))) % 10 == 0

def iban_ok(s: str) -> bool:
    s = s.replace(' ', '').upper()
    if not re.match('^[A-Z]{2}\\d{2}[A-Z0-9]{11,30}$', s):
        return False
    n = ''.join((str(int(c, 36)) for c in s[4:] + s[:4]))
    return int(n) % 97 == 1

def dlp(text: str) -> tuple[list, str]:
    """-> (findings, redacted text). Validates (Luhn, IBAN) to cut false positives."""
    finds, red = ([], text)

    def sub(kind, rx, check=None, mask='█'):
        nonlocal red

        def f(m):
            raw = m.group(0)
            if check and (not check(re.sub('[ -]', '', raw))):
                return raw
            finds.append((kind, raw[:4] + '…'))
            return f'[{kind.upper()} REDACTED]'
        red = re.sub(rx, f, red)
    sub('private-key', '-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)')
    sub('aws-key', '\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b')
    sub('github-token', '\\bgh[pousr]_[A-Za-z0-9]{30,}\\b')
    sub('api-key', '\\bsk-[A-Za-z0-9_-]{20,}\\b')
    sub('slack-token', '\\bxox[abprs]-[A-Za-z0-9-]{10,}\\b')
    sub('card', '\\b\\d(?:[ -]?\\d){12,18}\\b', check=luhn)
    sub('iban', '\\b[A-Z]{2}\\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\\b', check=iban_ok)
    sub('ssn', '\\b(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}\\b')
    sub('password', '(?i)\\b(?:password|passwd|pwd|secret)\\s*[:=]\\s*\\S+')
    return ([f'{k}: {v}' for k, v in finds], red)
