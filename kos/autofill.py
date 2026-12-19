"""Autofill and suggestions for every app: the OS fills in names, emails, phones, addresses and dates.

Like the suggestions a phone makes when you tap a form field, but for any app on KOS, built-in or not.
An app does not need its own address book, and it never gets to read yours: it asks the OS for what fits
one field, the owner types the password in the OS's own prompt, and the OS hands back the few values that
fit. Any app that declares ``service:autofill`` in its manifest and is permitted to run gets this through
``kos.sdk.App.autofill`` / ``App.notice``; nothing here knows or cares who wrote the app.

Where the suggestions come from (all on this computer, nothing is sent anywhere)
--------------------------------------------------------------------------------
* **Your card** - what you entered in the Autofill app (``kos autofill``): your name, email, phone,
  address, birthday ... and people you add (``who`` is their name).
* **Found in apps** - when an app hands the OS text it is showing (``autofill.remember``: a message, a
  page, a note), the OS picks out emails, phone numbers, web addresses, dates and street addresses and
  keeps them, labelled with the app they came from. The newest ones are suggested first, so a phone
  number you just read in the mail app is the first suggestion in the contacts app's phone field. The
  same call returns *suggested actions* ("add to calendar", "write an email"), each naming the app that
  would do it; the app opens that app with an ordinary ``request open``, which the OS checks as always.
  Apps never pass data to each other: the OS is in the middle, as rule 6 asks.

How it keeps the KOS rules
--------------------------
* **Verification (rule 1).** Every call is a password decision in the authorization log. A field that
  asks for a secret (password, PIN, card number, security code, social security number, bank account)
  is refused BEFORE the prompt: autofill never holds or hands out those; the Credential Manager does.
* **The prompt cannot be spoofed by the app.** It names the kind of field (chosen by the OS from a fixed
  list) and the app's verified name, never the app's own label text.
* **Sealed at rest (rule 8).** ``<state>/autofill/card.bin`` under the purpose ``autofill``, with the
  DEK opened from the call's password and wiped after. Wrong key, flipped byte, foreign file: one error.
* **Whole numbers only.** Ranking is integer keys; times are whole seconds.
* **Bounded.** ``MAX_CARD`` entries, ``MAX_FOUND`` found items (oldest dropped), ``MAX_VALUE`` characters
  a value, ``MAX_SUGGEST`` suggestions a call, ``MAX_SCAN`` characters of text read per ``remember``.

What it is not: it does not read your other apps' data on its own (it sees only text an app hands it),
it does not use the AI model, and it does not type into the app - the app puts the chosen value in its
own field. It cannot undo what an app did with a value it was given.

Standard library plus ``cryptography`` (through kos/crypto.py).
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Optional

from .paths import Paths, atomic_write

PURPOSE = "autofill"
ERROR = "the autofill card cannot be opened"
MAX_CARD = 500
MAX_FOUND = 200
MAX_VALUE = 300
MAX_WHO = 80
MAX_SUGGEST = 10
MAX_SCAN = 20_000
RECENT = 86_400                 # a found item from the last day is ranked above your card

# The kinds of field autofill knows. An app may name one (like HTML's autocomplete=); otherwise the OS
# guesses from the field's label. "secret" is not a kind: it is the answer that refuses.
KINDS = ("name", "given-name", "family-name", "nickname", "email", "phone", "address", "street", "city",
         "region", "postal-code", "country", "birthday", "date", "time", "organization", "job-title", "url",
         "username")
SECRET = "secret"

# What an app showing one of these could offer to do with it, and the built-in app that does it.
ACTIONS = {
    "email": ("Write an email", "email-client"),
    "phone": ("Add to contacts", "contact-manager"),
    "date": ("Add to calendar", "calendar-manager"),
    "address": ("Save as a place", "places"),
    "url": ("Open in the browser", "web-browser"),
}

# Label words -> kind. Checked in order: secrets first (so "PIN code" never becomes a postal code), then
# phrases, then single words. Words are matched whole, on the lowercased label with punctuation as spaces.
_SECRET_WORDS = ("password", "passcode", "passphrase", "pin", "cvv", "cvc", "csc", "ssn", "iban", "otp",
                 "2fa", "secret", "token")
_SECRET_PHRASES = ("card number", "credit card", "debit card", "security code", "social security",
                   "account number", "routing number", "sort code", "expiry", "expiration", "one time code",
                   "verification code", "api key", "private key")
_PHRASES = (
    ("date of birth", "birthday"), ("birth date", "birthday"), ("first name", "given-name"),
    ("given name", "given-name"), ("last name", "family-name"), ("family name", "family-name"),
    ("full name", "name"), ("your name", "name"), ("user name", "username"), ("e mail", "email"),
    ("email address", "email"), ("phone number", "phone"), ("mobile number", "phone"),
    ("street address", "street"), ("address line", "street"), ("zip code", "postal-code"),
    ("post code", "postal-code"), ("postal code", "postal-code"), ("job title", "job-title"),
    ("web site", "url"), ("home page", "url"),
)
_WORDS = (
    ("email", "email"), ("mail", "email"), ("phone", "phone"), ("tel", "phone"), ("telephone", "phone"),
    ("mobile", "phone"), ("cell", "phone"), ("zip", "postal-code"), ("postcode", "postal-code"),
    ("postal", "postal-code"), ("street", "street"), ("city", "city"), ("town", "city"),
    ("state", "region"), ("province", "region"), ("region", "region"), ("county", "region"),
    ("country", "country"), ("address", "address"), ("birthday", "birthday"), ("dob", "birthday"),
    ("born", "birthday"), ("date", "date"), ("when", "date"), ("day", "date"), ("time", "time"),
    ("company", "organization"), ("organization", "organization"), ("organisation", "organization"),
    ("employer", "organization"), ("position", "job-title"), ("role", "job-title"), ("website", "url"),
    ("url", "url"), ("homepage", "url"), ("link", "url"), ("username", "username"), ("login", "username"),
    ("handle", "username"), ("nickname", "nickname"), ("surname", "family-name"), ("forename", "given-name"),
    ("firstname", "given-name"), ("lastname", "family-name"), ("fullname", "name"), ("name", "name"),
    ("to", "email"), ("cc", "email"),
)

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}")
_URL = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?(?:/[^\s<>\"']{0,250})?")
_PHONE = re.compile(r"(?<![\w+])\+?[0-9][0-9 ().-]{5,20}[0-9](?![\w])")
_MONTHS = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
           "november", "december")
_MON = r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?" \
       r"|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
_ISO_DATE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_NUM_DATE = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b")
_DAY_MON = re.compile(r"\b(\d{1,2})(?:st|nd|rd|th)?\s+" + _MON + r"\.?,?\s+(\d{4})\b", re.I)
_MON_DAY = re.compile(r"\b" + _MON + r"\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b", re.I)
_STREET = re.compile(
    r"\b\d{1,6}\s+(?:[A-Z][A-Za-z'-]{1,30}\s+){1,4}"
    r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Way|Court|Ct|Place|Pl|Terrace|Close|Crescent)"
    r"\b\.?")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩]")


class AutofillError(Exception):
    """A refusal the app may show."""


# ---- reading a field ------------------------------------------------------------------------------

def _words(label: str) -> str:
    return " " + " ".join(re.sub(r"[^a-z0-9]+", " ", label.lower()).split()) + " "


def is_secret(label: str) -> bool:
    w = _words(label)
    return any(f" {s} " in w for s in _SECRET_WORDS) or any(f" {p} " in w for p in _SECRET_PHRASES)


def field_kind(label: str = "", kind: Optional[str] = None, typed: str = "") -> str:
    """Which kind of value a field wants: the app's ``kind`` if it named one, else a guess from its label,
    else from what was typed so far. ``SECRET`` for a field autofill must never fill; "" when unknown."""
    if is_secret(label):
        return SECRET                       # even if the app claims kind=email: the label decides against it
    if kind:
        if kind not in KINDS:
            raise AutofillError("unknown kind of field")
        return kind
    w = _words(label)
    for phrase, k in _PHRASES:
        if f" {phrase} " in w:
            return k
    for word, k in _WORDS:
        if f" {word} " in w:
            return k
    t = typed.strip()
    if "@" in t:
        return "email"
    if t.startswith("https://"):
        return "url"
    if t and re.fullmatch(r"\+?[0-9 ().-]{3,}", t):
        return "phone"
    return ""


# ---- checking a value ----------------------------------------------------------------------------

def clean(value: str, limit: int = MAX_VALUE) -> str:
    if not isinstance(value, str):
        raise AutofillError("a value must be text")
    v = " ".join(_CONTROL.sub(" ", value).split())
    if not v or len(v) > limit:
        raise AutofillError(f"a value must be 1 to {limit} characters")
    return v


def check_value(kind: str, value: str) -> str:
    """The value, tidied, if it can be that kind; refuses a value that looks like a secret anywhere."""
    if kind not in KINDS:
        raise AutofillError("unknown kind of field")
    v = clean(value)
    if kind == "email" and not _EMAIL.fullmatch(v):
        raise AutofillError("that is not an email address")
    if kind == "phone" and not (re.fullmatch(r"\+?[0-9 ().-]{3,30}", v) and sum(c.isdigit() for c in v) >= 3):
        raise AutofillError("that is not a phone number")
    if kind == "url" and not _URL.fullmatch(v):
        raise AutofillError("a web address must start with https://")
    if _looks_like_card(v):
        raise AutofillError("that looks like a card number: keep it in the Credential Manager")
    return v


def _looks_like_card(v: str) -> bool:
    """13-19 digits that pass the Luhn check: a payment card number. Never kept, never offered."""
    digits = [int(c) for c in v if c.isdigit()]
    if not 13 <= len(digits) <= 19 or re.search(r"[A-Za-z]", v):
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2
            d = d - 9 if d > 9 else d
        total += d
    return total % 10 == 0


# ---- finding things in text --------------------------------------------------------------------

def _month(name: str) -> int:
    n = name.lower().rstrip(".")
    return next(i + 1 for i, m in enumerate(_MONTHS) if m.startswith(n[:3]))


def _iso(y: int, m: int, d: int) -> Optional[str]:
    if not (1 <= m <= 12 and 1 <= d <= 31 and 1900 <= y <= 2200):
        return None
    return f"{y:04d}-{m:02d}-{d:02d}"


def find(text: str) -> list:
    """Emails, web addresses, phone numbers, dates and street addresses in ``text``, as [{kind, value}], in the
    order they appear, each once. Only the first ``MAX_SCAN`` characters are read. Never a card number."""
    if not isinstance(text, str):
        return []
    text = _CONTROL.sub(" ", text[:MAX_SCAN])
    hits: list = []                     # (position, kind, value)
    taken: list = []                    # spans already claimed, so a date is not also a phone number

    def claim(m, kind, value):
        s, e = m.span()
        if value is None or any(s < te and ts < e for ts, te in taken):
            return
        taken.append((s, e))
        hits.append((s, kind, value))

    for m in _EMAIL.finditer(text):
        claim(m, "email", m.group(0))
    for m in _URL.finditer(text):
        claim(m, "url", m.group(0).rstrip(".,;:!?)"))
    for m in _ISO_DATE.finditer(text):
        claim(m, "date", _iso(int(m.group(1)), int(m.group(2)), int(m.group(3))))
    for m in _DAY_MON.finditer(text):
        claim(m, "date", _iso(int(m.group(3)), _month(m.group(2)), int(m.group(1))))
    for m in _MON_DAY.finditer(text):
        claim(m, "date", _iso(int(m.group(3)), _month(m.group(1)), int(m.group(2))))
    for m in _NUM_DATE.finditer(text):
        a, b, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if a > 12 >= b:                             # 16/12/2026: day first
            claim(m, "date", _iso(y, b, a))
        elif b > 12 >= a:                           # 12/16/2026: month first
            claim(m, "date", _iso(y, a, b))
        else:                                       # 03/04/2026 could be either: kept as written
            claim(m, "date", m.group(0))
    for m in _STREET.finditer(text):
        claim(m, "address", " ".join(m.group(0).split()).rstrip("."))
    for m in _PHONE.finditer(text):
        v = m.group(0).strip()
        if sum(c.isdigit() for c in v) >= 7 and not _looks_like_card(v):
            claim(m, "phone", v)
    out, seen = [], set()
    for _pos, kind, value in sorted(hits, key=lambda h: h[0]):
        if (kind, value) not in seen and len(value) <= MAX_VALUE:
            seen.add((kind, value))
            out.append({"kind": kind, "value": value})
    return out


def actions_for(found: list) -> list:
    """What could be done with what was found: [{verb, kind, value, app}]. Suggestions only: nothing runs."""
    out = []
    for f in found:
        if f["kind"] in ACTIONS:
            verb, app = ACTIONS[f["kind"]]
            out.append({"verb": verb, "kind": f["kind"], "value": f["value"], "app": app})
    return out


# ---- the sealed card ---------------------------------------------------------------------------

def card_file(paths: Paths) -> Path:
    return paths.state.joinpath("autofill", "card.bin")


class Card:
    """``data`` = {"v": 1, "card": [{kind, value, who, uses, last}], "found": [{kind, value, app, seen}]}."""

    def __init__(self, paths: Paths, dek: bytearray):
        self.paths, self.dek = paths, dek
        self.data = {"v": 1, "card": [], "found": []}

    @classmethod
    def open(cls, paths: Paths, grant, create: bool = False) -> "Card":
        from . import crypto
        try:
            dek = crypto.dek_for(paths, grant, create=create)
        except crypto.CryptoError as e:
            raise AutofillError(str(e) if crypto._NO_LIB in str(e) else ERROR) from None
        c = cls(paths, dek)
        try:
            c.load()
        except AutofillError:
            c.close()
            raise
        return c

    def close(self) -> None:
        from . import crypto
        crypto.wipe(self.dek)

    def load(self) -> None:
        from . import crypto
        try:
            blob = card_file(self.paths).read_bytes()
        except FileNotFoundError:
            return
        except OSError:
            raise AutofillError(ERROR) from None
        try:
            d = json.loads(crypto.open_(self.dek, PURPOSE, blob))
            if not isinstance(d, dict) or d.get("v") != 1 or not isinstance(d.get("card"), list) \
                    or not isinstance(d.get("found"), list):
                raise ValueError
        except (crypto.CryptoError, ValueError, UnicodeDecodeError):
            raise AutofillError(ERROR) from None
        self.data = d

    def save(self) -> None:
        from . import crypto
        f = card_file(self.paths)
        f.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write(f, crypto.seal(self.dek, PURPOSE, json.dumps(self.data, separators=(",", ":")).encode()))

    # ---- changing it ---------------------------------------------------------------------------

    def add(self, kind: str, value: str, who: str = "me") -> dict:
        v = check_value(kind, value)
        w = clean(who or "me", MAX_WHO)
        rows = self.data["card"]
        for r in rows:
            if r["kind"] == kind and r["value"] == v and r["who"] == w:
                return r
        if len(rows) >= MAX_CARD:
            raise AutofillError(f"the card is full ({MAX_CARD} entries): forget some first")
        row = {"kind": kind, "value": v, "who": w, "uses": 0, "last": 0}
        rows.append(row)
        return row

    def forget(self, kind: str, value: str, who: str = "") -> int:
        """Remove matching card entries and found items; ``kind`` "found" with no value drops every found item."""
        before = len(self.data["card"]) + len(self.data["found"])
        if kind == "found":
            self.data["found"] = [f for f in self.data["found"] if value and f["value"] != value]
        else:
            self.data["card"] = [r for r in self.data["card"]
                                 if not (r["kind"] == kind and r["value"] == value and (not who or r["who"] == who))]
            self.data["found"] = [f for f in self.data["found"] if not (f["kind"] == kind and f["value"] == value)]
        return before - len(self.data["card"]) - len(self.data["found"])

    def remember(self, found: list, app: str, now: int) -> None:
        keep = [f for f in self.data["found"] if not any(f["kind"] == g["kind"] and f["value"] == g["value"]
                                                         for g in found)]
        keep += [{"kind": g["kind"], "value": g["value"], "app": app, "seen": now} for g in found]
        self.data["found"] = keep[-MAX_FOUND:]

    def used(self, kind: str, value: str, now: int) -> None:
        for r in self.data["card"]:
            if r["kind"] == kind and r["value"] == value:
                r["uses"] = min(r["uses"] + 1, 1 << 30)
                r["last"] = now

    # ---- reading it ----------------------------------------------------------------------------

    def rows(self) -> list:
        return [dict(r, source="card") for r in self.data["card"]] + \
            [dict(f, who="", source="found") for f in self.data["found"]]

    def _derived(self) -> list:
        """Given and family names from a full name on the card, when the card has none of its own."""
        out, have = [], {(r["kind"], r["who"]) for r in self.data["card"]}
        for r in self.data["card"]:
            parts = r["value"].split()
            if r["kind"] != "name" or len(parts) < 2:
                continue
            for kind, value in (("given-name", parts[0]), ("family-name", parts[-1])):
                if (kind, r["who"]) not in have:
                    out.append({"kind": kind, "value": value, "who": r["who"], "uses": r["uses"], "last": r["last"]})
        return out

    def suggest(self, kind: str, typed: str, n: int, now: int) -> list:
        """At most ``n`` values for a field of ``kind`` that start with ``typed`` (any word of the value, or of
        the person's name, matches). Ranked: found in the last day, then yours, then most used, then newest."""
        t = " ".join(typed.lower().split())
        n = max(1, min(n, MAX_SUGGEST))

        def matches(value: str, who: str) -> bool:
            if not t:
                return True
            v = value.lower()
            return v.startswith(t) or any(w.startswith(t) for w in v.split()) \
                or any(w.startswith(t) for w in who.lower().split())

        cands = []
        for r in self.data["card"] + self._derived():
            if r["kind"] == kind and matches(r["value"], r["who"]):
                cands.append(((0 if r["who"] == "me" else 1), -r["uses"], -r["last"], r["value"],
                              {"value": r["value"], "kind": kind,
                               "from": "your card" if r["who"] == "me" else r["who"]}))
        for f in self.data["found"]:
            fk = f["kind"]
            fits = fk == kind or (kind == "street" and fk == "address") or (kind == "birthday" and fk == "date")
            if fits and matches(f["value"], ""):
                recent = now - f["seen"] <= RECENT
                cands.append(((-1 if recent else 2), 0, -f["seen"], f["value"],
                              {"value": f["value"], "kind": kind, "from": f"found in {f['app']}"}))
        cands.sort(key=lambda c: c[:4])
        out, seen = [], set()
        for c in cands:
            if c[3] not in seen:
                seen.add(c[3])
                out.append(c[4])
            if len(out) >= n:
                break
        return out


def now() -> int:
    return int(time.time())
