"""Chemistry: a DNA-style profile for each contact.

Every contact gets a little double helix whose rungs are hormones, each with a
friendlier name ("Drive" is dopamine, "Bond" is oxytocin ...) and a level from
0 to 10 that you set yourself. The two strongest give the contact a nickname
("The Chaser, with a streak of Hugger") - the caricature.

It is a personal impression, not a lab result: nothing is measured, and the
levels are whole numbers you choose.

Privacy: the contacts list lives in the shared ``contacts`` folder, so other
apps you grant access (Email Client, Appointment Scheduler) can read it. The
chemistry does not go there. It is kept in the Contacts app's own private
vault, keyed by contact id, so no other app can ever see it.
"""

from __future__ import annotations

from typing import Optional

from .ui import ListNav, Screen, Store, wrap

KEY = "chemistry"          # private vault key: {"<contact _id>": {"drive": 7, ...}}
TOP = 10                   # levels run 0..TOP

# (key, friendly name, real hormone, what it is about, nickname when it is the strongest)
TRAITS = (
    ("drive", "Drive", "dopamine", "motivation and reward", "Chaser"),
    ("calm", "Calm", "serotonin", "mood and contentment", "Anchor"),
    ("bond", "Bond", "oxytocin", "trust and closeness", "Hugger"),
    ("loyalty", "Loyalty", "vasopressin", "attachment and protectiveness", "Guardian"),
    ("spark", "Spark", "testosterone", "boldness and competitiveness", "Firestarter"),
    ("glow", "Glow", "estrogen", "warmth and energy", "Sunbeam"),
    ("balance", "Balance", "progesterone", "steadiness", "Steady Hand"),
    ("rush", "Rush", "adrenaline", "excitement, fight or flight", "Thrill-seeker"),
    ("pressure", "Pressure", "cortisol", "stress", "Worrier"),
    ("bliss", "Bliss", "endorphins", "euphoria and pain relief", "Joyrider"),
    ("rest", "Rest", "melatonin", "sleep rhythm", "Dreamer"),
    ("pace", "Pace", "thyroid (T3/T4)", "metabolism speed", "Sprinter"),
    ("fuel", "Fuel", "insulin", "how energy gets used", "Engine"),
    ("hunger", "Hunger", "ghrelin", "appetite", "Foodie"),
    ("grow", "Grow", "growth hormone", "repair and building", "Builder"),
)

# One twist of the helix, a row per trait: the strands cross every sixth rung.
_HELIX = ("●──────●", " ●────● ", "  ●──●  ", "   ╳╳   ", "  ●──●  ", " ●────● ")


def _private(host):
    """The app's own vault, even when the records come through the shared contacts folder."""
    return getattr(host, "_h", host)


class Chemistry:
    """All contacts' levels, in the app's private vault."""

    def __init__(self, host):
        self.store = Store(_private(host))
        self.d = self.store.load(KEY) or {}
        self.error = ""

    def levels(self, cid) -> dict:
        return dict(self.d.get(str(cid), {}))

    def set(self, cid, key: str, level: Optional[int]) -> None:
        cur = self.d.setdefault(str(cid), {})
        if level is None:
            cur.pop(key, None)
        else:
            cur[key] = max(0, min(TOP, int(level)))
        if not cur:
            self.d.pop(str(cid), None)
        self.save()

    def forget(self, cid) -> None:
        if self.d.pop(str(cid), None) is not None:
            self.save()

    def prune(self, ids) -> None:
        """Drop the chemistry of contacts that no longer exist."""
        keep = {str(i) for i in ids}
        gone = [k for k in self.d if k not in keep]
        for k in gone:
            del self.d[k]
        if gone:
            self.save()

    def save(self) -> None:
        ok = self.store.save(KEY, self.d)
        self.error = "" if ok else (getattr(self.store.host, "error", "") or "could not save")


def nickname(levels: dict) -> str:
    """The caricature: the strongest trait names the contact, the runner-up adds a streak."""
    ranked = sorted(((v, i) for i, (k, *_r) in enumerate(TRAITS) if (v := levels.get(k)) is not None and v > 0),
                    key=lambda p: (-p[0], p[1]))
    if not ranked:
        return ""
    name = "The " + TRAITS[ranked[0][1]][4]
    if len(ranked) > 1 and ranked[1][0] * 2 >= ranked[0][0]:
        name += ", with a streak of " + TRAITS[ranked[1][1]][4]
    return name


def strand(level: Optional[int]) -> str:
    if level is None:
        return "·" * TOP
    return "█" * level + "░" * (TOP - level)


def icon(levels: dict) -> list:
    """A two-line DNA badge for the contact's detail page."""
    nick = nickname(levels)
    if not nick:
        return ["  ╲╱ Chemistry   not set yet   (c to fill it in)"]
    top = sorted(((levels[k], n) for k, n, *_r in TRAITS if levels.get(k)), key=lambda p: -p[0])[:3]
    return ["  ╲╱╲╱╲╱  Chemistry: " + nick,
            "  ╱╲╱╲╱╲  " + "   ".join(f"{n} {v}" for v, n in top) + "   (c to open)"]


class ChemistryScreen(Screen):
    """The helix: one rung per trait, set with left/right or a digit."""

    def __init__(self, chem: Chemistry, rec: dict, who: str):
        self.chem, self.cid = chem, rec["_id"]
        self.title = f"Chemistry - {who}"[:40]
        self.nav = ListNav(len(TRAITS))
        self.info = False
        self.help = "up/down trait   left/right or 0-9 set   t ten   x clear   i what is this   Esc back"

    def render(self, w, h):
        lv = self.chem.levels(self.cid)
        nick = nickname(lv)
        out = [f"  {nick or 'No chemistry yet: pick a trait and set a level.'}", ""]
        top, end = self.nav.window(h - 6)
        for i in range(top, end):
            key, name, real, about, _nick = TRAITS[i]
            v = lv.get(key)
            cur = i == self.nav.sel
            row = (f"{'>' if cur else ' '} {_HELIX[i % len(_HELIX)]}  {name:<9} {strand(v)} "
                   f"{'-' if v is None else v:>2}  {real}")
            out.append(row[:w])
        key, name, real, about, nick_ = TRAITS[self.nav.sel]
        out += ["", f"  {name} = {real}: {about}. Strongest -> \"The {nick_}\"."[:w]]
        if self.info:
            out += [""] + ["  " + l for l in wrap(
                "Your impression of this person, 0 to 10. Nothing is measured. It is kept in this app's "
                "private storage, not in the shared contacts folder, so other apps never see it.", w - 4)]
        if self.chem.error:
            out += ["", " ! NOT SAVED: " + self.chem.error]
        return out

    def key(self, k):
        if self.nav.key(k): return
        key = TRAITS[self.nav.sel][0]
        cur = self.chem.levels(self.cid).get(key)
        if k == "escape": return ("pop", None)
        if k == "right": self.chem.set(self.cid, key, (cur if cur is not None else -1) + 1)
        elif k == "left" and cur is not None: self.chem.set(self.cid, key, cur - 1)
        elif len(k) == 1 and k.isdigit(): self.chem.set(self.cid, key, int(k))
        elif k == "t": self.chem.set(self.cid, key, TOP)
        elif k in ("x", "delete", "backspace"): self.chem.set(self.cid, key, None)
        elif k == "i": self.info = not self.info


def profile(data, rec: dict) -> Screen:
    """Spec hook: open the chemistry of one contact."""
    chem = Chemistry(data.store.host)
    chem.prune(r["_id"] for r in data.items)
    return ChemistryScreen(chem, rec, str(rec.get(data.spec.fields[0].key, "")) or "contact")


def badge(data, rec: dict) -> list:
    """Spec hook: the DNA badge shown on the contact's detail page."""
    return icon(Chemistry(data.store.host).levels(rec["_id"]))


def forget(data, rec: dict) -> None:
    """Spec hook: a deleted contact takes its chemistry with it."""
    Chemistry(data.store.host).forget(rec["_id"])
