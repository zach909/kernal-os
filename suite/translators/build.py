"""Turns runtime.c into tr_runtime.py: the helper routines as x86-64 assembly text, one piece for each routine, with
what each one needs. A translated program carries only the pieces it uses.

    sh suite/translators/build.sh          (needs gcc; only after a change to runtime.c)

build.sh runs gcc and hands its output to this file, so nothing here starts another program.

``tests/test_translators.py`` fails when tr_runtime.py was not made from the runtime.c beside it."""

import hashlib
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DROP = re.compile(r"\s*\.(type|size|globl|hidden|local|file|ident|intel_syntax|weak)\b|\s*#")
LABEL = re.compile(r"([\w.]+):")
PLACES = {".text": ".text", ".bss": ".bss", ".data": ".data"}
WORD = re.compile(r"(?<![\w.$])\.?[A-Za-z_][\w.]*")


def pieces(text):
    """{label: (section, [lines])} for every routine and every piece of data."""
    out, place, now, held = {}, ".text", None, []
    for line in text.split("\n"):
        words = line.split()
        if not words or DROP.match(line):
            continue
        if words[0] in PLACES or words[0] == ".section":
            place = PLACES.get(words[0]) or (".rodata" if words[1].startswith(".rodata") else ".data")
            now = None
            continue
        if words[0] == ".comm":
            word, size, align = words[1].split(",")
            out[word] = (".bss", ["\t.balign\t" + align, word + ":", "\t.zero\t" + size])
            continue
        if words[0] == ".set":                                       # one constant under two names
            word, other = words[1].split(",")
            out[word] = (".rodata", ["\t.set\t" + word + ", " + other])
            continue
        label = LABEL.match(line)
        if label and not re.fullmatch(r"\.L\d+", label.group(1)):
            now = label.group(1)
            out[now] = (place, held + [line])
            held = []
        elif words[0] == ".align":
            held = ["\t.balign\t" + words[1]]
        elif now is None:
            raise SystemExit("not in any piece: " + line)
        else:
            out[now][1].append(line)
    return out


def fresh_name(word):
    if word.startswith(".L"):
        return ".Lrt_" + word[2:]
    return word if word.startswith("rt_") else "rt_" + word.replace(".", "_") + "_"


def renamed(found):
    """Names that cannot meet a name in a translated program; -> {name: (section, needs, text)}"""
    names = {word: fresh_name(word) for word in found}
    if len(set(names.values())) != len(names):
        raise SystemExit("two pieces with one name")
    out = {}
    for word, (place, lines) in found.items():
        needs = []

        def one(m, own=word):
            w = m.group()
            if w in names:
                if w != own and names[w] not in needs:
                    needs.append(names[w])
                return names[w]
            return fresh_name(w) if re.fullmatch(r"\.L\d+", w) else w
        text = []
        for line in lines:
            first, _gap, rest = line.strip().partition("\t")
            if first in (".string", ".ascii"):
                text.append("    " + first + " " + rest)
            elif line[0] in " \t":                                   # the first word is an instruction, never a name
                text.append(("    " + first + " " + WORD.sub(one, rest)).rstrip())
            else:
                text.append(WORD.sub(one, line))
        out[names[word]] = (place, needs, "\n".join(text))
    return out


def main():
    source = HERE / "runtime.c"
    parts = renamed(pieces(sys.stdin.read()))
    if not parts:
        raise SystemExit("nothing came from gcc: run suite/translators/build.sh")
    out = ['"""The helper routines of a translated program, as x86-64 assembly. Made by suite/translators/build.py from',
           'suite/translators/runtime.c, which says what each one does: change that, not this."""', "",
           "MADE_FROM = " + repr(hashlib.sha256(source.read_bytes()).hexdigest()), "",
           "# name: (section, the pieces it needs, the text)", "PARTS = {"]
    for name, (place, needs, text) in parts.items():
        if '"""' in text:
            raise SystemExit("three quotes in " + name)
        out.append("    " + repr(name) + ": (" + repr(place) + ", " + repr(tuple(needs)) + ', r"""' + text + '\n"""),')
    out.append("}")
    (HERE / "source" / "tr_runtime.py").write_text("\n".join(out) + "\n")
    print(len(parts), "pieces,", sum(len(p[2]) for p in parts.values()), "letters")


if __name__ == "__main__":
    main()
