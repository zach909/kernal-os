"""The translator from the outside: ``translate(text, source, target)`` and ``guess(text)``."""

import re

from tr_reader import READERS
from tr_shape import Shape
from tr_tree import Cant
from tr_types import understand
from tr_write import Python, Script

LANGUAGES = (("python", "Python"), ("javascript", "JavaScript"), ("typescript", "TypeScript"), ("java", "Java"),
             ("cpp", "C++"), ("csharp", "C#"), ("go", "Go"))
TITLES = dict(LANGUAGES + (("asm", "x86-64 assembly"),))
ENDINGS = {"python": "py", "javascript": "js", "typescript": "ts", "java": "java", "cpp": "cpp", "csharp": "cs",
           "go": "go", "asm": "s"}
MAX_SOURCE = 200_000


class Result:
    """``text`` the translation, ``notes`` [(line, what to check)], ``kept`` how many pieces were not translated."""

    def __init__(self, text, notes, kept, error=""):
        self.text, self.notes, self.kept, self.error = text, notes, kept, error


def translate(text, source, target):
    if source not in READERS or target not in TITLES:
        raise ValueError("not a language this translator knows")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if source == target:
        return Result(text, [], 0)
    if len(text) > MAX_SOURCE:
        return Result("", [], 0, "the program is too long (" + str(MAX_SOURCE) + " characters at most)")
    try:
        reader = READERS[source](text, source)
        prog = understand(reader.program(), source, reader.notes, text)
        Shape(prog, target).run()
        writer = make_writer(prog, source, target)
        out = writer.program()
    except Cant as e:
        return Result("", [], 0, ("line " + str(e.line) + ": " if e.line else "") + e.why)
    except RecursionError:
        return Result("", [], 0, "the program is nested too deeply to translate")
    except (AttributeError, IndexError, KeyError, TypeError, ValueError) as e:       # a hole in the translator itself
        return Result("", [], 0, "this program is beyond the translator (" + type(e).__name__ + ")")
    seen, notes = set(), []
    for line, note in sorted(prog.notes, key=lambda n: n[0]):
        if (line, note) not in seen:
            seen.add((line, note))
            notes.append((line, note))
    return Result(out, notes, writer.kept)


def make_writer(prog, source, target):
    if target == "python":
        return Python(prog, source)
    if target in ("javascript", "typescript"):
        return Script(prog, source, target)
    if target == "asm":
        from tr_asm import Asm
        return Asm(prog, source)
    from tr_static import WRITERS
    return WRITERS[target](prog, source)


CLUES = {
    "python": (r"^\s*def \w+\(.*\).*:\s*$", r"^\s*(if|for|while|elif|else|class)\b.*:\s*$", r"\bprint\(", r"^\s*import \w+$",
               r"\bNone\b|\bself\.", r"\belif\b"),
    "javascript": (r"\bconsole\.log\(", r"\b(let|const)\s+[\w\[{]", r"=>", r"===", r"\bfunction\b"),
    "typescript": (r"\bconsole\.log\(", r"\b(let|const)\s+\w+\s*:", r"\)\s*:\s*\w+(\[\])?\s*\{", r":\s*(number|string|boolean)\b",
                   r"\binterface\b"),
    "java": (r"\bSystem\.out\.", r"\bpublic\s+(static\s+)?(class|void|int|String)\b", r"^import java", r"\bString\b",
             r"\b(ArrayList|HashMap)<"),
    "cpp": (r"^\s*#include", r"\bstd::", r"\bcout\s*<<", r"\bint main\(", r"\bvector<", r"using namespace"),
    "csharp": (r"\bConsole\.", r"^using [\w.]+;", r"\bnamespace\b", r"\bstring\b", r"\bstatic void Main\b", r"\bforeach\b"),
    "go": (r"^package \w+", r"\bfunc\b", r":=", r"\bfmt\.", r"^import\b"),
}


def guess(text):
    """The language this text looks like, or '' when it looks like none of them."""
    best, name = 0, ""
    for lang, clues in CLUES.items():
        n = sum(min(3, len(re.findall(c, text[:20000], re.M))) for c in clues)
        if n > best:
            best, name = n, lang
    return name
