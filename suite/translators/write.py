"""One translator app for each language, written from one source: ``apps/python-translator``, ``apps/java-translator`` ...

    python3 suite/translators/write.py          write the seven folders
    python3 suite/translators/write.py check    exit 1 if a folder differs from what this would write

An app shares no code with another app (rule 6), so each folder holds all it needs: the files in ``source``, with only
the reader of its own language. ``tr_runtime.py`` among them is made by build.py."""

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE, APPS = HERE / "source", HERE.parent.parent / "apps"
LANGUAGES = {"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript", "java": "Java", "cpp": "C++",
             "csharp": "C#", "go": "Go"}
READERS = {"python": ("tr_python", "PythonReader"), "go": ("tr_go", "GoReader")}
FAMILY = ("tr_cfamily", "CReader")                                   # JavaScript, TypeScript, Java, C++ and C#


def manifest(code, title):
    return {
        "name": code + "-translator", "version": "1.0", "runtime": "python", "entry": "app:main",
        "modes": ["tui", "graphical"],
        "permissions": ["storage", "owns:" + code + "-translations", "service:files"],
        "description": "Translates a " + title + " program to x86-64 assembly or another language, on this computer only. "
                       "What it cannot translate stays as a marked comment."}


def files(code):
    """{name: text} of one app's folder."""
    title, (module, reader) = LANGUAGES[code], READERS.get(code, FAMILY)
    readers = {m + ".py" for m, _r in list(READERS.values()) + [FAMILY]}
    out = {p.name: p.read_text(encoding="utf-8") for p in sorted(SOURCE.glob("*.py"))
           if p.name not in readers or p.name == module + ".py"}
    out["tr_reader.py"] = '"""The one language this app reads."""\n\nfrom ' + module + " import " + reader + \
        '\n\nREADERS = {"' + code + '": ' + reader + "}\n"
    app = out["app.py"].replace('SOURCE = "python"', "SOURCE = " + json.dumps(code)).replace("python-translations", code + "-translations")
    app = app.replace("Python Translator: a Python program", title + " Translator: a " + title + " program")
    out["app.py"] = re.sub(r"This app reads Python only", "This app reads " + title.replace("\\", "") + " only", app)
    out["manifest.json"] = json.dumps(manifest(code, title), indent=2) + "\n"
    return out


def differs(code):
    """The files of an app's folder that are not what this script would write."""
    folder, want = APPS / (code + "-translator"), files(code)
    have = {p.name for p in folder.iterdir() if p.is_file()} if folder.is_dir() else set()
    return sorted(n for n in have | set(want) if n not in have or n not in want or
                  (folder / n).read_text(encoding="utf-8") != want[n])


def main():
    if sys.argv[1:] == ["check"]:
        wrong = {code: differs(code) for code in LANGUAGES if differs(code)}
        for code, names in wrong.items():
            print("apps/" + code + "-translator differs: " + ", ".join(names))
        raise SystemExit(1 if wrong else 0)
    for code in LANGUAGES:
        folder = APPS / (code + "-translator")
        folder.mkdir(exist_ok=True)
        for name in differs(code):
            text = files(code).get(name)
            if text is None:
                (folder / name).unlink()
            else:
                (folder / name).write_text(text, encoding="utf-8")
    print(len(LANGUAGES), "apps written")


if __name__ == "__main__":
    main()
