"""Cuts source text into tokens, for every language the translator reads."""

from tr_tree import Cant

OPS = ("<<=", ">>=", ">>>", "...", "===", "!==", "**=", "//=", "&&=", "||=", "??=", "<=>",
       "->", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=",
       "|=", "^=", "<<", ">>", "**", "//", "::", ":=", "<-", "&^")
SINGLE = "+-*/%=<>!&|^~?:;,.()[]{}@#"
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "b": "\b", "f": "\f", "v": "\v", "a": "\a"}


class Tok:
    def __init__(self, kind, value, line, at, end, first):
        self.kind, self.value, self.line, self.at, self.end = kind, value, line, at, end
        self.first = first            # nothing but space before it on its line

    def __repr__(self):
        return self.kind + ":" + repr(self.value)


def unescape(body, line=0):
    out, i = [], 0
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 >= len(body):
            out.append(ch)
            i += 1
            continue
        e = body[i + 1]
        size = {"x": 2, "u": 4, "U": 8}.get(e, 0)
        if e == "u" and body[i + 2:i + 3] == "{":
            stop = body.find("}", i)
            digits, i = body[i + 3:stop], stop + 1
        elif size:
            digits, i = body[i + 2:i + 2 + size], i + 2 + size
        else:
            out.append("" if e == "\n" else ESCAPES.get(e, e))
            i += 2
            continue
        try:
            out.append(chr(int(digits, 16)))
        except (ValueError, OverflowError):
            raise Cant("a character code in a string that cannot be read", line) from None
    return "".join(out)


class Lexer:
    def __init__(self, text, lang):
        self.s, self.lang, self.i, self.line = text, lang, 0, 1
        self.toks, self.first, self.depth, self.levels = [], True, 0, [0]

    def add(self, kind, value, start, line):
        self.toks.append(Tok(kind, value, line, start, self.i, self.first))
        self.first = False

    def run(self):
        s, n, py = self.s, len(self.s), self.lang == "python"
        while self.i < n:
            if py and self.first and not self.depth and not self.margin():
                continue
            ch, start, line = s[self.i], self.i, self.line
            if ch == "\n":
                self.i += 1
                if py and not self.depth and self.toks and self.toks[-1].kind not in ("nl", "indent", "dedent"):
                    self.add("nl", "", start, line)
                self.line += 1
                self.first = True
            elif ch in " \t\r\f\ufeff":
                self.i += 1
            elif ch == "\\" and s[self.i + 1:self.i + 2] in ("\n", "\r"):
                self.i = s.find("\n", self.i) + 1
                self.line += 1
            elif self.comment(ch, start, line):
                pass
            elif ch.isalpha() or ch in "_$":
                self.word(start, line)
            elif ch.isdigit() or (ch == "." and s[self.i + 1:self.i + 2].isdigit()):
                self.number(start, line)
            elif ch in "\"'`":
                self.quoted("", start, line)
            else:
                self.operator(ch, start, line)
        if py:
            if self.toks and self.toks[-1].kind != "nl":
                self.add("nl", "", n, self.line)
            for _ in self.levels[1:]:
                self.add("dedent", "", n, self.line)
        self.add("eof", "", n, self.line)
        return self.toks

    def margin(self):
        """Python: the space at the start of a line. False when the line was blank and is used up."""
        s, i, width = self.s, self.i, 0
        while i < len(s) and s[i] in " \t\r\f\ufeff":
            width = width + 1 if s[i] != "\t" else (width // 8 + 1) * 8
            i += 1
        if i >= len(s) or s[i] == "\n":
            self.i = i + 1
            self.line += 1
            return False
        self.i = i
        if s[i] == "#":                                  # a comment line does not change the block
            stop = s.find("\n", i)
            stop = len(s) if stop < 0 else stop
            self.i = stop
            self.toks.append(Tok("comment", s[i + 1:stop].strip(), self.line, i, stop, True))
            self.i = stop + 1
            self.line += 1
            return False
        if width > self.levels[-1]:
            self.levels.append(width)
            self.toks.append(Tok("indent", "", self.line, i, i, True))
        while width < self.levels[-1]:
            self.levels.pop()
            self.toks.append(Tok("dedent", "", self.line, i, i, True))
        if width != self.levels[-1]:
            raise Cant("the indentation of this line matches no block", self.line)
        self.first = False
        return True

    def comment(self, ch, start, line):
        s = self.s
        two = s[self.i:self.i + 2]
        if (self.lang == "python" and ch == "#") or (self.lang != "python" and two == "//") or \
                (self.lang == "javascript" and two == "#!"):
            stop = s.find("\n", self.i)
            self.i = len(s) if stop < 0 else stop
            self.add("comment", s[start + (1 if ch == "#" else 2):self.i].strip(), start, line)
            return True
        if self.lang != "python" and two == "/*":
            stop = s.find("*/", self.i + 2)
            if stop < 0:
                raise Cant("a comment that is never closed", line)
            self.i = stop + 2
            body = [l.strip().lstrip("*").strip() for l in s[start + 2:stop].split("\n")]
            self.add("comment", "\n".join(l for l in body if l), start, line)
            self.line += s.count("\n", start, self.i)
            return True
        return False

    def word(self, start, line):
        s = self.s
        while self.i < len(s) and (s[self.i].isalnum() or s[self.i] in "_$"):
            self.i += 1
        w = s[start:self.i]
        nxt = s[self.i:self.i + 1]
        if self.lang == "python" and nxt and nxt in "\"'" and w.lower() in ("r", "f", "b", "u", "rb", "br", "fr", "rf"):
            return self.quoted(w.lower(), start, line)
        if self.lang == "csharp" and w == "$" and nxt == '"':
            return self.quoted("f", start, line)
        self.add("name", w, start, line)

    def number(self, start, line):
        s = self.s
        if s[start] == "0" and s[start + 1:start + 2] in tuple("xXbBoO"):
            self.i += 2
            while self.i < len(s) and (s[self.i].isalnum() or s[self.i] == "_"):
                self.i += 1
            text = s[start:self.i].replace("_", "").rstrip("lLnuU")
            digits = {"x": 16, "b": 2, "o": 8}[text[1].lower()]
            if not all(ch in "0123456789abcdef"[:digits] for ch in text[2:].lower()) or len(text) < 3:
                return self.add("bad", "a number that is not finished: " + text[:20], start, line)
            return self.add("num", str(int(text, 0)), start, line)
        while self.i < len(s):
            ch = s[self.i]
            if ch.isdigit() or ch in "_'" and s[self.i + 1:self.i + 2].isdigit() and (ch == "_" or self.lang == "cpp"):
                self.i += 1
            elif ch == "." and "." not in s[start:self.i] and s[self.i:self.i + 2] != "..":
                self.i += 1
            elif ch in "eE" and "e" not in s[start:self.i].lower() and \
                    (s[self.i + 1:self.i + 2].isdigit() or
                     s[self.i + 1:self.i + 2] in ("+", "-") and s[self.i + 2:self.i + 3].isdigit()):
                self.i += 2
            else:
                break
        text = s[start:self.i].replace("_", "").replace("'", "")
        if self.lang not in ("python", "go"):
            end = self.i
            while self.i < len(s) and s[self.i] in "lLfFdDmMuUn":
                self.i += 1
            if set(s[end:self.i]) & set("fFdDmM") and "." not in text and "e" not in text.lower():
                text += ".0"
            elif self.lang not in ("javascript", "typescript") and set(s[end:self.i]) & set("lL") and text.isdigit():
                text += "L"
        if "." in text or "e" in text.lower():
            text = "0" + text if text.startswith(".") else text
            text = text + "0" if text.endswith(".") else text.replace(".e", ".0e")
        else:
            text = text.lstrip("0") or "0"
            text = "0L" if text == "L" else text
        self.add("num", text, start, line)

    def quoted(self, prefix, start, line):
        s, q = self.s, self.s[self.i]
        triple = self.lang == "python" and s[self.i:self.i + 3] == q * 3
        end = q * 3 if triple else q
        begin = i = self.i + len(end)
        raw = "r" in prefix or (q == "`" and self.lang == "go")
        deep = 0                                         # inside ${...} of a template
        while True:
            if i >= len(s) or (s[i] == "\n" and not triple and q != "`"):
                raise Cant("a string that is never closed", line)
            if s[i] == "\\" and not (raw and self.lang == "go"):
                i += 2
                continue
            if q == "`" and self.lang != "go" and s[i:i + 2] == "${":
                deep += 1
            elif deep and s[i] == "}":
                deep -= 1
            elif not deep and s.startswith(end, i):
                break
            i += 1
        body = s[begin:i]
        self.i = i + len(end)
        if "b" in prefix:
            self.add("bad", "bytes text (b'...')", start, line)
        elif "f" in prefix or (q == "`" and self.lang != "go"):
            self.add("fstr", body, start, line)
        elif q == "'" and self.lang in ("java", "cpp", "csharp", "go"):
            self.add("char", unescape(body, line), start, line)
        else:
            self.add("str", body if raw else unescape(body, line), start, line)
        self.line += s.count("\n", start, self.i)

    def operator(self, ch, start, line):
        s, last = self.s, self.toks[-1] if self.toks else None
        if ch == "/" and self.lang == "javascript" and \
                (last is None or last.kind == "op" and last.value not in (")", "]", "}") or
                 last.value in ("return", "typeof")):
            stop = self.i + 1
            while stop < len(s) and s[stop] not in "/\n":
                stop += 2 if s[stop] == "\\" else 1
            self.i = min(len(s), stop + 1)
            while self.i < len(s) and s[self.i].isalpha():
                self.i += 1
            return self.add("bad", "a regular expression (/.../)", start, line)
        op = next((o for o in OPS if s.startswith(o, self.i)), ch)
        if op == "//" and self.lang != "python":
            op = "/"
        if self.lang == "python" and op in ("::", "&&", "||", "++", "--", "=>", "??", "?.", "<-", "&^"):
            op = op[0]
        if op == "&^" and self.lang != "go" or op == ">>>" and self.lang in ("cpp", "csharp"):
            op = op[:-1]
        if len(op) == 1 and ch not in SINGLE:
            self.i += 1
            return self.add("bad", "a character this language does not use: " + repr(ch), start, line)
        self.i += len(op)
        if op in ("(", "[", "{"):
            self.depth += 1
        elif op in (")", "]", "}"):
            self.depth = max(0, self.depth - 1)
        self.add("op", op, start, line)


def tokens(text, lang):
    return Lexer(text, "javascript" if lang == "typescript" else lang).run()
