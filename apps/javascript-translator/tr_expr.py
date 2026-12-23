"""What every reader shares: moving through the tokens, expressions, f-strings, and keeping what it cannot read."""

from tr_lex import tokens, unescape
from tr_tree import Cant, N, assign, assigned, binop, clone, compare, is_num, name, num, string, walk, whole

C_LEVELS = {"??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "===": 7, "!==": 7,
            "<": 8, ">": 8, "<=": 8, ">=": 8, "<<": 9, ">>": 9, ">>>": 9, "+": 10, "-": 10,
            "*": 11, "/": 11, "%": 11, "**": 13}
GO_LEVELS = {"||": 2, "&&": 3, "==": 7, "!=": 7, "<": 7, ">": 7, "<=": 7, ">=": 7, "+": 10, "-": 10, "|": 10,
             "^": 10, "*": 11, "/": 11, "%": 11, "<<": 11, ">>": 11, "&": 11}
COMPARES = ("==", "!=", "===", "!==", "<", ">", "<=", ">=")


class Reader:
    """Base of the readers. ``lang`` is the source language."""

    levels = C_LEVELS

    def __init__(self, text, lang, toks=None):
        self.text, self.lang = text, lang
        self.toks = tokens(text, lang) if toks is None else toks
        self.i, self.notes, self.fresh = 0, [], 0

    # -- tokens --
    @property
    def tok(self):
        return self.toks[self.i]

    def skip_comments(self):
        while self.tok.kind == "comment":
            self.i += 1

    def ahead(self, n=1):
        i, left = self.i, n
        while left and i < len(self.toks) - 1:
            i += 1
            if self.toks[i].kind != "comment":
                left -= 1
        return self.toks[i]

    def at(self, *values):
        """Is the token here one of these words or signs? (Never true for text in quotes.)"""
        t = self.tok
        return t.kind in ("op", "name") and t.value in values

    def take(self, *values):
        if self.at(*values):
            self.i += 1
            return True
        return False

    def need(self, value):
        t = self.tok
        if not self.take(value):
            raise Cant("expected '" + value + "' and found " + self.found(t), t.line)

    def found(self, t):
        return "the end of the program" if t.kind == "eof" else "the end of the line" if t.kind == "nl" \
            else "'" + str(t.value or t.kind)[:30] + "'"

    def ident(self):
        t = self.tok
        if t.kind != "name":
            raise Cant("expected a name and found " + self.found(t), t.line)
        self.i += 1
        return t.value

    def temp(self, stem):
        self.fresh += 1
        return stem + str(self.fresh)

    def note(self, line, text):
        self.notes.append((line, text))

    def source(self, start, end):
        """The lines of the source from token ``start`` up to token ``end``."""
        a = self.toks[start].at
        b = max(a, self.toks[max(start, end - 1)].end)
        begin = self.text.rfind("\n", 0, a) + 1
        begin = begin if not self.text[begin:a].strip() else a
        return self.text[begin:b].rstrip().split("\n")

    def spanned(self, out, start):
        """Remember where in the text each of these statements came from."""
        a = self.toks[start].at
        b = max(a, self.toks[max(start, self.i - 1)].end)
        for s in out:
            if not hasattr(s, "span"):
                s.span = (a, b)
        return out

    # -- expressions, C style (the Python reader has its own) --
    def expr(self):
        return self.ternary()

    def ternary(self):
        self.skip_comments()
        test = self.binary(1)
        if self.at("?"):
            self.take("?")
            a = self.ternary()
            self.skip_comments()
            self.need(":")
            return N("cond", test=test, a=a, b=self.ternary())
        return test

    def binary(self, low):
        a = self.unary()
        while True:
            self.skip_comments()
            t = self.tok
            level = self.levels.get(t.value, 0) if t.kind == "op" else 0
            if level < low or self.stop_here(t):
                return a
            self.i += 1
            self.skip_comments()
            b = self.binary(level if t.value == "**" else level + 1)
            a = self.join(t.value, a, b)
            a.line = t.line

    def stop_here(self, t):
        return False

    def join(self, op, a, b):
        op = {"===": "==", "!==": "!="}.get(op, op)
        if op in COMPARES:
            return compare(op, a, b)
        if op in ("&&", "||"):
            return N("and" if op == "&&" else "or", a=a, b=b)
        if op == "??":
            return N("or", a=a, b=b, null=True)
        if op == ">>>":
            raise Cant("the unsigned shift >>>")
        if self.lang in ("javascript", "typescript"):
            op = {"%": "rem"}.get(op, op)
        elif self.lang != "python":
            op = {"/": "cdiv", "%": "rem"}.get(op, op)
        return binop(op, a, b)

    def unary(self):
        self.skip_comments()
        t = self.tok
        if t.kind == "bad":
            raise Cant(t.value, t.line)
        if self.take("!"):
            return N("not", a=self.unary())
        if self.take("-"):
            return N("neg", a=self.unary())
        if self.take("+"):
            return self.unary()
        if self.take("~"):
            return N("inv", a=self.unary())
        if self.at("++", "--"):
            raise Cant(t.value + " inside a bigger expression", t.line)
        return self.postfix(self.primary())

    def args(self, close=")"):
        out = []
        self.skip_comments()
        while not self.at(close):
            out.append(self.argument())
            self.skip_comments()
            if not self.take(","):
                break
            self.skip_comments()
        self.need(close)
        return out

    def argument(self):
        return self.expr()

    def postfix(self, e):
        while True:
            t = self.tok
            if self.at(".", "->", "?."):
                self.i += 1
                e = N("attr", obj=e, name=self.ident(), line=t.line)
            elif self.at("("):
                self.i += 1
                e = self.called(e, self.args())
                e.line = t.line
            elif self.at("["):
                self.i += 1
                e = self.subscript(e)
                e.line = t.line
            elif self.at("++", "--") and self.lang != "go":           # in Go it is always a line of its own
                raise Cant(t.value + " inside a bigger expression", t.line)
            else:
                more = self.suffix(e)
                if more is None:
                    return e
                e = more

    def suffix(self, e):
        return None

    def subscript(self, e):
        i = self.expr()
        self.need("]")
        return N("index", obj=e, i=i)

    def called(self, f, args):
        if f.kind == "attr":
            return N("method", obj=f.obj, name=f.name, args=args)
        if f.kind == "super":
            return N("call", name="super", args=args)
        if f.kind == "name":
            return N("call", name=f.id, args=args)
        raise Cant("calling the result of an expression")

    def literal(self):
        """A number, some text, or None when neither is here."""
        t = self.tok
        if t.kind == "num":
            self.i += 1
            n = num(t.value.rstrip("L"))
            n.long = t.value.endswith("L")
            return n
        if t.kind in ("str", "char"):
            self.i += 1
            n = string(t.value)
            n.char = t.kind == "char"
            return n
        if t.kind == "fstr":
            self.i += 1
            return self.template(t.value, t.line)
        return None

    # -- text with expressions in it --
    def template(self, body, line):
        dollar = self.lang in ("javascript", "typescript")
        parts, plain, i = [], "", 0
        while i < len(body):
            two = body[i:i + 2]
            if two[:1] == "\\":
                plain += two
                i += 2
            elif not dollar and two in ("{{", "}}"):
                plain += two[0]
                i += 2
            elif two == "${" if dollar else two[:1] == "{":
                i += 2 if dollar else 1
                start, deep, quote = i, 0, ""
                while i < len(body) and (deep or quote or body[i] != "}"):
                    ch = body[i]
                    if quote:
                        quote = "" if ch == quote else quote
                    elif ch in "\"'`":
                        quote = ch
                    else:
                        deep += (ch in "([{") - (ch in ")]}")
                    i += 1
                inside = body[start:i]
                i += 1
                if plain:
                    parts.append(string(unescape(plain, line)))
                    plain = ""
                parts.append(self.hole(inside, line))
            else:
                plain += two[:1]
                i += 1
        if plain:
            parts.append(string(unescape(plain, line)))
        return N("fmt", parts=parts, line=line)

    def hole(self, inside, line):
        """One {expression:format} of a template."""
        sub = type(self)(inside, self.lang)
        sub.shapes = getattr(self, "shapes", set())
        e = sub.expr()
        spec = ""
        if sub.at(":") and self.lang in ("python", "csharp"):
            spec = inside[sub.tok.end:].strip()
            sub.i = len(sub.toks) - 1
        if sub.tok.kind == "nl":
            sub.i += 1
        if sub.tok.kind != "eof":
            raise Cant("this part of the text: {" + inside[:40] + "}", line)
        return with_spec(e, spec, line)

    def printf(self, args, line):
        """printf-style text: "%d items %.2f" with its values -> a template."""
        if not args or args[0].kind != "str":
            raise Cant("a format text that is not written out", line)
        text, values, parts, plain, i = args[0].value, list(args[1:]), [], "", 0
        while i < len(text):
            if text[i] != "%":
                plain += text[i]
                i += 1
                continue
            j = i + 1
            while j < len(text) and (text[j].isdigit() or text[j] in ".-+# l"):
                j += 1
            kind, spec = text[j:j + 1], text[i + 1:j].replace("l", "")
            i = j + 1
            if kind == "%":
                plain += "%"
                continue
            if kind == "n":
                plain += "\n"
                continue
            if kind not in tuple("dsvficuxqtT") or kind == "t" and self.lang != "go" or kind == "T" or kind in ("x", "q") or not values:
                raise Cant("the format %" + spec + kind, line)
            if plain:
                parts.append(string(plain))
                plain = ""
            spec = spec or (".6" if kind == "f" else "")
            parts.append(with_spec(values.pop(0), spec + ("f" if kind == "f" else ""), line))
        if plain:
            parts.append(string(plain))
        return N("fmt", parts=parts, line=line)

    # -- statements that cannot be read --
    def kept(self, start, why, line):
        self.note(line, why)
        return N("bad", lines=self.source(start, self.i), why=why, line=line)


def with_spec(e, spec, line=0):
    """An expression with a format: only 'so many digits after the point' is translated."""
    if not spec or spec == "d":
        return e
    digits = spec[1:-1] if spec[:1] == "." and spec[-1:] == "f" else spec[1:] if spec[:1] in "FN" else ""
    if digits.isdigit() and (spec[0] != "N"):
        return N("fixed", a=e, digits=int(digits), line=line)
    raise Cant("the number format '" + spec + "'", line)


def printed(parts, line, newline=True):
    """A print statement from one template, dropping a line end the text already has."""
    if parts.kind == "fmt" and newline is None:
        newline = False
        last = parts.parts[-1] if parts.parts else None
        if last is not None and last.kind == "str" and last.value.endswith("\n"):
            last.value, newline = last.value[:-1], True
            if not last.value:
                parts.parts.pop()
    return N("print", args=[parts] if parts.kind != "fmt" or parts.parts else [], newline=newline, line=line)


def counted(init, test, step, body, changed_names):
    """for (i = a; i < b; i += c) with nothing in the body moving i or b -> a counted loop, else None."""
    if init is None or test is None or step is None or init.kind != "assign" or init.target.kind != "name" \
            or test.kind != "cmp" or step.kind != "aug" or step.target.kind != "name":
        return None
    var = init.target.id
    if test.a.kind != "name" or test.a.id != var or step.target.id != var or step.op not in ("+", "-") \
            or step.value.kind != "num" or "." in step.value.text or var in changed_names:
        return None
    up = step.op == "+"
    if test.op not in (("<", "<=") if up else (">", ">=")):
        return None
    if var in {n.id for n in _names(test.b)} or {n.id for n in _names(test.b)} & changed_names:
        return None
    if any(n.kind in ("call", "attr", "self") and not (n.kind == "attr" and n.name in ("length", "Length", "Count"))
           or n.kind == "method" and n.name not in ("size", "length", "Count", "len") for n in walk(test.b)):
        return None
    stop = test.b
    if test.op in ("<=", ">="):
        v = int(stop.text) if stop.kind == "num" and stop.text.isdigit() else None
        one = 1 if up else -1
        if v is not None and v + one >= 0:
            stop = num(v + one)
        elif v is not None:
            stop = N("neg", a=num(-(v + one)))
        elif stop.kind == "bin" and stop.op == ("-" if up else "+") and is_num(stop.b, 1):
            stop = stop.a
        else:
            stop = binop("+" if up else "-", stop, num(1))
    by = num(step.value.text)
    return N("range", var=var, start=init.value, stop=stop, step=by if up else N("neg", a=by), body=body,
             line=init.line, hint=getattr(init, "hint", None))


def counted_range(var, args, body, line):
    """Python's for i in range(a, b, c)"""
    if not 1 <= len(args) <= 3 or any(a.kind == "kw" for a in args):
        raise Cant("this use of range", line)
    start = args[0] if len(args) > 1 else num(0)
    stop = args[1] if len(args) > 1 else args[0]
    step = args[2] if len(args) > 2 else num(1)
    if whole(step) == 0:
        raise Cant("range with a step of 0", line)
    if var in assigned(body):                              # Python's loop does not care; a C loop would
        body = [assign(name(var), name(var + "_at"))] + body
        var = var + "_at"
    return N("range", var=var, start=start, stop=stop, step=step, body=body, line=line)


def _names(node):
    return [n for n in walk(node) if n.kind == "name"]


def dotted(e):
    if e.kind == "name":
        return e.id
    if e.kind == "call":
        return e.name
    if e.kind in ("attr", "method") and e.obj.kind in ("name", "attr"):
        return dotted(e.obj) + "." + e.name
    return ""


def before_continue(body, step):
    """for (;;step) becomes while: every continue of this loop has to take the step first."""
    i = 0
    while i < len(body):
        s = body[i]
        if s.kind == "cont":
            body[i:i] = clone(step)
            i += len(step)
        elif s.kind == "if":
            before_continue(s.body, step)
            before_continue(s.orelse, step)
        elif s.kind == "block":
            before_continue(s.body, step)
        elif s.kind == "try":
            before_continue(s.body, step)
            before_continue(s.handler, step)
        i += 1
