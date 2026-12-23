"""Reads Python into the shared tree. Its own small parser: an app may not use compile()."""

from tr_expr import COMPARES, Reader
from tr_tree import Cant, N, cant, assign, assigned, binop, changed, clone, compare, is_num, lib, name, names_in, num, string, walk, whole

LEVELS = {"|": 5, "^": 6, "&": 7, "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "//": 10, "%": 10, "@": 10}
KNOWN_IMPORTS = ("math", "typing", "sys", "__future__", "collections", "dataclasses", "functools", "abc")
HINTS = {"int": "int", "float": "float", "str": "str", "bool": "bool", "None": "void"}
ERRORS = {"ValueError", "TypeError", "KeyError", "IndexError", "RuntimeError", "Exception", "ZeroDivisionError",
          "ArithmeticError", "NotImplementedError", "AssertionError", "StopIteration", "LookupError", "OSError"}
WORDS = {"and", "or", "not", "in", "is", "if", "else", "for", "lambda", "async", "await", "yield", "while", "def",
         "class", "return", "import", "from", "with", "try", "except", "finally", "del", "assert", "as", "elif",
         "global", "nonlocal", "pass", "break", "continue", "raise"}


class PythonReader(Reader):
    # -- expressions --
    def expr(self):
        self.skip_comments()
        if self.at("lambda"):
            self.i += 1
            params = []
            while not self.at(":"):
                params.append(self.ident())
                self.take(",")
            self.need(":")
            return N("lambda", params=params, body=self.expr())
        a = self.either()
        if self.at("if"):
            self.i += 1
            test = self.either()
            self.need("else")
            return N("cond", test=test, a=a, b=self.expr())
        return a

    def either(self):
        a = self.both()
        while self.at("or"):
            self.i += 1
            a = N("or", a=a, b=self.both())
        return a

    def both(self):
        a = self.negated()
        while self.at("and"):
            self.i += 1
            a = N("and", a=a, b=self.negated())
        return a

    def negated(self):
        self.skip_comments()
        if self.at("not"):
            self.i += 1
            return N("not", a=self.negated())
        a, out = self.binary(5), None
        while True:
            self.skip_comments()
            t = self.tok
            if self.at(*COMPARES):
                op = t.value
                self.i += 1
            elif self.at("in"):
                op = "in"
                self.i += 1
            elif self.at("not") and self.ahead().value == "in":
                op = "not in"
                self.i += 2
            elif self.at("is"):
                self.i += 1
                op = "!=" if self.take("not") else "=="
            else:
                return a if out is None else out
            b = self.binary(5)
            if op in ("in", "not in"):
                one = lib("has", b, a)
                one = N("not", a=one) if op == "not in" else one
            else:
                one = compare(op, a, b)
            one.line = t.line
            if out is not None and a.kind not in ("name", "num", "str", "attr", "index", "neg") and any(
                    x.kind in ("call", "method") and getattr(x, "name", "") != "len" for x in walk(a)):
                raise Cant("a chained comparison whose middle part would run twice", t.line)
            out, a = one if out is None else N("and", a=out, b=one), b

    def binary(self, low):
        a = self.unary()
        while True:
            self.skip_comments()
            t = self.tok
            level = LEVELS.get(t.value, 0) if t.kind == "op" else 0
            if level < low:
                return a
            if t.value == "@":
                raise Cant("matrix multiply (@)", t.line)
            self.i += 1
            b = self.binary(level + 1)
            if t.value == "%" and a.kind in ("str", "fmt"):
                a = self.printf([a] + (b.items if b.kind == "tuple" else [b]), t.line)
            else:
                a = binop(t.value, a, b)
            a.line = t.line

    def unary(self):
        self.skip_comments()
        t = self.tok
        if t.kind == "bad":
            raise Cant(t.value, t.line)
        if self.take("-"):
            return N("neg", a=self.unary())
        if self.take("+"):
            return self.unary()
        if self.take("~"):
            return N("inv", a=self.unary())
        a = self.postfix(self.primary())
        self.skip_comments()
        if self.take("**"):
            a = binop("**", a, self.unary())
            a.line = t.line
        return a

    def primary(self):
        t, lit = self.tok, self.literal()
        if lit is not None:
            while self.tok.kind in ("str", "fstr"):               # "a" "b" is one text
                more = self.literal()
                if lit.kind == "str" and more.kind == "str":
                    lit = string(lit.value + more.value)
                else:
                    lit = N("fmt", parts=(lit.parts if lit.kind == "fmt" else [lit]) +
                            (more.parts if more.kind == "fmt" else [more]), line=t.line)
            return lit
        if self.take("("):
            self.skip_comments()
            if self.take(")"):
                return N("tuple", items=[])
            e = self.expr()
            if self.at("for"):
                e = self.comprehension(e)
            elif self.at(","):
                items = [e]
                while self.take(","):
                    self.skip_comments()
                    if self.at(")"):
                        break
                    items.append(self.expr())
                e = N("tuple", items=items)
            self.skip_comments()
            self.need(")")
            return e
        if self.take("["):
            self.skip_comments()
            if self.take("]"):
                return N("list", items=[])
            e = self.expr()
            if self.at("for"):
                e = self.comprehension(e)
                self.need("]")
                return e
            items = [e]
            self.skip_comments()
            while self.take(","):
                self.skip_comments()
                if self.at("]"):
                    break
                items.append(self.expr())
                self.skip_comments()
            self.need("]")
            return N("list", items=items)
        if self.take("{"):
            return self.braces()
        if t.kind == "name" and t.value not in WORDS:
            self.i += 1
            if t.value in ("True", "False"):
                return N("bool", value=t.value == "True")
            return N("none") if t.value == "None" else N("name", id=t.value, line=t.line)
        raise Cant("expected a value and found " + self.found(t), t.line)

    def braces(self):
        pairs, items = [], []
        self.skip_comments()
        while not self.at("}"):
            if self.at("**", "*"):
                raise Cant("unpacking inside { }", self.tok.line)
            k = self.expr()
            if self.take(":"):
                v = self.expr()
                if self.at("for"):
                    raise Cant("a dictionary comprehension", self.tok.line)
                pairs.append((k, v))
            else:
                if self.at("for"):
                    raise Cant("a set comprehension", self.tok.line)
                items.append(k)
            self.skip_comments()
            if not self.take(","):
                break
            self.skip_comments()
        self.need("}")
        if pairs and items:
            raise Cant("a mix of pairs and values inside { }", self.tok.line)
        return N("set", items=items) if items else N("dict", pairs=pairs)

    def comprehension(self, e):
        line = self.tok.line
        self.need("for")
        var = self.loop_names()
        if len(var) != 1:
            raise Cant("a comprehension with more than one loop variable", line)
        self.need("in")
        it, test = self.either(), None
        while self.at("if"):
            self.i += 1
            more = self.either()
            test = more if test is None else N("and", a=test, b=more)
        if self.at("for"):
            raise Cant("a comprehension with two loops", line)
        return N("comp", e=e, var=var[0], iter=it, test=test, line=line)

    def subscript(self, e):
        lo = None if self.at(":") else self.expr()
        if self.take("]"):
            v = whole(lo)
            if v is not None and v < 0:
                if e.kind not in ("name", "attr"):
                    raise Cant("counting back from the end of an expression")
                lo = binop("-", lib("len", e), num(-v))
            return N("index", obj=e, i=lo)
        self.need(":")
        hi = None if self.at("]", ":") else self.expr()
        if self.take(":") and not self.at("]"):
            step = self.expr()
            self.need("]")
            if whole(step) == -1 and lo is None and hi is None:
                return lib("reversed", e)
            raise Cant("a slice with a step")
        self.need("]")
        ends = []
        for x in (lo, hi):
            v = whole(x)
            if v is not None and v < 0:
                if e.kind not in ("name", "attr"):
                    raise Cant("counting back from the end of an expression")
                x = binop("-", lib("len", e), num(-v))
            ends.append(x)
        return N("slice", obj=e, lo=ends[0], hi=ends[1])

    def argument(self):
        if self.at("*", "**"):
            raise Cant("a call with * or **", self.tok.line)
        if self.tok.kind == "name" and self.ahead().value == "=" and self.ahead().kind == "op":
            k = self.ident()
            self.need("=")
            return N("kw", name=k, value=self.expr())
        e = self.expr()
        return self.comprehension(e) if self.at("for") else e

    # -- statements --
    def program(self):
        out = []
        while self.tok.kind != "eof":
            if self.tok.kind in ("nl", "dedent"):
                self.i += 1
                continue
            out += self.statement(True)
        return out

    def block(self):
        self.need(":")
        out = []
        if self.tok.kind == "comment":
            out.append(self.remark())
        if self.tok.kind != "nl":
            return out + self.simple_line()
        self.i += 1
        while self.tok.kind == "comment":
            out.append(self.remark())
        if self.tok.kind != "indent":
            raise Cant("expected an indented block", self.tok.line)
        self.i += 1
        while self.tok.kind not in ("dedent", "eof"):
            if self.tok.kind == "nl":
                self.i += 1
                continue
            out += self.statement()
        if self.tok.kind == "dedent":
            self.i += 1
        return out

    def remark(self):
        t = self.tok
        self.i += 1
        return N("comment", text=t.value, line=t.line, own=t.first)

    def statement(self, top=False):
        start, t, mark = self.i, self.tok, len(self.notes)
        try:
            if t.kind == "comment":
                return [self.remark()]
            return self.spanned(self.compound() if self.at("if", "while", "for", "def", "class", "try", "with", "@", "async",
                                               "match") and not (t.value == "match" and self.ahead().kind == "op"
                                                                 and self.ahead().value in ("=", ".", "(", ",")) \
                else self.simple_line(), start)
        except (Cant, IndexError) as e:
            e = cant(e, t.line)
            del self.notes[mark:]
            self.i = max(self.i, start)
            self.recover(start)
            return [self.kept(start, e.why, e.line or t.line)]

    def recover(self, start):
        """Move past the statement that began at ``start``, with the block under it (and its else parts)."""
        self.i = start
        while True:
            while self.tok.kind not in ("nl", "eof"):
                self.i += 1
            if self.tok.kind == "nl":
                self.i += 1
            j = self.i
            while self.toks[j].kind == "comment":
                j += 1
            if self.toks[j].kind == "indent":
                self.i, deep = j + 1, 1
                while deep and self.tok.kind != "eof":
                    deep += {"indent": 1, "dedent": -1}.get(self.tok.kind, 0)
                    self.i += 1
            if not self.at("else", "elif", "except", "finally") or self.toks[start].value not in (
                    "if", "for", "while", "try", "else", "elif"):
                return

    def simple_line(self):
        out = []
        while True:
            out += self.simple()
            if not self.take(";"):
                break
            if self.tok.kind == "nl":
                break
        if self.tok.kind == "comment":
            out.append(self.remark())
        if self.tok.kind not in ("nl", "eof"):
            raise Cant("did not understand " + self.found(self.tok), self.tok.line)
        if self.tok.kind == "nl":
            self.i += 1
        return out

    def simple(self):
        t, line = self.tok, self.tok.line
        if t.kind == "name" and t.value in WORDS:
            word = t.value
            self.i += 1
            if word in ("pass", "break", "continue"):
                return [] if word == "pass" else [N("brk" if word == "break" else "cont", line=line)]
            if word == "return":
                return [N("ret", value=None if self.tok.kind in ("nl", "comment", "op") and
                          not self.at("(", "[", "{", "-", "~", "+") else self.values(), line=line)]
            if word in ("import", "from"):
                return self.imported(line)
            if word in ("global", "nonlocal"):
                names = [self.ident()]
                while self.take(","):
                    names.append(self.ident())
                return [N("global", names=names, line=line)] if word == "global" else self.no("nonlocal", line)
            if word == "raise":
                return [self.raised(line)]
            if word == "assert":
                test, why = self.expr(), None
                if self.take(","):
                    why = self.expr()
                return [N("if", test=N("not", a=test), body=[N("raise", error="AssertionError", line=line,
                                                                 value=why or string("assertion failed"))],
                          orelse=[], line=line)]
            if word == "del":
                e = self.expr()
                if e.kind != "index":
                    raise Cant("del of a name", line)
                return [N("expr", value=lib("delat", e.obj, e.i), line=line)]
            if word not in ("not", "lambda"):
                raise Cant("'" + word + "'", line)
            self.i -= 1
        first = self.values()
        if self.at(":"):                                       # x: int = 3
            self.take(":")
            hint = self.hint()
            value = self.values() if self.take("=") else None
            return [assign(first, value, True, hint)] if value is not None else \
                [N("let", name=first.id, hint=hint, line=line)] if first.kind == "name" else []
        if self.tok.kind == "op" and self.tok.value.endswith("=") and self.tok.value not in COMPARES + ("=",):
            op = self.tok.value[:-1]
            self.i += 1
            return [N("aug", op=op, target=self.target(first), value=self.values(), line=line)]
        if self.at("="):
            chain = [first]
            while self.take("="):
                chain.append(self.values())
            value = chain.pop()
            if len(chain) > 1 and value.kind not in ("num", "str", "bool", "none", "name"):
                raise Cant("a = b = value, with a value that is not simple", line)
            out = []
            for target in chain:
                if target.kind in ("tuple", "list"):
                    out += self.several(target.items, value, line)
                else:
                    s = assign(self.target(target), value)
                    s.line = line
                    out.append(s)
            return out
        if first.kind == "str":
            return [N("comment", text=first.value.strip(), line=line, own=True)]
        if first.kind == "call" and first.name == "print":
            return [self.printing(first.args, line)]
        return [N("expr", value=first, line=line)]

    def no(self, what, line):
        raise Cant("'" + what + "'", line)

    def several(self, targets, value, line):
        if value.kind not in ("tuple", "list") or len(value.items) != len(targets):
            raise Cant("taking a group of values apart", line)
        return several(targets, value.items, line)

    def target(self, e):
        if e.kind not in ("name", "attr", "index"):
            raise Cant("giving a value to " + {"slice": "a slice"}.get(e.kind, "this expression"), e.line)
        return e

    def values(self):
        if self.at("*"):
            raise Cant("unpacking with *", self.tok.line)
        e = self.expr()
        if not self.at(","):
            return e
        items = [e]
        while self.take(","):
            if self.tok.kind in ("nl", "comment") or self.at("="):
                break
            items.append(self.expr())
        return N("tuple", items=items)

    def imported(self, line):
        self.i -= 1
        start = self.i
        from_ = self.at("from")
        self.i += 1
        while self.at("."):
            self.i += 1
        module = self.ident() if self.tok.kind == "name" else ""
        while self.tok.kind not in ("nl", "eof", "comment") and not self.at(";"):
            if self.at("as") or not from_ and self.at(","):
                raise Cant("this kind of import", line)
            self.i += 1
        if module not in KNOWN_IMPORTS:
            raise Cant("the library '" + module + "' has no translation", self.toks[start].line)
        return []

    def raised(self, line):
        if self.tok.kind in ("nl", "comment", "eof"):
            raise Cant("raising the same error again", line)
        e = self.expr()
        if self.at("from"):
            raise Cant("raise ... from ...", line)
        if e.kind == "name" and e.id in ERRORS:
            return N("raise", error=e.id, value=string(e.id), line=line)
        if e.kind == "call" and e.name in ERRORS and len(e.args) <= 1:
            return N("raise", error=e.name, value=e.args[0] if e.args else string(e.name), line=line)
        raise Cant("an error class of your own", line)

    def printing(self, args, line):
        sep, end, plain = " ", "\n", []
        for a in args:
            if a.kind != "kw":
                plain.append(a)
            elif a.name in ("sep", "end") and a.value.kind == "str":
                sep, end = (a.value.value, end) if a.name == "sep" else (sep, a.value.value)
            elif a.name != "flush":
                raise Cant("print with " + a.name + "=", line)
        if sep != " " or end not in ("\n", ""):
            parts = []
            for i, a in enumerate(plain):
                parts += ([string(sep)] if i and sep else []) + [a]
            newline = end.endswith("\n")
            end = end[:-1] if newline else end
            parts += [string(end)] if end else []
            plain = [N("fmt", parts=parts, line=line)] if parts else []
            return N("print", args=plain, newline=newline, line=line)
        return N("print", args=plain, newline=end == "\n", line=line)

    def hint(self):
        """A type hint -> a type, or None when it says nothing useful here."""
        t = self.tok
        if t.kind == "str":
            self.i += 1
            return ("cls", t.value) if t.value.isidentifier() else None
        word = self.ident()
        while self.take("."):
            word = self.ident()
        inner = []
        if self.take("["):
            while not self.at("]"):
                if self.at("["):
                    raise Cant("a function type", t.line)
                inner.append(self.hint())
                self.take(",")
            self.need("]")
        out = HINTS.get(word) or {"list": ("list", None), "List": ("list", None), "dict": ("dict", None, None),
                                  "Dict": ("dict", None, None), "set": ("set", None), "Set": ("set", None)}.get(word)
        if isinstance(out, tuple) and len(inner) == len(out) - 1:
            out = (out[0],) + tuple(inner)
        if word == "Optional" and inner:
            out = inner[0]
        elif out is None and word[:1].isupper() and word not in (
                "Any", "Union", "Tuple", "Callable", "Iterable", "Iterator", "Sequence", "Optional"):
            out = ("cls", word)
        while self.take("|"):
            other = self.hint()
            out = out if other == "void" else other if out == "void" else None
        return out

    def loop_names(self):
        paren = self.take("(")
        out = []
        while True:
            if self.take("("):
                raise Cant("nested loop variables", self.tok.line)
            out.append(self.ident())
            if not self.take(","):
                break
        if paren:
            self.need(")")
        return out

    def compound(self):
        t, line = self.tok, self.tok.line
        self.i += 1
        if t.value == "if":
            return self.conditional(line)
        if t.value == "while":
            test = self.expr()
            body = self.block()
            self.no_else("while")
            return [N("while", test=test, body=body, line=line)]
        if t.value == "for":
            names = self.loop_names()
            self.need("in")
            it = self.values()
            body = self.block()
            self.no_else("for")
            return self.loop(names, it, body, line)
        if t.value == "def":
            return [self.function(line)]
        if t.value == "class":
            return self.klass(line)
        if t.value == "@":
            return self.marked(line)
        if t.value == "try":
            return [self.trying(line)]
        raise Cant({"with": "with (opening files and the like)", "match": "match",
                    "async": "async code"}[t.value], line)

    def conditional(self, line):
        test = self.expr()
        body, orelse = self.block(), []
        ahead = []
        while self.tok.kind == "comment" and self.next_real() in ("elif", "else"):
            ahead.append(self.remark())
        if self.at("elif"):
            at = self.tok.line
            self.i += 1
            orelse = self.conditional(at)
        elif self.at("else"):
            self.i += 1
            orelse = self.block()
        body += ahead
        if test.kind == "cmp" and test.a.kind == "name" and test.a.id == "__name__" and not orelse:
            return [N("main", body=body, line=line)]
        return [N("if", test=test, body=body, orelse=orelse, line=line)]

    def next_real(self):
        j = self.i
        while self.toks[j].kind == "comment":
            j += 1
        return self.toks[j].value

    def no_else(self, what):
        if self.at("else"):
            raise Cant("a " + what + " loop with an else", self.tok.line)

    def loop(self, names, it, body, line):
        if it.kind == "call" and it.name == "range" and len(names) == 1:
            return [counted_range(names[0], it.args, body, line)]
        if it.kind == "call" and it.name == "enumerate" and len(names) == 2:
            start = [a.value if a.kind == "kw" else a for a in it.args[1:]]
            if start and not is_num(start[0], 0):
                body = [assign(name(names[0]), binop("+", name(names[0] + "_at"), start[0]))] + body
                names = [names[0] + "_at", names[1]]
            return [N("enum", var=names[0], var2=names[1], iter=it.args[0], body=body, line=line)]
        if it.kind == "method" and it.name == "items" and len(names) == 2:
            return [N("items", var=names[0], var2=names[1], iter=it.obj, body=body, line=line)]
        known = pairs_apart(names, it, body, line)
        if known:
            return known
        if len(names) != 1:
            raise Cant("a loop that takes groups of values apart", line)
        if it.kind == "tuple":
            it = N("list", items=it.items)
        if it.kind == "method" and it.name == "keys":
            it = it.obj
        return [N("each", var=names[0], iter=it, body=body, line=line)]

    def function(self, line):
        fname, params = self.ident(), []
        self.need("(")
        self.skip_comments()
        while not self.at(")"):
            if self.at("*", "**", "/"):
                raise Cant("a function that takes * or ** or / arguments", line)
            p = N("param", name=self.ident(), hint=None, default=None)
            if self.take(":"):
                p.hint = self.hint()
            if self.take("="):
                p.default = self.expr()
                if p.default.kind not in ("num", "str", "bool", "none", "neg"):
                    raise Cant("a default value that is not a simple number, text or None", line)
            params.append(p)
            self.skip_comments()
            self.take(",")
            self.skip_comments()
        self.need(")")
        hint = self.hint() if self.take("->") else None
        body = self.block()
        if any(n.kind == "func" for n in body):
            raise Cant("a function inside a function", line)
        shared = [x for n in body if n.kind == "global" for x in n.names]
        body = [n for n in body if n.kind != "global"]
        return N("func", name=fname, params=params, hint=hint, body=body, shared=shared, line=line)

    def marked(self, line):
        """@staticmethod, @property and @dataclass; any other decorator changes what the code does."""
        mark = self.ident()
        while self.take("."):
            mark = self.ident()
        if mark not in ("staticmethod", "property", "dataclass", "abstractmethod", "override") or self.at("("):
            raise Cant("the decorator @" + mark, line)
        self.skip_comments()
        while self.tok.kind == "nl":
            self.i += 1
        line = self.tok.line
        if self.take("class"):
            return self.klass(line, mark == "dataclass")
        self.need("def")
        f = self.function(line)
        f.mark = mark
        return [f]

    def klass(self, line, data=False):
        cname, base = self.ident(), None
        if self.take("("):
            if not self.at(")"):
                base = self.ident()
            if self.at(",", "=", "."):
                raise Cant("a class with several parents", line)
            self.need(")")
        if base in ERRORS:
            raise Cant("an error class of your own", line)
        base = None if base in ("object", "ABC") else base
        methods, fields, remarks, statics = [], [], [], []
        inside = self.block()
        own = {n.target.name for n in walk(inside) if n.kind in ("assign", "aug") and n.target.kind == "attr"
               and n.target.obj.kind == "name" and n.target.obj.id == "self"}
        for s in inside:
            if s.kind == "func" and getattr(s, "mark", "") == "staticmethod":
                s.owner, s.before, remarks = cname, remarks, []
                statics.append(s)
            elif s.kind == "func":
                if not s.params or s.params[0].name != "self":
                    raise Cant("a method without self", s.line)
                s.params = s.params[1:]
                own_self(s)
                s.init, s.getter = s.name == "__init__", getattr(s, "mark", "") == "property"
                if s.name.startswith("__") and s.name not in ("__init__", "__str__", "__repr__"):
                    raise Cant("the special method " + s.name, s.line)
                s.name = "__str__" if s.name == "__repr__" and "__str__" not in [m.name for m in methods] else s.name
                s.before, remarks = remarks, []
                methods.append(s)
            elif s.kind == "comment":
                remarks.append(s)
            elif s.kind in ("assign", "let") and data:                       # @dataclass
                fields.append(s)
            elif s.kind == "let":
                pass
            elif s.kind == "assign" and s.target.kind == "name":
                if s.target.id in own:
                    raise Cant("a value the class shares until an object gets its own ('" + s.target.id + "')", s.line)
                s.owner = cname
                statics.append(s)
            elif s.kind == "bad":
                methods.append(s)
            else:
                raise Cant("code in a class outside its methods", s.line)
        if data and not any(m.kind == "func" and m.init for m in methods):
            methods.insert(0, from_values(fields, line))
        return statics + [N("class", name=cname, base=base, fields=[], methods=methods, remarks=remarks, line=line)]

    def trying(self, line):
        body, handler, var, final, seen = self.block(), [], None, [], 0
        while self.at("except"):
            self.i += 1
            seen += 1
            if not self.at(":"):
                kind = self.expr()
                if kind.kind != "name" or kind.id != "Exception":
                    self.note(line, "except catches every error in the translation, not only the ones it names")
                if self.take("as"):
                    var = self.ident()
            handler = self.block()
        if seen > 1:
            raise Cant("several except parts", line)
        if self.at("else"):
            raise Cant("try with else", line)
        if self.at("finally"):
            self.i += 1
            final = self.block()
        return N("try", body=body, name=var, handler=handler, final=final, caught=bool(seen), line=line)


def from_values(fields, line):
    """The constructor @dataclass writes: one value for each field, in order."""
    params = []
    for f in fields:
        word = f.name if f.kind == "let" else f.target.id
        value = getattr(f, "value", None)
        if value is not None and value.kind not in ("num", "str", "bool", "none", "neg"):
            raise Cant("a default value that is not a simple number, text or None", f.line)
        params.append(N("param", name=word, hint=f.hint, default=value))
    return N("func", name="__init__", init=True, params=params, hint="void", shared=None, line=line, before=[],
             body=[assign(N("attr", obj=N("self"), name=p.name), name(p.name)) for p in params])


def several(targets, values, line):
    """a, b = x, y. One after the other when no value needs what an earlier one replaced; else all at once."""
    done = set()
    for t, v in zip(targets, values):
        if t.kind not in ("name", "attr", "index"):
            raise Cant("taking a group of values apart", line)
        if names_in(v) & done or t.kind != "name" or names_in(t) & done:
            return [N("multi", targets=targets, values=values, line=line)]
        done.add(t.id)
    out = [assign(t, v) for t, v in zip(targets, values)]
    for s in out:
        s.line = line
    return out


def pairs_apart(names, it, body, line):
    """for k, v in sorted(d.items()) and for a, b in zip(x, y), for plain variables d, x and y."""
    if it.kind != "call" or len(names) != 2 or not it.args:
        return None
    one, moved = it.args[0], assigned(body) | changed(body)
    if it.name == "sorted" and one.kind == "method" and one.name == "items" and one.obj.kind == "name" and \
            one.obj.id not in moved:
        rest = [clone(a) for a in it.args[1:]]
        for a in rest:
            if a.kind == "kw" and a.name == "key" and a.value.kind == "lambda" and len(a.value.params) == 1:
                pair, seen = a.value.params[0], 0
                for n in walk(a.value.body):
                    if n.kind == "index" and n.obj.kind == "name" and n.obj.id == pair and whole(n.i) in (0, 1):
                        n.become(name(pair) if whole(n.i) == 0 else N("index", obj=clone(one.obj), i=name(pair)))
                        seen += 1
                if sum(n.kind == "name" and n.id == pair for n in walk(a.value.body)) != seen:
                    return None                        # the pair itself is used
        order = N("call", name="sorted", args=[clone(one.obj)] + rest, line=line)
        value = assign(name(names[1]), N("index", obj=clone(one.obj), i=name(names[0])))
        return [N("each", var=names[0], iter=order, body=[value] + body, line=line)]
    if it.name == "zip" and len(it.args) == 2 and all(a.kind == "name" and a.id not in moved for a in it.args):
        at = names[0] + "_at"
        ends_at = [N("call", name="len", args=[clone(a)], line=line) for a in it.args]
        body = [assign(name(w), N("index", obj=clone(a), i=name(at))) for w, a in zip(names, it.args)] + body
        return [N("range", var=at, start=num(0), stop=N("call", name="min", args=ends_at, line=line), step=num(1),
                  body=body, line=line)]
    return None


def counted_range(var, args, body, line):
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


def own_self(func):
    for n in walk(func.body):
        if n.kind == "name" and n.id == "self":
            n.become(N("self"))


__all__ = ["PythonReader", "several", "counted_range"]
