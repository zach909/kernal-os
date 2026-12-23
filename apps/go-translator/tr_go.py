"""Reads Go into the shared tree: C-style expressions, its own declarations, loops and structs."""

from tr_expr import GO_LEVELS, Reader, before_continue, counted, dotted, printed
from tr_tree import (Cant, N, cant, assign, assigned, changed, clone, compare, has_break, lib, name, num, string, walk, zero)

TYPES = {"int": "int", "int64": "int", "int32": "int", "int16": "int", "int8": "int", "uint": "int", "uint8": "int",
         "uint32": "int", "uint64": "int", "float64": "float", "float32": "float", "string": "str", "bool": "bool",
         "rune": "char", "byte": "char", "any": None, "error": "str"}


class GoReader(Reader):
    levels = GO_LEVELS

    def __init__(self, text, lang, toks=None):
        super().__init__(text, lang, toks)
        self.structs, self.bare = {}, 0

    def type_(self):
        t = self.tok
        if self.take("*"):
            return self.type_()
        if self.take("["):
            if not self.at("]"):
                self.expr()
            self.need("]")
            return ("list", self.type_())
        if self.at("map"):
            self.i += 1
            self.need("[")
            k = self.type_()
            self.need("]")
            v = self.type_()
            return ("set", k) if v == "bool" else ("dict", k, v)
        if self.at("func", "chan", "struct", "interface"):
            raise Cant("the type '" + t.value + "'", t.line)
        word = self.ident()
        if word == "strings" and self.at(".") and self.ahead().value == "Builder":        # a text that is added to
            self.i += 2
            return "str"
        if self.at("."):
            raise Cant("the library type " + word, t.line)
        if word in ("int32", "int16", "int8", "uint", "uint8", "uint32", "uint64"):
            self.note(t.line, "'" + word + "' is a plain int here: check it where it wraps around or goes below 0")
        return TYPES[word] if word in TYPES else ("cls", word)

    # -- expressions --
    def unary(self):
        if self.at("&") and self.ahead().kind == "name":
            self.i += 1
        if self.at("*", "<-"):
            raise Cant("a pointer or channel read", self.tok.line)
        return super().unary()

    def primary(self):
        t, lit = self.tok, self.literal()
        if lit is not None:
            return lit
        if self.take("("):
            keep, self.bare = self.bare, 0
            e = self.expr()
            self.need(")")
            self.bare = keep
            return N("paren", a=e)
        if self.at("[", "map"):
            kind = self.type_()
            if self.take("("):
                return N("cast", to=kind, a=self.args()[0], line=t.line)
            return self.composite(kind, t.line)
        if self.at("func"):
            raise Cant("a function inside an expression", t.line)
        if t.kind != "name":
            raise Cant("expected a value and found " + self.found(t), t.line)
        self.i += 1
        if t.value in ("true", "false"):
            return N("bool", value=t.value == "true")
        if t.value == "nil":
            return N("none")
        if self.at("{") and not self.bare and t.value[:1].isupper() or self.at("{") and t.value in self.structs \
                and not self.bare:
            return self.composite(("cls", t.value), t.line)
        if self.at("(") and t.value in ("make", "new"):
            self.i += 1
            kind = self.type_()
            args = []
            while self.take(","):
                args.append(self.expr())
            self.need(")")
            if kind[0] == "list" and args and not (args[0].kind == "num" and args[0].text == "0"):
                return lib("fill", N("empty", type=kind[1]), args[0])
            return N("empty", type=kind)
        if self.at("(") and t.value in TYPES and t.value != "error":
            self.i += 1
            e = self.expr()
            self.need(")")
            return N("cast", to=TYPES[t.value], a=e, line=t.line)
        return N("name", id=t.value, line=t.line)

    def args(self, close=")"):
        keep, self.bare = self.bare, 0
        out = super().args(close)
        self.bare = keep
        return out

    def argument(self):
        if self.at("func"):
            raise Cant("a function inside an expression", self.tok.line)
        e = self.expr()
        return N("spread", a=e) if self.take("...") else e

    def subscript(self, e):
        lo = None if self.at(":") else self.expr()
        if self.take("]"):
            return N("index", obj=e, i=lo)
        self.need(":")
        hi = None if self.at("]") else self.expr()
        self.need("]")
        return N("slice", obj=e, lo=lo, hi=hi)

    def composite(self, kind, line):
        """T{...}: a list, a map, a set or a struct."""
        self.need("{")
        keep, self.bare = self.bare, 0
        pairs, items = [], []
        self.skip_comments()
        while not self.at("}"):
            if self.at("{"):
                e = self.composite(kind[1], line)
            else:
                e = self.expr()
            if self.take(":"):
                v = self.composite(kind[2], line) if self.at("{") else self.expr()
                pairs.append((e, v))
            else:
                items.append(e)
            self.skip_comments()
            if not self.take(","):
                break
            self.skip_comments()
        self.need("}")
        self.bare = keep
        if kind[0] == "cls":
            if pairs:
                return N("new", type=kind, args=[N("kw", name=k.id, value=v) for k, v in pairs], items=None, line=line)
            return N("new", type=kind, args=items, items=None, line=line)
        if kind[0] == "dict":
            return N("dict", pairs=pairs, hint=kind)
        if kind[0] == "set":
            return N("set", items=[k for k, _v in pairs], hint=kind)
        return N("list", items=items, hint=kind)

    # -- statements --
    def program(self):
        out = []
        while self.tok.kind != "eof":
            if self.take(";"):
                continue
            out += self.statement()
        return self.with_methods(out)

    def with_methods(self, out):
        """func (d Dog) Speak() goes into the class it belongs to."""
        for f in [s for s in out if s.kind == "func" and getattr(s, "receiver", None)]:
            c = next((s for s in out if s.kind == "class" and s.name == f.receiver), None)
            if c is not None:
                f.init, f.before = False, []
                if f.name == "String":
                    f.name = "__str__"
                c.methods.append(f)
                out.remove(f)
        kinds = [s for s in out if s.kind == "class"]
        faces = sorted((c for c in kinds if getattr(c, "face", False)), key=lambda c: -len(c.methods))
        for c in kinds:
            has = {f.name for f in c.methods if f.kind == "func"}
            fit = [] if c in faces else [f for f in faces if {m.name for m in f.methods} <= has]
            if fit:
                c.base = fit[0].name
            for f in fit[1:]:
                self.note(c.line, "'" + c.name + "' keeps one parent, '" + c.base + "'; '" + f.name + "' is left out")
        return out

    def block(self):
        self.need("{")
        out = []
        while not self.at("}"):
            if self.tok.kind == "eof":
                raise Cant("a { that is never closed", self.tok.line)
            if self.take(";"):
                continue
            out += self.statement()
        self.i += 1
        return out

    def statement(self):
        start, t, mark = self.i, self.tok, len(self.notes)
        if t.kind == "eof":                # not kept as a comment here: the statement around it ends too
            raise Cant("the program stops in the middle of something", t.line)
        try:
            if t.kind == "comment":
                self.i += 1
                return [N("comment", text=t.value, line=t.line, own=t.first)]
            self.bare = 0
            out = self.one()
            for s in out:
                s.line = s.line or t.line
            if not (self.tok.first or self.at("}", ";") or self.tok.kind in ("eof", "comment")):
                raise Cant("did not understand " + self.found(self.tok), self.tok.line)
            return self.spanned(out, start)
        except (Cant, IndexError) as e:
            e = cant(e, t.line)
            del self.notes[mark:]
            self.i, deep = start, 0
            while self.tok.kind != "eof":
                x = self.tok
                if self.i > start and x.first and not deep and not self.at("}", "else"):
                    break
                if x.kind == "op":
                    if x.value in ("}", ")", "]") and not deep:
                        break
                    deep += (x.value in ("{", "(", "[")) - (x.value in ("}", ")", "]"))
                self.i += 1
            if self.i == start:
                self.i += 1
            return [self.kept(start, e.why, e.line or t.line)]

    def one(self):
        t, line = self.tok, self.tok.line
        word = t.value if t.kind == "name" else ""
        if word in ("package", "import"):
            self.i += 1
            if self.take("("):
                while not self.take(")"):
                    self.i += 1
            else:
                self.i += 1
            return []
        if word == "func":
            return [self.function(line)]
        if word == "type":
            return [self.struct(line)]
        if word in ("var", "const"):
            return self.var(line)
        if word == "if":
            return self.if_(line)
        if word == "for":
            return self.for_(line)
        if word == "switch":
            return self.switch(line)
        if word == "return":
            self.i += 1
            value = None if self.tok.first or self.at("}", ";") else self.expr()
            if self.at(","):
                raise Cant("returning several values", line)
            return [N("ret", value=value, line=line)]
        if word in ("break", "continue"):
            self.i += 1
            if self.tok.kind == "name" and not self.tok.first:
                raise Cant(word + " to a label", line)
            return [N("brk" if word == "break" else "cont", line=line)]
        if word in ("go", "defer", "select", "goto", "fallthrough"):
            raise Cant("'" + word + "'", line)
        if self.at("{"):
            return [N("block", body=self.block(), line=line)]
        return self.simple(line)

    def simple(self, line):
        first = [self.expr()]
        while self.take(","):
            first.append(self.expr())
        if self.at("++", "--"):
            op = self.tok.value[0]
            self.i += 1
            return [N("aug", op=op, target=first[0], value=num(1), line=line)]
        if self.at(":=", "="):
            new = self.take(":=")
            if not new:
                self.need("=")
            values = [self.expr()]
            while self.take(","):
                values.append(self.expr())
            if len(values) != len(first):
                raise Cant("a function that gives back several values", line)
            if len(first) == 1:
                if first[0].kind == "name" and first[0].id == "_":
                    return []
                return [self.stored(first[0], values[0], new, line)]
            if new:
                return [assign(t, v, True) for t, v in zip(first, values)]
            return [N("multi", targets=first, values=values, line=line)]
        t = self.tok
        if t.kind == "op" and t.value.endswith("=") and t.value not in ("==", "!=", "<=", ">="):
            self.i += 1
            v = self.expr()
            return [N("aug", op=self.join(t.value[:-1], first[0], v).op, target=first[0], value=v, line=line)]
        return self.effect(first[0], line)

    def stored(self, target, value, new, line):
        """x = append(x, 1) is x.push(1); anything else is a plain assignment."""
        if value.kind == "call" and value.name == "append" and len(value.args) == 2:
            if repr(value.args[0]) == repr(target):
                x = value.args[1]
                return N("expr", value=lib("extend", target, x.a) if x.kind == "spread" else lib("push", target, x),
                         line=line)
            raise Cant("append into a different list", line)
        if value.kind == "slice" and repr(value.obj) == repr(target) and value.hi is None and \
                value.lo is not None and value.lo.kind == "num" and value.lo.text == "1":
            return N("expr", value=lib("shift", target), line=line)
        return assign(target, value, new)

    def effect(self, e, line):
        path, args = dotted(e), getattr(e, "args", [])
        if path == "fmt.Println":
            return [N("print", args=args, newline=True, line=line)]
        if path == "fmt.Print":                          # puts a space only between two things that are not text
            if any(a.kind != "str" and b.kind != "str" for a, b in zip(args, args[1:])):
                raise Cant("fmt.Print with several values side by side", line)
            return [printed(N("fmt", parts=args, line=line) if len(args) > 1 else args[0], line, False)] if args else []
        if path == "fmt.Printf":
            return [printed(self.printf(args, line), line, None)]
        if path == "panic" and len(args) == 1:
            return [N("raise", error="", value=args[0], line=line)]
        if path in ("sort.Ints", "sort.Strings", "sort.Float64s", "slices.Sort"):
            return [N("expr", value=lib("sort", args[0]), line=line)]
        if path == "delete" and len(args) == 2:
            return [N("expr", value=lib("delkey", *args), line=line)]
        if e.kind not in ("call", "method"):
            raise Cant("a line that does nothing", line)
        return [N("expr", value=e, line=line)]

    def var(self, line):
        self.i += 1
        if self.take("("):
            out = []
            while not self.take(")"):
                if self.tok.kind == "comment":
                    self.i += 1
                    continue
                self.i -= 1
                out += self.var(line)
            return out
        word = self.ident()
        if self.at(","):
            raise Cant("several variables in one var", line)
        kind = None if self.at("=") else self.type_()
        if self.take("="):
            return [assign(name(word), self.expr(), True, kind)]
        return [N("let", name=word, hint=kind, line=line) if isinstance(kind, str) or kind is None or kind[0] == "cls"
                else assign(name(word), N("empty", type=kind), True, kind)]

    def params(self):
        """(a, b int, s string)"""
        self.need("(")
        out, waiting = [], []
        while not self.at(")"):
            self.skip_comments()
            word = self.ident()
            if self.at(",", ")"):
                waiting.append(word)
            else:
                if self.at("..."):
                    raise Cant("a function that takes any number of values", self.tok.line)
                kind = self.type_()
                out += [N("param", name=w, hint=kind, default=None) for w in waiting + [word]]
                waiting = []
            self.take(",")
            self.skip_comments()
        self.need(")")
        if waiting:
            raise Cant("parameters without a type", self.tok.line)
        return out

    def function(self, line):
        self.i += 1
        receiver, self_name = None, ""
        if self.take("("):
            self_name = self.ident()
            kind = self.type_()
            self.need(")")
            receiver = kind[1]
        fname = self.ident()
        if self.at("["):
            raise Cant("a function with type parameters", line)
        params = self.params()
        if self.at("("):
            raise Cant("a function that gives back several values", line)
        hint = "void" if self.at("{") else self.type_()
        body = self.block()
        if self_name:
            for n in walk(body):
                if n.kind == "name" and n.id == self_name:
                    n.become(N("self"))
        f = N("func", name=fname, params=params, hint=hint, body=body, shared=None, line=line, receiver=receiver)
        f.is_main = fname == "main" and not receiver
        return f

    def interface(self, cname, line):
        """A list of methods: a class whose methods are still to be written. Which structs have them all is found later."""
        self.i += 1
        self.need("{")
        methods = []
        while not self.take("}"):
            if self.tok.kind == "comment" or self.take(";"):
                self.i += self.tok.kind == "comment"
                continue
            word, at = self.ident(), self.tok.line
            if not self.at("("):
                raise Cant("an interface made from another one", at)
            params = self.params()
            if self.at("("):
                raise Cant("a function that gives back several values", at)
            hint = "void" if self.tok.first or self.at("}", ";") else self.type_()
            stop = N("raise", value=string("'" + word + "' is not written in this struct"), error=None, line=at)
            methods.append(N("func", name="__str__" if word == "String" else word, params=params, hint=hint, body=[stop],
                             shared=None, line=at, init=False, before=[]))
        if not methods:
            raise Cant("an empty interface (a value of any kind)", line)
        return N("class", name=cname, base=None, fields=[], methods=methods, remarks=[], line=line, face=True)

    def struct(self, line):
        self.i += 1
        cname = self.ident()
        if self.at("interface"):
            return self.interface(cname, line)
        if not self.at("struct"):
            raise Cant("this kind of type", line)
        self.i += 1
        self.need("{")
        fields = []
        while not self.take("}"):
            if self.tok.kind == "comment" or self.take(";"):
                self.i += self.tok.kind == "comment"
                continue
            words = [self.ident()]
            while self.take(","):
                words.append(self.ident())
            if self.tok.first or self.at("}"):
                raise Cant("a struct inside a struct", line)
            kind = self.type_()
            fields += [N("field", name=w, hint=kind, value=None, line=line) for w in words]
        self.structs[cname] = fields
        make = N("func", name="__init__", init=True, hint="void", shared=None, line=line, before=[],
                 params=[N("param", name=f.name, hint=f.hint, default=zero(f.hint)) for f in fields],
                 body=[assign(N("attr", obj=N("self"), name=f.name), name(f.name)) for f in fields])
        return N("class", name=cname, base=None, fields=fields, methods=[make], remarks=[], line=line)

    def if_(self, line):
        self.i += 1
        self.bare = 1
        before, swapped = [], None
        first = [self.expr()]
        while self.take(","):
            first.append(self.expr())
        if self.at(":=", "="):
            self.i += 1
            value = self.expr()
            self.need(";")
            test = self.expr()
            if len(first) == 2 and first[1].kind == "name" and value.kind == "index":
                # if v, ok := m[k]; ok { ... }
                there = lib("has", value.obj, value.i)
                if test.kind == "name" and test.id == first[1].id:
                    test = there
                    if first[0].id != "_":
                        swapped = assign(first[0], clone(value), True)
                elif test.kind == "not" and test.a.kind == "name" and test.a.id == first[1].id and first[0].id == "_":
                    test = N("not", a=there)
                else:
                    raise Cant("this kind of if", line)
            elif len(first) == 1:
                before = [assign(first[0], value, True)]
            else:
                raise Cant("a function that gives back several values", line)
        else:
            test = first[0]
        self.bare = 0
        body, orelse = self.block(), []
        if swapped:
            body.insert(0, swapped)
        if self.take("else"):
            orelse = self.if_(self.tok.line) if self.at("if") else self.block()
        out = N("if", test=test, body=body, orelse=orelse, line=line)
        return [N("block", body=before + [out], line=line)] if before else [out]

    def for_(self, line):
        self.i += 1
        self.bare = 1
        if self.at("{"):
            self.bare = 0
            return [N("while", test=N("bool", value=True), body=self.block(), line=line)]
        if self.at("range"):
            self.i += 1
            it = self.expr()
            self.bare = 0
            return [N("gorange", var="_", var2=None, iter=it, body=self.block(), line=line)]
        first = []
        if not self.at(";"):
            first = [self.expr()]
            while self.take(","):
                first.append(self.expr())
        if self.at("{"):
            self.bare = 0
            return [N("while", test=first[0], body=self.block(), line=line)]
        init = None
        if first:
            new = self.at(":=")
            self.i += 1
            if self.at("range"):
                self.i += 1
                it = self.expr()
                self.bare = 0
                names = [f.id for f in first] + [None]
                return [N("gorange", var=names[0], var2=names[1], iter=it, body=self.block(), line=line)]
            if len(first) > 1:
                raise Cant("a loop with several variables", line)
            init = assign(first[0], self.expr(), new)
        self.need(";")
        test = N("bool", value=True) if self.at(";") else self.expr()
        self.need(";")
        step = [] if self.at("{") else self.simple(line)
        self.bare = 0
        body = self.block()
        loop = counted(init, test, step[0], body, assigned(body) | changed(body)) if init and step else None
        if loop:
            return [loop]
        if has_break(body, "cont"):
            before_continue(body, step)
        out = N("while", test=test, body=body + step, line=line)
        return [N("block", body=[init, out], line=line)] if init else [out]

    def switch(self, line):
        self.i += 1
        self.bare = 1
        value = None if self.at("{") else self.expr()
        self.bare = 0
        self.need("{")
        if value is not None and value.kind not in ("name", "attr", "index"):
            raise Cant("switch on an expression that would run more than once", line)
        cases, other = [], None
        while not self.take("}"):
            self.skip_comments()
            if self.at("}"):
                continue
            labels = []
            if not self.take("default"):
                self.need("case")
                labels.append(self.expr())
                while self.take(","):
                    labels.append(self.expr())
            self.need(":")
            body = []
            while not self.at("case", "default", "}"):
                body += self.statement()
            if body and body[-1].kind == "brk":
                body.pop()
            if has_break(body):
                raise Cant("break in the middle of a switch case", line)
            if labels:
                cases.append((labels, body))
            else:
                other = body
        out = other or []
        for labels, body in reversed(cases):
            test = None
            for x in labels:
                one = x if value is None else compare("==", clone(value), x)
                test = one if test is None else N("or", a=test, b=one)
            out = [N("if", test=test, body=body, orelse=out, line=line)]
        return out
