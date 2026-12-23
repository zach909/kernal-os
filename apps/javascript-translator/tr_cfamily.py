"""Reads JavaScript, TypeScript, Java, C++ and C# into the shared tree. One parser: they share their statements and
differ in how a variable is declared, how a class is laid out and how printing is spelled."""

from tr_expr import Reader, before_continue, counted, dotted, printed
from tr_tree import Cant, N, cant, assign, assigned, changed, clone, compare, has_break, is_num, lib, name, num, string, walk

SCRIPT = ("javascript", "typescript")
TYPES = {"int": "int", "short": "int", "byte": "int", "Integer": "int", "size_t": "int", "unsigned": "int",
         "uint": "int", "int32_t": "int", "Int32": "int", "Short": "int", "Byte": "int", "uint32_t": "int",
         "long": "long", "Long": "long", "int64_t": "long", "ulong": "long", "uint64_t": "long", "Int64": "long",
         "float": "float", "double": "float", "Double": "float", "Float": "float", "decimal": "float",
         "bool": "bool", "boolean": "bool", "Boolean": "bool", "string": "str", "String": "str",
         "CharSequence": "str", "StringBuilder": "str", "StringBuffer": "str", "char": "char", "Character": "char", "void": "void", "Void": "void",
         "auto": None, "var": None, "Object": None, "object": None, "dynamic": None, "number": "num", "any": None,
         "unknown": None, "never": "void", "undefined": "null", "null": "null"}
SIZED = ("unsigned", "uint", "ulong", "size_t", "short", "Short", "byte", "Byte", "uint32_t", "uint64_t")
BOXES = {"list": ("vector", "List", "ArrayList", "LinkedList", "Array", "IList", "Collection", "Iterable", "array",
                  "ReadonlyArray", "IEnumerable", "deque"),
         "dict": ("map", "unordered_map", "Map", "HashMap", "TreeMap", "LinkedHashMap", "Dictionary", "Record",
                  "IDictionary", "SortedDictionary"),
         "set": ("set", "unordered_set", "Set", "HashSet", "TreeSet", "LinkedHashSet", "ISet"),
         "same": ("shared_ptr", "unique_ptr", "Optional", "optional", "Nullable")}
SORTED = ("TreeMap", "TreeSet", "SortedDictionary")
MODIFIERS = ("public", "private", "protected", "static", "final", "const", "readonly", "abstract", "virtual", "override",
             "internal", "inline", "constexpr", "sealed", "export", "default", "async", "synchronized", "volatile",
             "explicit", "partial", "extern", "unsigned", "signed", "declare")
STATEMENTS = ("if", "for", "while", "do", "switch", "return", "break", "continue", "throw", "try", "function", "class",
              "struct", "foreach", "import", "using", "package", "namespace", "enum", "interface", "record", "template",
              "typedef", "type", "goto", "delete", "yield", "union")


class CReader(Reader):
    def __init__(self, text, lang, toks=None):
        super().__init__(text, lang, toks)
        self.script = lang in SCRIPT
        self.classes, self.inside, self.angle, self.shapes = {}, "", 0, set()
        self.extra = {}                                  # interface -> the class above it, for 'implements'

    # -- types --
    def type_(self):
        """A type here -> (type, True) and past it, or (None, False) and not moved."""
        start = self.i
        try:
            t = self.type_inner()
        except Cant:
            self.i = start
            return None, False
        return t, True

    def type_inner(self):
        while self.at("const", "final", "readonly", "constexpr", "static", "volatile", "signed"):
            self.i += 1
        word = self.ident()
        unsigned = word == "unsigned" or self.toks[self.i - 2].value == "unsigned"      # MODIFIERS may have taken it
        if word == "unsigned" and self.at("int", "long", "char", "short"):
            word = self.ident()
        if word == "long":
            while self.at("long", "int"):
                self.i += 1
            if self.at("double"):
                self.i += 1
                word = "double"
        while self.at("::", "."):
            self.i += 1
            word = self.ident()
        inner = []
        if self.at("<"):
            self.i += 1
            while not self.at(">", ">>", ">>>"):
                if self.at("?"):
                    raise Cant("a wildcard type")
                if self.tok.kind == "num":
                    self.i += 1
                else:
                    inner.append(self.type_inner())
                if not self.take(","):
                    break
            self.close_angle()
        box = next((k for k, names in BOXES.items() if word in names), None)
        if word in SORTED or self.lang == "cpp" and word in ("map", "set"):
            self.note(self.tok.line, word + " keeps its keys in order; the translation keeps them as they were added")
        if box == "same":
            t = inner[0] if inner else None
        elif box:
            size = 2 if box == "dict" else 1
            t = (box,) + tuple((inner + [None, None])[:size])
        elif word in TYPES:
            t = TYPES[word]
            if word in SIZED or unsigned:
                self.note(self.tok.line, "'" + ("unsigned" if unsigned else word) + "' is a plain " + str(t) +
                          " here: check it where it wraps around, goes below 0 or passes 2 billion")
        elif word in STATEMENTS or word in ("new", "else", "case", "in", "of", "this", "super"):
            raise Cant("not a type")
        else:
            t = ("cls", word) if word not in self.shapes else None
        while True:
            if self.at("[") and self.ahead().value == "]" and self.ahead().kind == "op":
                self.i += 2
                t = ("list", t)
            elif self.lang == "csharp" and self.at("[") and self.ahead().value == ",":
                raise Cant("a table array [,]")
            elif self.lang == "cpp" and (self.at("*", "&", "const") or self.at("&&") and self.angle):
                self.i += 1
            elif self.lang == "csharp" and self.at("?") and self.ahead().kind == "name":
                self.i += 1
            else:
                break
        if self.lang == "typescript":
            while self.at("|"):
                self.i += 1
                other = self.type_inner()
                t = t if other == "null" else other if t == "null" else None
        return t

    def close_angle(self):
        t = self.tok
        if t.kind == "op" and t.value in (">>", ">>>"):
            t.value = t.value[1:]
            return
        self.need(">")

    def declares(self):
        """A 'Type name' here? -> (type, name) with the reader after the name, else None and not moved."""
        start, marks = self.i, len(self.notes)
        old = [(t, t.value) for t in self.toks[self.i:self.i + 40] if t.value in (">>", ">>>")]
        t, ok = self.type_()
        if ok and self.tok.kind == "name" and self.tok.value not in ("in", "of", "instanceof", "is", "as") and \
                self.ahead().kind in ("op", "eof", "name") and self.ahead().value in ("=", ";", ",", "(", "{", "[", ":",
                                                                                     ")", "in"):
            return t, self.ident()
        self.i = start
        del self.notes[marks:]
        for tok, value in old:
            tok.value = value
        return None

    # -- expressions --
    def expr(self):
        self.skip_comments()
        if self.arrow_ahead():
            return self.arrow()
        return self.ternary()

    def arrow_ahead(self):
        if self.lang == "cpp":
            return False
        sign = "->" if self.lang == "java" else "=>"
        if self.tok.kind == "name":
            return self.ahead().value == sign and self.ahead().kind == "op"
        if not self.at("("):
            return False
        j, deep = self.i, 0
        while j < len(self.toks):
            t = self.toks[j]
            if t.kind == "op":
                deep += (t.value == "(") - (t.value == ")")
            if not deep:
                break
            j += 1
        after = self.toks[min(j + 1, len(self.toks) - 1)]
        if self.lang == "typescript" and after.value == ":":
            while after.kind != "eof" and after.value not in (sign, ";", "{", ",", ")", "?"):
                j += 1
                after = self.toks[min(j, len(self.toks) - 1)]
        return after.kind == "op" and after.value == sign

    def arrow(self):
        line, params, hint = self.tok.line, [], None
        if self.tok.kind == "name":
            params = [N("param", name=self.ident(), hint=None, default=None)]
        else:
            self.need("(")
            params = self.params()
        if self.take(":"):
            hint = self.type_inner()
        self.i += 1
        if self.at("{"):
            return N("lambda", params=[p.name for p in params], body=None, stmts=self.block(), full=params, hint=hint,
                     line=line)
        return N("lambda", params=[p.name for p in params], body=self.expr(), stmts=None, full=params, hint=hint,
                 line=line)

    def primary(self):
        t = self.tok
        lit = self.literal()
        if lit is not None:
            while self.lang == "cpp" and lit.kind == "str" and self.tok.kind == "str":
                lit = string(lit.value + self.literal().value)
            return lit
        if self.at("("):
            cast = self.cast()
            if cast is not None:
                return cast
            self.need("(")
            e = self.expr()
            self.skip_comments()
            self.need(")")
            return N("paren", a=e)
        if self.script and self.take("["):
            return N("list", items=self.args("]"))
        if self.lang == "csharp" and self.take("["):
            return N("brace", items=self.args("]"))
        if self.script and self.take("{"):
            return self.object_()
        if self.at("{"):
            self.i += 1
            return N("brace", items=self.args("}"))
        if self.lang == "cpp" and self.at("*"):                     # *max_element(v.begin(), v.end())
            j = self.i + (3 if self.ahead().value == "std" else 1)
            word = self.toks[min(j, len(self.toks) - 1)].value
            if word in ("max_element", "min_element"):
                self.i = j + 2
                args = self.args()
                if len(args) == 2 and args[0].kind == "method" and args[0].name == "begin":
                    return lib("maxl" if word[1] == "a" else "minl", args[0].obj)
                raise Cant("this use of " + word, t.line)
            raise Cant("a pointer", t.line)
        if t.kind != "name":
            raise Cant("a pointer (&)" if self.lang == "cpp" and self.at("&") else
                       "expected a value and found " + self.found(t), t.line)
        if t.value == "sizeof" and [x.value for x in self.toks[self.i + 3:self.i + 7]] == [")", "/", "sizeof", "("]:
            word = self.ahead(2).value                               # sizeof(a) / sizeof(a[0])
            self.i += 7
            self.args()
            return lib("len", name(word))
        if t.value in ("function", "typeof", "await", "yield", "delete", "class", "void", "sizeof", "stackalloc"):
            raise Cant("'" + t.value + "' inside an expression", t.line)
        if self.take("new"):
            return self.new(t.line)
        self.i += 1
        word = t.value
        if word in ("true", "false"):
            return N("bool", value=word == "true")
        if word in ("null", "nullptr", "undefined", "NULL"):
            return N("none")
        if word == "this":
            return N("self")
        if word in ("super", "base"):
            return N("super")
        if self.lang == "cpp":
            return self.scoped(word, t)
        return N("name", id=word, line=t.line)

    def scoped(self, word, t):
        """C++ names: std::max, std::vector<int>(n, 0), static_cast<int>(x), numeric_limits<int>::max()."""
        if word in ("static_cast", "dynamic_cast"):
            self.need("<")
            kind = self.type_inner()
            self.close_angle()
            self.need("(")
            e = self.expr()
            self.need(")")
            return N("cast", to=kind, a=e, line=t.line)
        if word in ("make_shared", "make_unique") or word == "std" and self.at("::") and \
                self.ahead().value in ("make_shared", "make_unique"):
            if word == "std":
                self.i += 2
            self.need("<")
            kind = self.type_inner()
            self.close_angle()
            self.need("(")
            return N("new", type=kind, args=self.args(), items=None, line=t.line)
        if word in ("INT_MAX", "INT_MIN"):
            return num(2147483647) if word == "INT_MAX" else N("neg", a=num(2147483648))
        self.i -= 1
        start = self.i
        old = [(x, x.value) for x in self.toks[start:start + 40] if x.value in (">>", ">>>")]
        kind, ok = self.type_()
        if ok and self.at("(", "{") and (isinstance(kind, tuple) and kind[0] != "cls" or kind in (
                "int", "long", "float", "char", "str", "bool") and self.toks[self.i - 1].value in TYPES):
            close = ")" if self.at("(") else "}"
            self.i += 1
            args = self.args(close)
            if isinstance(kind, str) and len(args) == 1:
                return N("cast", to=kind, a=args[0], line=t.line)
            if kind == "str" and len(args) == 2:
                return lib("repeat", args[1], args[0])
            return N("new", type=kind, args=args if close == ")" else [], items=args if close == "}" else None,
                     line=t.line)
        self.i = start
        for tok, value in old:
            tok.value = value
        word = self.ident()
        while self.at("::"):
            self.i += 1
            word = self.ident()
        return N("name", id=word, line=t.line)

    def cast(self):
        """(int) x"""
        if self.script:
            return None
        start = self.i
        self.i += 1
        kind, ok = self.type_()
        if ok and self.at(")") and (isinstance(kind, str) or self.lang != "cpp" and isinstance(kind, tuple)):
            nxt = self.ahead()
            if isinstance(kind, str) or nxt.kind == "name" and nxt.value not in ("instanceof",):
                self.i += 1
                if self.tok.kind in ("name", "num", "str", "char") or self.at("(", "-"):
                    return N("cast", to=kind, a=self.unary())
        self.i = start
        return None

    def object_(self):
        pairs = []
        self.skip_comments()
        while not self.at("}"):
            t = self.tok
            if t.kind in ("str", "num"):
                self.i += 1
                key = string(t.value) if t.kind == "str" else string(t.value)
            elif self.take("["):
                key = self.expr()
                self.need("]")
            elif self.at("..."):
                raise Cant("spreading ... inside { }", t.line)
            else:
                key = string(self.ident())
            if self.at("("):
                raise Cant("a function inside { }", t.line)
            pairs.append((key, self.expr() if self.take(":") else name(key.value)))
            self.skip_comments()
            if not self.take(","):
                break
            self.skip_comments()
        self.need("}")
        return N("dict", pairs=pairs)

    def new(self, line):
        if self.lang == "csharp" and self.at("[", "("):                # new[] {1, 2} and new(...)
            if self.take("["):
                self.need("]")
                self.need("{")
                return N("list", items=self.args("}"))
            raise Cant("new() without a type", line)
        start_kind = self.base_type()
        sizes = []
        while self.at("["):
            self.i += 1
            if self.take("]"):
                sizes.append(None)
            else:
                sizes.append(self.expr())
                self.need("]")
        if sizes:
            kind = start_kind
            if self.take("{"):
                for _ in sizes:
                    kind = ("list", kind)
                return N("new", type=kind, args=[], items=self.args("}"), line=line)
            out = None
            for size in reversed(sizes):
                if size is None:
                    if out is not None:
                        raise Cant("an array with a missing size", line)
                    kind, out = ("list", kind), N("none")
                    continue
                out = lib("fill", out or N("empty", type=kind), size)
                out.line = line
            return out
        args = []
        if self.take("("):
            args = self.args()
        items = None
        if self.lang in ("csharp", "java") and self.at("{"):
            if self.lang == "java":
                raise Cant("a class made in the middle of an expression", line)
            self.i += 1
            items = self.initial()
        if start_kind == "str" and len(args) < 2 and self.lang in ("java", "csharp"):      # new StringBuilder("ab")
            return args[0] if args and args[0].kind != "num" else string("")
        return N("new", type=start_kind, args=args, items=items, line=line)

    def base_type(self):
        """The type after new, leaving any [size] for the caller."""
        word = self.ident()
        while self.at("::", "."):
            self.i += 1
            word = self.ident()
        inner = []
        if self.take("<"):
            while not self.at(">", ">>"):
                inner.append(self.type_inner())
                if not self.take(","):
                    break
            self.close_angle()
        box = next((k for k, names in BOXES.items() if word in names), None)
        if word in ("Scanner", "Random", "Thread", "Date", "Promise", "RegExp", "BufferedReader"):
            raise Cant("the library class " + word, self.tok.line)
        if box in ("list", "dict", "set"):
            return (box,) + tuple((inner + [None, None])[:2 if box == "dict" else 1])
        return TYPES[word] if word in TYPES else ("cls", word)

    def initial(self):
        """C# { 1, 2 } or { {"a", 1} } or { ["a"] = 1 } after new."""
        out = []
        self.skip_comments()
        while not self.at("}"):
            if self.take("["):
                k = self.expr()
                self.need("]")
                self.need("=")
                out.append(N("brace", items=[k, self.expr()]))
            elif self.tok.kind == "name" and self.ahead().value == "=":
                raise Cant("setting fields while making an object", self.tok.line)
            else:
                out.append(self.expr())
            self.skip_comments()
            if not self.take(","):
                break
            self.skip_comments()
        self.need("}")
        return out

    def argument(self):
        if self.at("..."):
            self.i += 1
            return N("spread", a=self.expr())
        if self.lang == "csharp" and self.at("ref", "out"):
            raise Cant("ref and out arguments", self.tok.line)
        if self.lang == "csharp" and self.tok.kind == "name" and self.ahead().value == ":" and \
                self.ahead().kind == "op":
            k = self.ident()
            self.i += 1
            return N("kw", name=k, value=self.expr())
        if self.lang == "java" and self.tok.kind == "name" and self.ahead().value == "::":
            raise Cant("a method passed as a value (::)", self.tok.line)
        if self.lang == "cpp" and self.at("["):
            raise Cant("a C++ lambda", self.tok.line)
        return self.expr()

    def suffix(self, e):
        if self.lang == "typescript" and self.at("!") and self.ahead().value != "=":
            self.i += 1
            return e
        if self.script and self.tok.kind == "fstr":
            raise Cant("a tagged template", self.tok.line)
        if self.lang == "typescript" and self.at("as"):
            self.i += 1
            self.type_inner()
            return e
        if self.at("instanceof", "is") and self.tok.kind == "name":
            raise Cant("a type test (" + self.tok.value + ")", self.tok.line)
        return None

    def subscript(self, e):
        self.skip_comments()
        if self.lang == "csharp" and self.at("^"):
            self.i += 1
            back = self.expr()
            self.need("]")
            return N("index", obj=e, i=N("bin", op="-", a=lib("len", e), b=back))
        return super().subscript(e)

    # -- statements --
    def program(self):
        out = []
        while self.tok.kind != "eof":
            if self.take(";"):
                continue
            out += self.statement()
        return out

    def block(self):
        """{ ... } or one statement."""
        self.skip_comments_before_brace()
        if not self.take("{"):
            return self.statement()
        out = []
        while not self.at("}"):
            if self.tok.kind == "eof":
                raise Cant("a { that is never closed", self.tok.line)
            if self.take(";"):
                continue
            out += self.statement()
        self.i += 1
        return out

    def skip_comments_before_brace(self):
        j = self.i
        while self.toks[j].kind == "comment":
            j += 1
        if self.toks[j].value == "{" and self.toks[j].kind == "op":
            self.i = j

    def statement(self):
        start, t, mark = self.i, self.tok, len(self.notes)
        if t.kind == "eof":                # not kept as a comment here: the statement around it ends too
            raise Cant("the program stops in the middle of something", t.line)
        try:
            if t.kind == "comment":
                self.i += 1
                return [N("comment", text=t.value, line=t.line, own=t.first)]
            out = self.one()
            for s in out:
                s.line = s.line or t.line
            return self.spanned(out, start)
        except (Cant, IndexError) as e:
            e = cant(e, t.line)
            del self.notes[mark:]
            self.recover(start)
            return [self.kept(start, e.why, e.line or t.line)]

    def recover(self, start):
        """Move past the statement that began at ``start``: to its ; or past its { }."""
        self.i, deep = start, 0
        while self.tok.kind != "eof":
            t = self.tok
            if t.kind == "op":
                if t.value in ("(", "[", "{"):
                    deep += 1
                elif t.value in (")", "]", "}"):
                    if not deep:
                        if self.i == start:
                            self.i += 1
                        return
                    deep -= 1
                    if not deep and t.value == "}":
                        self.i += 1
                        if self.at("else", "catch", "finally", "while") and self.toks[start].value in ("if", "try", "do"):
                            continue
                        self.take(";")
                        if not self.at(")", ",", ".", "="):
                            return
                        continue
                elif t.value == ";" and not deep:
                    self.i += 1
                    return
            elif self.script and t.first and not deep and self.i > start and t.kind == "name":
                return
            self.i += 1

    def end(self):
        """The end of a simple statement: ; (JavaScript may leave it out at the end of a line)."""
        if self.take(";"):
            return
        t = self.tok
        if self.script and (t.first or t.kind in ("eof", "comment") or self.at("}")):
            return
        raise Cant("expected ';' and found " + self.found(t), t.line)

    def one(self):
        t, line = self.tok, self.tok.line
        if self.at("{"):
            return [N("block", body=self.block(), line=line)]
        if t.kind == "op" and t.value == "#":
            return self.hash_line(line)
        if t.kind == "op" and t.value == "@":
            self.i += 1
            self.ident()
            if self.take("("):
                self.args()
            return []
        while self.at(*MODIFIERS) and self.ahead().kind == "name" and not (
                self.at("const") and self.script):
            if self.at("async"):
                raise Cant("async code", line)
            self.i += 1
        t = self.tok
        if t.kind == "name" and t.value in STATEMENTS and hasattr(self, "s_" + t.value) and not (
                t.value in ("type", "record") and self.ahead().value in ("=", ".", "(") and t.value != "record"):
            self.i += 1
            return getattr(self, "s_" + t.value)(line)
        if t.kind == "name" and t.value in STATEMENTS:
            raise Cant("'" + t.value + "'", line)
        if self.script and self.at("const", "let", "var"):
            return self.let(line)
        if self.lang == "cpp" and self.at("cout", "std", "cerr") and self.streaming():
            return self.cout(line)
        if not self.script and t.kind == "name":
            found = self.declares()
            if found:
                return self.declaration(*found, line)
        return self.simple(line)

    def hash_line(self, line):
        """#include and the like: one line, dropped."""
        start = self.i
        what = self.ahead().value
        while self.tok.kind != "eof" and self.tok.line == line:
            self.i += 1
        toks = self.toks[start + 2:self.i]
        if what == "define" and len(toks) == 2 and toks[0].kind == "name" and toks[1].kind in ("num", "str"):
            value = toks[1].value
            return [assign(name(toks[0].value), num(value) if toks[1].kind == "num" else string(value), True)]
        if what not in ("include", "pragma", "nullable", "region", "endregion"):
            raise Cant("#" + str(what), self.toks[start].line)
        return []

    def streaming(self):
        j = self.i
        if self.toks[j].value == "std":
            j += 2
        return self.toks[j].value in ("cout", "cerr") and self.toks[j + 1].value == "<<"

    def cout(self, line):
        if self.at("std"):
            self.i += 2
        self.i += 1
        parts, newline = [], False
        while self.take("<<"):
            if self.at("std") and self.ahead().value == "::" and self.ahead(2).value in (
                    "endl", "fixed", "boolalpha", "setprecision", "flush"):
                self.i += 2
            if self.at("endl", "boolalpha", "flush"):
                newline = newline or self.at("endl")
                self.i += 1
                continue
            if self.at("fixed", "setprecision", "setw"):
                raise Cant("cout with " + self.tok.value, line)
            parts.append(self.binary(10))
        self.end()
        flat = []
        for p in parts:
            flat += p.parts if p.kind == "fmt" else [p]
        one = printed(N("fmt", parts=flat, line=line), line, True if newline else None)
        return [one]

    def let(self, line):
        self.i += 1
        out = []
        while True:
            if self.at("[", "{"):
                out += self.unpack(line)
            else:
                word = self.ident()
                hint = self.type_inner() if self.take(":") else None
                if self.take("="):
                    self.skip_comments()
                    if self.at("function"):
                        self.i += 1
                        out.append(self.function(word, line))
                        if not self.take(","):
                            break
                        continue
                    v = self.expr()
                    if v.kind == "lambda":
                        out.append(as_function(word, v, line))
                    else:
                        out.append(assign(name(word), v, True, hint))
                else:
                    out.append(N("let", name=word, hint=hint))
            if not self.take(","):
                break
        self.end()
        for s in out:
            s.line = line
        return out

    def unpack(self, line):
        if self.at("{"):
            raise Cant("taking an object apart", line)
        self.i += 1
        targets = [N("name", id=self.ident())]
        while self.take(","):
            targets.append(N("name", id=self.ident()))
        self.need("]")
        self.need("=")
        v = self.expr()
        if v.kind != "list" or len(v.items) != len(targets):
            raise Cant("taking a list apart", line)
        return [assign(t, x, True) for t, x in zip(targets, v.items)]

    def declaration(self, kind, word, line):
        """After 'Type name': a function, or one or more variables."""
        if self.at("(") and self.is_function():
            self.i += 1
            params = self.params()
            f = self.finish_function(word, params, kind, line)
            f.is_main = word in ("main", "Main") and f.kind == "func"
            f.name = "main" if f.is_main else word
            return [f]
        out, pointed = [], any(x.value in ("*", "shared_ptr", "unique_ptr") for x in self.toks[max(0, self.i - 6):self.i]
                               if x.line == line)
        while True:
            t, size = kind, None
            while self.at("["):                                      # int a[5] and int a[] = {...}
                self.i += 1
                size = None if self.at("]") else self.expr()
                self.need("]")
                t = ("list", t)
                if self.at("["):
                    raise Cant("a table array [][] with sizes", line)
            if self.take("="):
                self.skip_comments()
                v = self.expr()
                if v.kind == "lambda":
                    raise Cant("a function kept in a variable", line)
                if v.kind == "brace" and size is not None:            # int a[5] = {1, 2}: the rest is zero
                    if size.kind != "num" or not size.text.isdigit() or int(size.text) > 200:
                        raise Cant("a list with a size and only some of its values", line)
                    v.items += [N("empty", type=t[1]) for _ in range(int(size.text) - len(v.items))]
                out.append(assign(name(word), v, True, t))
            elif self.at("(", "{") and self.lang == "cpp":            # vector<int> v(n, 0); Dog d("x");
                close = ")" if self.at("(") else "}"
                self.i += 1
                args = self.args(close)
                if isinstance(t, tuple) and close == "}" and t[0] != "cls":
                    v = N("brace", items=args)
                elif isinstance(t, tuple):
                    v = N("new", type=t, args=args, items=None, line=line)
                elif t == "str" and len(args) == 2:
                    v = lib("repeat", args[1], args[0])
                else:
                    v = args[0] if len(args) == 1 else N("empty", type=t)
                out.append(assign(name(word), v, True, t))
            elif size is not None:
                out.append(assign(name(word), lib("fill", N("empty", type=t[1]), size), True, t))
            elif self.lang == "cpp" and isinstance(t, tuple) and t[0] == "cls" and not pointed:
                out.append(assign(name(word), N("new", type=t, args=[], items=None, line=line), True, t))
            elif self.lang == "cpp" and t is not None and t not in ("int", "long", "float", "char", "bool"):
                out.append(assign(name(word), N("empty", type=t), True, t))
            else:
                out.append(N("let", name=word, hint=t))
            if not self.take(","):
                break
            while self.at("*", "&"):
                self.i += 1
            word = self.ident()
        self.end()
        return out

    def is_function(self):
        """'Type name(' starts a function when what follows the ) is a { or ; after 'Type name' parameters."""
        if self.lang != "cpp":
            return True
        nxt = self.ahead()
        if nxt.value == ")" and nxt.kind == "op":
            return True
        save = self.i
        self.i += 1
        found = self.declares() is not None
        if not found:
            t, ok = self.type_()
            found = ok and self.at(",", ")") and (t is None or isinstance(t, str)) and self.toks[self.i - 1].kind == "name" \
                and self.toks[self.i - 1].value in TYPES
        self.i = save
        return found

    def params(self):
        """After the ( of a function."""
        out = []
        self.skip_comments()
        while not self.at(")"):
            line = self.tok.line
            if self.at("StringBuilder", "StringBuffer"):
                raise Cant("a " + self.tok.value + " handed to a function that adds to it", line)
            if self.at("...", "[", "{", "params", "ref", "out"):
                raise Cant("this kind of parameter (" + self.tok.value + ")", line)
            hint, default = None, None
            if self.script:
                own = False
                while self.at("public", "private", "protected", "readonly") and self.ahead().kind == "name":
                    own = True                                         # constructor(private name: string): a field too
                    self.i += 1
                word = self.ident()
                if self.take("?"):
                    default = N("none")
                if self.take(":"):
                    hint = self.type_inner()
            else:
                by_value = self.lang == "cpp"
                begin = self.i
                hint = None if self.lang in ("java", "csharp") and self.ahead().value in (",", ")", "->", "=>") else \
                    self.type_inner()
                by_value = by_value and not any(x.value in ("&", "*") for x in self.toks[begin:self.i])
                word = self.ident()
                while self.take("["):
                    self.need("]")
                    hint, by_value = ("list", hint), False
            if self.take("="):
                default = self.expr()
                if default.kind not in ("num", "str", "bool", "none", "neg"):
                    raise Cant("a default value that is not a simple number, text or null", line)
            p = N("param", name=word, hint=hint, default=default)
            p.own = self.script and own
            p.by_value = not self.script and self.lang == "cpp" and by_value
            p.by_ref = self.lang == "cpp" and "&" in [x.value for x in self.toks[begin:self.i]] and isinstance(hint, str)
            out.append(p)
            self.skip_comments()
            self.take(",")
            self.skip_comments()
        self.need(")")
        return out

    def finish_function(self, word, params, hint, line):
        """After the ) of the parameters."""
        while self.at("const", "override", "noexcept", "final"):
            self.i += 1
        if self.take("throws"):
            self.ident()
            while self.take(",", "."):
                self.ident()
        if self.lang == "cpp" and self.at("=") and self.ahead().value == "0":                 # virtual int f() = 0;
            self.i += 2
        if self.take(";") or self.lang == "typescript" and self.inside and self.tok.first:
            return N("proto", name=word, params=params, hint=hint, line=line)
        if self.lang == "csharp" and self.take("=>"):
            e = self.expr()
            self.end()
            body = [N("expr" if hint == "void" else "ret", value=e, line=line)]
        else:
            self.skip_comments_before_brace()
            if not self.at("{"):
                raise Cant("expected '{' and found " + self.found(self.tok), self.tok.line)
            body = self.block()
        if any(n.kind == "func" for n in body):
            raise Cant("a function inside a function", line)
        for p in params:
            if getattr(p, "by_ref", False) and p.name in assigned(body) | changed(body):
                raise Cant("a function that changes a number or text of its caller (" + p.name + " &)", line)
        f = N("func", name=word, params=params, hint=hint, body=body, shared=None, line=line)
        by_value(f)
        return f

    def s_function(self, line):
        if self.at("*"):
            raise Cant("a generator function", line)
        return [self.function(self.ident(), line)]

    def function(self, word, line):
        self.need("(")
        params = self.params()
        hint = self.type_inner() if self.take(":") else None
        return self.finish_function(word, params, hint, line)

    def s_if(self, line):
        self.need("(")
        if self.lang == "cpp" and self.declares():
            raise Cant("a variable declared inside if ( )", line)
        test = self.expr()
        self.need(")")
        body, orelse, ahead = self.block(), [], []
        j = self.i
        while self.toks[j].kind == "comment":
            j += 1
        if self.toks[j].value == "else" and self.toks[j].kind == "name":
            while self.tok.kind == "comment":
                ahead += self.statement()
            self.i += 1
            orelse = self.block()
        return [N("if", test=test, body=body + ahead, orelse=orelse, line=line)]

    def s_while(self, line):
        self.need("(")
        test = self.expr()
        self.need(")")
        return [N("while", test=test, body=self.block(), line=line)]

    def s_do(self, line):
        body = self.block()
        self.need("while")
        self.need("(")
        test = self.expr()
        self.need(")")
        self.end()
        if has_break(body, "cont"):
            raise Cant("do ... while with continue in it", line)
        return [N("while", test=N("bool", value=True), line=line,
                  body=body + [N("if", test=N("not", a=N("paren", a=test)), body=[N("brk")], orelse=[])])]

    def s_foreach(self, line):
        self.need("(")
        self.declares_loop()
        return self.each(line, "in")

    def declares_loop(self):
        if self.at("const", "let", "var") and self.script:
            self.i += 1
            return None
        t, ok = self.type_()
        if not ok:
            raise Cant("this loop", self.tok.line)
        return t

    def each(self, line, *words):
        """After ( and the type: 'x of xs)' and the body, for the word the language uses."""
        names = []
        if self.take("["):
            while not self.at("]"):
                names.append(self.ident())
                self.take(",")
            self.i += 1
        elif self.lang == "csharp" and self.take("("):
            while not self.at(")"):
                names.append(self.ident())
                self.take(",")
            self.i += 1
        else:
            names.append(self.ident())
        word = self.tok.value
        self.need(words[0] if self.at(words[0]) else words[-1])
        it = self.expr()
        self.need(")")
        body = self.block()
        if len(names) > 2:
            raise Cant("a loop that takes groups of values apart", line)
        if len(names) == 2:
            if it.kind == "method" and it.name == "entries" and it.obj.kind == "name" and it.obj.id == "Object":
                it = it.args[0]
            elif it.kind == "method" and it.name == "entries":
                return [N("pairs", var=names[0], var2=names[1], iter=it.obj, body=body, line=line)]
            return [N("items", var=names[0], var2=names[1], iter=it, body=body, line=line)]
        if it.kind == "method" and it.name in ("keySet",) or it.kind == "attr" and it.name == "Keys" or \
                it.kind == "method" and it.name == "keys" and not (it.obj.kind == "name" and it.obj.id == "Object"):
            it = it.obj
        elif self.script and it.kind == "method" and it.name == "keys" and it.args:
            it = it.args[0]
        elif it.kind == "method" and it.name == "toCharArray":
            it = it.obj
        kv = it.kind == "method" and it.name == "entrySet"
        if kv or self.lang != "java" and not self.script and any(
                n.kind == "attr" and n.name in ("first", "second", "Key", "Value") and n.obj.kind == "name"
                and n.obj.id == names[0] for n in walk(body)):
            return [entry_loop(names[0], it.obj if kv else it, body, line)]
        return [N("each", var=names[0], iter=it, body=body, line=line, keys=word == "in" and self.script)]

    def s_for(self, line):
        self.need("(")
        start = self.i
        if self.script and self.at("const", "let", "var") and (
                self.ahead(2).value in ("of", "in") or self.ahead().value == "["):
            self.declares_loop()
            return self.each(line, "of", "in")
        if self.lang == "java" or self.lang == "cpp":
            t, ok = self.type_()
            if ok and (self.tok.kind == "name" and self.ahead().value == ":" or
                       self.lang == "cpp" and self.at("[")):
                return self.each(line, ":")
            self.i = start
        init = []
        if not self.take(";"):
            init = self.one()                                        # takes the ;
        letters = len(init) == 1 and init[0].kind == "assign" and init[0].hint == "char"
        test = N("bool", value=True) if self.at(";") else self.expr()
        self.need(";")
        step = []
        while not self.at(")"):
            step += self.plain(line)
            self.take(",")
        self.need(")")
        body = self.block()
        moved = assigned(body) | changed(body)
        loop = counted(init[0], test, step[0], body, moved) if len(init) == 1 and len(step) == 1 and \
            getattr(init[0], "decl", False) else None
        if loop and letters:                                         # for (char c = 'a'; c <= 'z'; c++)
            if any(x.kind != "str" or len(x.value) != 1 for x in (init[0].value, test.b)):
                raise Cant("this loop over letters", line)
            word, more = loop.var, 1 if len(test.op) == 2 else 0
            if loop.step.kind == "neg":
                raise Cant("a loop over letters that counts down", line)
            loop.var = word + "_at"
            loop.start, loop.stop = num(ord(init[0].value.value)), num(ord(test.b.value) + more)
            loop.body[:0] = [assign(name(word), lib("chr", name(word + "_at")), True)]
            loop.body[0].line = line
        if loop:
            return [loop]
        if has_break(body, "cont"):
            before_continue(body, step)
        out = N("while", test=test, body=body + step, line=line)
        return [N("block", body=init + [out], line=line)] if init else [out]

    def s_switch(self, line):
        self.need("(")
        value = self.expr()
        self.need(")")
        self.need("{")
        if value.kind not in ("name", "attr", "index", "self"):
            raise Cant("switch on an expression that would run more than once", line)
        cases, labels, default = [], [], False
        while not self.at("}"):
            self.skip_comments()
            if self.at("}"):
                break
            if self.take("default"):
                default = True
            else:
                self.need("case")
                labels.append(self.binary(4) if self.lang != "java" else self.binary(4))
                while self.take(","):
                    labels.append(self.binary(4))
            if self.at("->", "=>"):
                self.i += 1
                body = self.block()
                cases.append((labels, default, body))
                labels, default = [], False
                continue
            self.need(":")
            self.skip_comments()
            if self.at("case", "default"):
                continue
            body = []
            while not self.at("case", "default", "}"):
                if self.take(";"):
                    continue
                body += self.statement()
            if body and len(body) == 1 and body[0].kind == "block":
                body = body[0].body
            last = body[-1].kind if body else ""
            if last == "brk":
                body = body[:-1]
            elif last not in ("ret", "raise", "cont") and not self.at("}"):
                raise Cant("a switch case that runs on into the next one", line)
            if has_break(body):
                raise Cant("break in the middle of a switch case", line)
            cases.append((labels, default, body))
            labels, default = [], False
        self.need("}")
        out = []
        for labels, is_default, body in reversed(cases):
            if is_default:
                if out:
                    raise Cant("a switch whose default is not last", line)
                out = body
                continue
            test = None
            for x in labels:
                one = compare("==", clone(value), x)
                test = one if test is None else N("or", a=test, b=one)
            out = [N("if", test=test, body=body, orelse=out, line=line)]
        return out

    def s_return(self, line):
        value = None
        if not self.at(";", "}") and not (self.script and (self.tok.first or self.tok.kind == "eof")):
            value = self.expr()
        self.end()
        return [N("ret", value=value, line=line)]

    def s_break(self, line):
        self.end()
        return [N("brk", line=line)]

    def s_continue(self, line):
        self.end()
        return [N("cont", line=line)]

    def s_throw(self, line):
        e = self.expr()
        self.end()
        while e.kind == "paren":
            e = e.a
        if e.kind == "new" and is_error(e.type) and len(e.args) <= 1:
            return [N("raise", error="", value=e.args[0] if e.args else string("error"), line=line)]
        if e.kind in ("call", "method") and is_error(("cls", e.name)) and len(e.args) == 1:
            return [N("raise", error="", value=e.args[0], line=line)]
        if e.kind in ("str", "fmt"):
            return [N("raise", error="", value=e, line=line)]
        raise Cant("throwing something other than an error with a message", line)

    def s_try(self, line):
        body, handler, var, final, seen = self.block(), [], None, [], 0
        while self.take("catch"):
            seen += 1
            if self.take("("):
                if self.at("..."):
                    self.i += 1
                elif self.script:
                    var = self.ident()
                    if self.take(":"):
                        self.type_inner()
                else:
                    kind = self.type_inner()
                    if kind not in (("cls", "Exception"), ("cls", "exception"), ("cls", "Throwable")):
                        self.note(line, "catch takes every error in the translation, not only the kind it names")
                    var = self.ident() if self.tok.kind == "name" else None
                self.need(")")
            handler = self.block()
        if seen > 1:
            raise Cant("several catch parts", line)
        if self.take("finally"):
            final = self.block()
        return [N("try", body=body, name=var, handler=handler, final=final, caught=bool(seen), line=line)]

    # -- things at the top of a file --
    def s_import(self, line):
        start = self.i
        while not self.at(";") and self.tok.kind != "eof" and not (self.script and self.tok.first):
            self.i += 1
        self.take(";")
        if self.script:
            self.i = start
            raise Cant("import of another file or library", line)
        return []

    def s_package(self, line):
        while not self.take(";"):
            self.i += 1
        return []

    def s_using(self, line):
        if self.lang == "csharp" and self.at("(") or self.at("var"):
            raise Cant("using ( ) blocks", line)
        return self.s_package(line)

    def s_namespace(self, line):
        self.ident()
        while self.take(".", "::"):
            self.ident()
        if self.take(";"):
            return []
        return self.block()

    def s_interface(self, line):
        """TypeScript: a shape for checking, gone when the program runs, and a value of it is a plain { }. With methods
        in it, and in Java and C#, it is a class whose methods are still to be written."""
        j, deep, calls = self.i, 0, False
        while self.toks[j].kind != "eof":
            t = self.toks[j]
            deep += (t.value in ("{", "(")) - (t.value in ("}", ")")) if t.kind == "op" else 0
            calls = calls or deep == 1 and t.kind == "name" and self.toks[j + 1].value == "("
            j += 1
            if not deep and t.value == "}":
                break
        if self.lang != "typescript" or calls:
            return self.s_class(line, face=True)
        self.shapes.add(self.ident())
        while not self.at("{"):
            self.i += 1
        deep = 0
        while True:
            deep += self.at("{") - self.at("}")
            self.i += 1
            if not deep:
                return []

    def s_type(self, line):
        if self.lang != "typescript":
            raise Cant("'type'", line)
        self.shapes.add(self.ident())
        self.need("=")
        deep = 0
        while deep or not (self.at(";") or self.tok.first or self.tok.kind == "eof"):
            deep += self.at("{", "(") - self.at("}", ")")
            self.i += 1
        self.take(";")
        return []

    def s_struct(self, line):
        return self.s_class(line, True)

    def s_class(self, line, plain=False, face=False):
        cname, base = self.ident(), None
        if self.at("<"):
            raise Cant("a class with type parameters", line)
        if self.take(";"):
            return []
        if self.take("extends", ":"):
            while self.at("public", "private", "protected", "virtual"):
                self.i += 1
            base = self.ident()
            if self.at("<") or self.at(",") and self.lang == "cpp":
                raise Cant("this kind of parent class", line)
        while self.take("implements", ","):
            word = self.ident()
            if self.at("<"):
                raise Cant("an interface with type parameters", line)
            if word in self.shapes:
                continue
            if base is None:
                base = word
            elif word not in self.extra.get(base, ()):
                self.note(line, "'" + cname + "' keeps one parent, '" + base + "'; '" + word + "' is left out")
        if base and is_error(("cls", base)):
            raise Cant("an error class of your own", line)
        self.need("{")
        self.extra[cname] = (base,) + self.extra.get(base, ()) if base else ()
        inside, self.inside = self.inside, cname
        c = N("class", name=cname, base=base, fields=[], methods=[], remarks=[], statics=[], line=line,
              plain=plain and self.lang == "cpp")
        ahead = []
        while not self.at("}"):
            if self.tok.kind == "eof":
                raise Cant("a { that is never closed", line)
            if self.take(";"):
                continue
            start, t = self.i, self.tok
            if t.kind == "comment":
                ahead += self.statement()
                continue
            try:
                self.member(c, ahead)
            except (Cant, IndexError) as e:
                e = cant(e, t.line)
                self.recover(start)
                c.methods.append(self.kept(start, e.why, e.line or t.line))
            ahead = []
        self.i += 1
        self.take(";")
        self.inside = inside
        return unwrap(c)

    def member(self, c, ahead):
        line, static, getter = self.tok.line, False, False
        while True:
            if self.at("@"):
                self.i += 1
                self.ident()
                continue
            if self.at("public", "private", "protected") and self.ahead().value == ":":
                self.i += 2
                return
            if self.script and self.at("get") and self.ahead().kind == "name":
                getter = True
                self.i += 1
                continue
            if self.at("async", "set", "operator") and self.ahead().value not in ("(", "="):
                raise Cant("'" + self.tok.value + "' in a class", line)
            if self.at(*MODIFIERS) and (self.ahead().kind == "name" or self.ahead().value == "~") or self.at("#"):
                static = static or self.at("static", "const") and self.lang != "cpp" or self.at("static")
                self.i += 1
                continue
            break
        if self.at("class", "struct"):
            self.i += 1
            c.statics += self.s_class(line, self.toks[self.i - 1].value == "struct")
            return
        if self.at("interface") and self.lang != "typescript":
            self.i += 1
            c.statics += self.s_interface(line)
            return
        if self.at("~") and self.ahead(2).value == "(":                  # a destructor with nothing in it
            self.i += 2
            f = self.finish_function("~", (self.need("("), self.params())[1], "void", line)
            if any(s.kind != "comment" for s in getattr(f, "body", [])):
                raise Cant("a destructor (nothing runs when an object goes away)", line)
            return
        if self.at("enum", "record", "template", "friend", "~", "operator"):
            raise Cant("'" + self.tok.value + "' in a class", line)
        if self.at("static") and self.ahead().value == "{":
            raise Cant("a static { } block", line)
        making = self.at("constructor") if self.script else self.at(c.name) and self.ahead().value == "("
        if making:
            self.i += 1
            self.need("(")
            f = N("func", name="__init__", params=self.params(), hint="void", body=[], shared=None, init=True, line=line,
                  before=ahead)
            head = []
            if self.take(":"):
                head = self.first_values(c, line)
            f.body = head + self.block()
            own = [q for q in f.params if q.own]
            c.fields += [N("field", name=q.name, hint=q.hint, value=None, line=line) for q in own]
            at = next((i + 1 for i, s in enumerate(f.body) if s.kind == "expr" and s.value.kind == "call"
                       and s.value.name == "super"), 0)
            f.body[at:at] = [assign(N("attr", obj=N("self"), name=q.name), name(q.name)) for q in own]
            by_value(f)
            c.methods.append(f)
            return
        if self.script:
            word, kind = self.ident(), None
            if self.at("("):
                f = self.function(word, line)
                if f.kind == "proto":
                    self.take(";")
            else:
                self.take("?", "!")
                kind = self.type_inner() if self.take(":") else None
                value = self.expr() if self.take("=") else None
                self.end()
                return self.field(c, word, kind, value, static, line)
        else:
            kind = self.type_inner()
            word = self.ident()
            if self.at("<"):
                raise Cant("a method with type parameters", line)
            if not self.at("("):
                while True:
                    value = None
                    if self.lang == "csharp" and (self.at("=>") or self.at("{") and self.ahead().value == "get" and
                                                  self.ahead(2).value in ("{", "=>")):
                        return self.worked_out(c, word, kind, static, line)
                    if self.lang == "csharp" and self.at("{"):       # int Age { get; set; }
                        while not self.take("}"):
                            if self.at("=>", "return"):
                                raise Cant("a property that works out its value", line)
                            self.i += 1
                        if self.take("="):
                            value = self.expr()
                            self.end()
                        return self.field(c, word, kind, value, static, line)
                    if self.take("="):
                        value = self.expr()
                    self.field(c, word, kind, value, static, line)
                    if not self.take(","):
                        break
                    word = self.ident()
                self.end()
                return
            self.i += 1
            f = self.finish_function(word, self.params(), kind, line)
        if f.kind == "proto":
            f = unwritten(f, line)
        f.init, f.before, f.getter = False, ahead, getter
        if f.name in ("toString", "ToString") and not f.params:
            f.name = "__str__"
        if static:
            c.statics.append(f)
        else:
            c.methods.append(f)

    def worked_out(self, c, word, kind, static, line):
        """C# int Area => w * h; and int Area { get { ... } }: a method, called wherever the property is read."""
        inner = self.take("{")
        if inner:
            self.need("get")
        f = self.finish_function(word, [], kind, line)
        if inner:
            if not self.at("}"):
                raise Cant("a property with a set of its own", line)
            self.i += 1
        if static:
            raise Cant("a static property that works out its value", line)
        f.init, f.before, f.getter = False, [], True
        c.methods.append(f)

    def field(self, c, word, kind, value, static, line):
        if static:
            c.statics.append(assign(name(word), value or N("empty", type=kind), True, kind))
            c.statics[-1].line = line
        else:
            c.fields.append(N("field", name=word, hint=kind, value=value, line=line))

    def first_values(self, c, line):
        """C++ ': name(n), age(a)' and C# ': base(x)' after a constructor."""
        out = []
        while True:
            word = self.ident()
            close = ")" if self.at("(") else "}"
            self.i += 1
            args = self.args(close)
            if word in ("base", c.base):
                out.append(N("expr", value=N("call", name="super", args=args), line=line))
            elif word == "this" or len(args) != 1:
                raise Cant("this kind of constructor", line)
            else:
                out.append(assign(N("attr", obj=N("self"), name=word), args[0]))
            if not self.take(","):
                return out

    # -- simple statements --
    def simple(self, line):
        out = self.plain(line)
        while self.take(","):
            out += self.plain(line)
        self.end()
        return out

    def plain(self, line):
        """One assignment, step or call, without the ; that ends it."""
        for sign, op in (("++", "+"), ("--", "-")):
            if self.at(sign):
                self.i += 1
                return [N("aug", op=op, target=self.postfix(self.primary()), value=num(1), line=line)]
        if self.script and self.at("[") and self.swap_ahead():
            self.i += 1
            targets = self.args("]")
            self.need("=")
            v = self.expr()
            if v.kind != "list" or len(v.items) != len(targets):
                raise Cant("taking a list apart", line)
            return [N("multi", targets=targets, values=v.items, line=line)]
        if self.lang == "csharp" and self.at("(") and self.swap_ahead():
            self.i += 1
            targets = self.args()
            self.need("=")
            self.need("(")
            values = self.args()
            if len(values) != len(targets):
                raise Cant("taking a group apart", line)
            return [N("multi", targets=targets, values=values, line=line)]
        e = self.left_side()
        if self.at("++", "--"):
            op = "+" if self.take("++") else "-"
            if op == "-":
                self.need("--")
            return [N("aug", op=op, target=e, value=num(1), line=line)]
        if self.at("="):
            if e.kind == "method" and e.name == "at" and len(e.args) == 1:
                e = N("index", obj=e.obj, i=e.args[0])
            if e.kind not in ("name", "attr", "index"):
                raise Cant("giving a value to this expression", line)
            self.i += 1
            self.skip_comments()
            v = self.expr()
            if self.at("="):
                raise Cant("a = b = value", line)
            if v.kind == "lambda":
                raise Cant("a function kept in a variable", line)
            return [assign(e, v)]
        t = self.tok
        if t.kind == "op" and t.value.endswith("=") and t.value not in ("==", "!=", "<=", ">=", "===", "!=="):
            self.i += 1
            v = self.expr()
            if t.value in ("&&=", "||=", "??=", ">>>="):
                raise Cant(t.value, line)
            op = self.join(t.value[:-1], e, v).op
            return [N("aug", op=op, target=e, value=v, line=line)]
        if e.kind == "bin" or e.kind in ("cmp", "name", "num", "str", "cond"):
            if e.kind == "str" and e.value == "use strict":
                return []
            raise Cant("a label" if self.at(":") else "a line that does nothing", line)
        return self.effect(e, line)

    def swap_ahead(self):
        j, deep = self.i, 0
        while self.toks[j].kind != "eof":
            t = self.toks[j]
            if t.kind == "op":
                deep += (t.value in ("(", "[")) - (t.value in (")", "]"))
            j += 1
            if not deep:
                return self.toks[j].value == "=" and self.toks[j].kind == "op"
        return False

    def left_side(self):
        """An expression that may be followed by ++ or -- (postfix would refuse them)."""
        self.skip_comments()
        e = self.primary() if not self.at("!", "-", "*") else None
        if e is None:
            if self.take("*"):
                raise Cant("a raw pointer", self.tok.line)
            return self.expr()
        while self.at(".", "->", "(", "[", "?.") or self.lang == "typescript" and self.at("!"):
            j = self.i
            e = self.one_step(e)
            if self.i == j:
                break
        if self.at("++", "--", "=", ";", ",", ")") or self.tok.kind == "op" and self.tok.value.endswith("="):
            return e
        return e

    def one_step(self, e):
        t = self.tok
        if self.take(".", "->", "?."):
            return N("attr", obj=e, name=self.ident(), line=t.line)
        if self.take("("):
            e = self.called(e, self.args())
        elif self.take("["):
            e = self.subscript(e)
        else:
            return self.suffix(e) or e
        e.line = t.line
        return e

    def building(self, e, line):
        """sb.append(a).append(b): a StringBuilder is a plain text here, and each piece is added to it."""
        pieces, at = [], e
        while at.kind == "method" and at.name in ("append", "Append", "AppendLine") and len(at.args) < 2:
            pieces.append(at)
            at = at.obj
        if e.kind == "method" and e.name in ("insert", "Insert") and is_num(e.args[0], 0) and len(e.args) == 2 and \
                e.name == "insert":
            pieces, at = [], e.obj
            return [assign(at, N("bin", op="+", a=lib("str", e.args[1]), b=clone(at)))] if at.kind == "name" else None
        if e.name == "reverse" and not e.args and e.obj.kind == "name":
            return [assign(e.obj, lib("reversed", clone(e.obj)))]
        if e.name in ("setLength", "Clear") and e.obj.kind == "name" and e.name == "setLength" and is_num(e.args[0], 0):
            return [assign(e.obj, string(""))]
        if not pieces or at.kind not in ("name", "attr"):
            return None
        out = []
        for p in reversed(pieces):
            for x in p.args:
                out.append(N("aug", op="+", target=clone(at), value=x if x.kind == "str" else lib("str", x), line=line))
            if p.name == "AppendLine":
                out.append(N("aug", op="+", target=clone(at), value=string("\n"), line=line))
        return out

    def effect(self, e, line):
        """A call used as a statement: printing in its many spellings, or any other call."""
        path, args = dotted(e), getattr(e, "args", [])
        if self.script and path in ("console.log", "console.error", "console.info"):
            return [N("print", args=args, newline=True, line=line)]
        if self.script and path == "process.stdout.write" and len(args) == 1:
            return [printed(args[0], line, None if args[0].kind in ("fmt",) else False)]
        if path in ("System.out.println", "Console.WriteLine", "System.out.print", "Console.Write", "System.err.println"):
            newline = path.endswith(("println", "WriteLine"))
            if len(args) > 1:
                return [N("print", args=[composite(args, line)], newline=newline, line=line)]
            return [N("print", args=args, newline=newline, line=line)]
        if path in ("System.out.printf", "printf"):
            return [printed(self.printf(args, line), line, None)]
        if self.lang in ("java", "csharp") and e.kind == "method":
            built = self.building(e, line)
            if built:
                return built
        if e.kind == "method" and e.name == "forEach" and len(args) == 1 and args[0].kind == "lambda":
            return [for_each(e, args[0], line)]
        if e.kind == "call" and e.name == "sort" and self.lang == "cpp" or path == "Collections.sort" or \
                path in ("Arrays.sort", "Array.Sort"):
            if self.lang == "cpp" and not (len(args) == 2 and args[0].kind == "method" and args[0].name == "begin"):
                raise Cant("this use of sort", line)
            return [N("expr", value=lib("sort", args[0].obj if self.lang == "cpp" else args[0]), line=line)]
        if e.kind == "call" and e.name == "reverse" and self.lang == "cpp" or \
                path in ("Collections.reverse", "Array.Reverse"):
            if self.lang == "cpp" and args[0].kind != "method":
                raise Cant("this use of reverse", line)
            return [N("expr", value=lib("reverse", args[0].obj if self.lang == "cpp" else args[0]), line=line)]
        if e.kind == "call" and e.name == "swap" and self.lang == "cpp" and len(args) == 2:
            return [N("multi", targets=args, values=[clone(args[1]), clone(args[0])], line=line)]
        return [N("expr", value=e, line=line)]


# ---- helpers --------------------------------------------------------------------------------------


def is_error(t):
    return isinstance(t, tuple) and t[0] == "cls" and (
        t[1].endswith(("Error", "Exception", "error")) or t[1] in ("exception", "invalid_argument", "out_of_range",
                                                                    "Throwable"))


def composite(args, line):
    """C# "{0} is {1}" with its values -> a template."""
    if args[0].kind != "str":
        raise Cant("a format text that is not written out", line)
    parts, text, i, plain = [], args[0].value, 0, ""
    while i < len(text):
        if text[i:i + 2] in ("{{", "}}"):
            plain += text[i]
            i += 2
        elif text[i] == "{":
            stop = text.find("}", i)
            n = text[i + 1:stop]
            if not n.isdigit() or int(n) + 1 >= len(args):
                raise Cant("the format {" + n + "}", line)
            parts += ([string(plain)] if plain else []) + [args[int(n) + 1]]
            plain, i = "", stop + 1
        else:
            plain += text[i]
            i += 1
    return N("fmt", parts=parts + ([string(plain)] if plain else []), line=line)


def as_function(word, f, line):
    body = f.stmts if f.stmts is not None else [N("ret", value=f.body, line=line)]
    return N("func", name=word, params=f.full, hint=f.hint, body=body, shared=None, line=line)


def unwritten(f, line):
    """A method an interface or abstract class only names."""
    stop = N("raise", value=string("'" + f.name + "' is not written in this class"), error=None, line=line)
    return N("func", name=f.name, params=f.params, hint=f.hint, body=[stop], shared=None, line=line)


def for_each(e, f, line):
    if f.stmts is None:
        body = [N("expr", value=f.body, line=line)]
        if dotted(f.body) in ("console.log", "System.out.println"):
            body = [N("print", args=f.body.args, newline=True, line=line)]
    else:
        body = f.stmts
    if any(n.kind == "ret" for n in walk(body)) or not 1 <= len(f.params) <= 2:
        raise Cant("this use of forEach", line)
    if len(f.params) == 2:
        return N("pairs", var=f.params[1], var2=f.params[0], iter=e.obj, body=body, line=line, each=True)
    return N("each", var=f.params[0], iter=e.obj, body=body, line=line, keys=False)


def entry_loop(var, it, body, line):
    """for (var e : map.entrySet()) with e.getKey() / e.first / e.Key -> a loop over keys and values."""
    k, v = var + "_key", var + "_value"
    for n in walk(body):
        if n.kind in ("method", "attr") and n.obj.kind == "name" and n.obj.id == var:
            if n.name in ("getKey", "first", "Key"):
                n.become(name(k))
            elif n.name in ("getValue", "second", "Value"):
                n.become(name(v))
    if any(n.kind == "name" and n.id == var for n in walk(body)):
        raise Cant("using a whole key-and-value pair", line)
    return N("items", var=k, var2=v, iter=it, body=body, line=line)


def by_value(f):
    """C++ copies a list given to a function; elsewhere the caller's own list would be changed."""
    moved = changed(f.body)
    copies = [assign(name(p.name), lib("copy", name(p.name))) for p in f.params
              if getattr(p, "by_value", False) and isinstance(p.hint, tuple) and p.hint[0] != "cls" and p.name in moved]
    f.body[:0] = copies


def unwrap(c):
    """A class that only holds static things (class Main) is not a class elsewhere: its parts stand alone."""
    for s in c.statics:
        if s.kind == "func" and s.name in ("main", "Main"):
            s.name, s.is_main = "main", True
        if not hasattr(s, "owner") and s.kind in ("func", "assign"):
            s.owner = c.name
    return c.statics + ([c] if c.methods or c.fields or not c.statics else [])
