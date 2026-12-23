"""Changes the shape of a program to suit the language it is going to: where variables are declared, which are shared
by the whole program, and lists built in one line written out as loops where the language has no such line."""

from tr_tree import Cant, N, assign, assigned, children, clone, is_a, lib, name, names_in, walk

LOOPS = ("range", "each", "enum", "items")
HEADERS = {"if": ("test",), "while": ("test",), "range": ("start", "stop", "step"), "each": ("iter",),
           "enum": ("iter",), "items": ("iter",), "try": ()}
BLOCKS = {"if": ("body", "orelse"), "while": ("body",), "range": ("body",), "each": ("body",), "enum": ("body",),
          "items": ("body",), "try": ("body", "handler", "final")}


def binds(s):
    return [s.var] + ([s.var2] if s.kind in ("enum", "items") else []) if s.kind in LOOPS else []


def mentions(s, word):
    """Is this name used or set anywhere in the statement (or list of them)?"""
    for n in walk(s):
        if n.kind == "name" and n.id == word or n.kind == "decl" and n.name == word:
            return True
        if n.kind in LOOPS and word in binds(n):
            return True
    return False


def header(s, word):
    return any(word in names_in(getattr(s, part)) for part in HEADERS.get(s.kind, ()) if getattr(s, part) is not None)


def direct(s, word):
    return s.kind == "assign" and s.target.kind == "name" and s.target.id == word and word not in names_in(s.value)


def alone(s, word):
    """This statement sets the name itself before using it, on every way through: it can have its own copy."""
    if s.kind not in BLOCKS or header(s, word):
        return False
    if word in binds(s):
        return True
    return all(fresh(getattr(s, b), word) for b in BLOCKS[s.kind] if mentions(getattr(s, b), word))


def fresh(block, word):
    using = [s for s in block if mentions(s, word)]
    return direct(using[0], word) or all(alone(s, word) for s in using)


class Shape:
    def __init__(self, prog, lang):
        self.p, self.lang, self.n = prog, lang, 0
        self.native = lang == "python"                   # writes [x * x for x in xs] as it is
        self.typed = lang in ("java", "cpp", "csharp", "go", "asm")

    def run(self):
        p = self.p
        if self.typed and self.lang != "asm":
            self.not_below_zero()
        p.globals = self.shared()
        for f, _c in p.functions():
            self.body(f, f.body, f.vars, f.locals)
        self.body(None, p.top, p.vars, None)
        for f, _c in p.functions():
            f.display, self.seen, self.direct = {}, set(), set()
            self.show_names(f.body, {q.name for q in f.params} | p.globals, f.display)
        p.display, self.seen, self.direct = {}, set(), set()
        self.show_names(p.top, set(), p.display)
        return p

    def not_below_zero(self):
        """xs[-3:] of a list of two is the whole list: these languages would stop (or worse) at place -1."""
        for n in walk([self.p.top] + [f.body for f, _c in self.p.functions()]):
            if n.kind == "slice":
                for end in ("lo", "hi"):
                    x = getattr(n, end)
                    if x is not None and hasattr(x, "back"):
                        setattr(n, end, lib("max", x, num_(0)))
                        getattr(n, end).t = "int"

    def show_names(self, body, active, display):
        """Two variables with the same name in blocks of their own (k and k#2) may both be written k, as long as
        neither is inside the other."""
        active = set(active)

        def give(word, inside_of, own=False):
            stem = word.split("#")[0]
            if stem != word:
                new, n = stem, 2
                # C# also refuses a name that an inner block used earlier on
                clash = inside_of | (self.seen if own else self.direct) if self.lang == "csharp" else inside_of
                while not self.native and new in clash:
                    new, n = stem + str(n), n + 1
                display[word] = stem = new
            inside_of.add(stem)
            self.seen.add(stem)
            if own:
                self.direct.add(stem)
        for s in body:
            if s.kind == "assign" and getattr(s, "declare", False):
                give(s.target.id, active, True)
            elif s.kind == "decl":
                give(s.name, active, True)
            elif s.kind == "assign" and self.native and s.target.kind == "name":
                give(s.target.id, active)
            inner = set(active)
            for w in binds(s) + ([s.name] if s.kind == "try" and s.name else []):
                give(w, inner)
            for b in BLOCKS.get(s.kind, ()):
                self.show_names(getattr(s, b), inner, display)

    def shared(self):
        """Top-level names that functions use: they belong to the whole program."""
        out, top = set(), assigned(self.p.top) | {n.name for n in walk(self.p.top) if n.kind == "let"}
        for f, _c in self.p.functions():
            f.free = {n.id for n in walk(f.body) if n.kind == "name"} | assigned(f.body)
            f.free = {w for w in f.free if w not in f.locals and w in top}
            f.sets = {w for w in f.free if w in assigned(f.body)}
            out |= f.free
        return out

    def body(self, f, stmts, types, local):
        self.types, self.taken = types, set(types) | (local or set()) | self.p.globals | set(self.p.funcs)
        if not self.native:
            stmts[:] = self.unfold(stmts)
            self.outer_loops(stmts)
        self.settle_lets(stmts)
        if self.native:
            return
        params = {q.name for q in f.params} if f is not None else set()
        for word in sorted((assigned(stmts) | {n.name for n in walk(stmts) if n.kind == "decl"}) - params):
            if f is not None and word in f.free:
                continue
            if any(n.kind == "try" and n.name == word for n in walk(stmts)):
                continue
            self.settle(stmts, word, f is None and word in self.p.globals)

    # -- declarations --
    def settle_lets(self, stmts):
        """int x; with no value: the value the language would have given it, so nothing is ever unset."""
        for s in walk(stmts):
            if s.kind == "let":
                t = self.types.get(s.name)
                s.become(assign(name(s.name), N("empty", type=t, t=t)))
                s.target.t = t

    def settle(self, stmts, word, whole_program):
        at = [i for i, s in enumerate(stmts) if mentions(s, word)]
        if not at:
            return
        first = stmts[at[0]]
        if direct(first, word):
            first.declare = True
            return
        using = [stmts[i] for i in at]
        if not whole_program and all(alone(s, word) for s in using):
            for s in using:
                if word not in binds(s):
                    for b in BLOCKS[s.kind]:
                        self.settle(getattr(s, b), word, False)
            return
        stmts.insert(at[0], N("decl", name=word, t=self.types.get(word)))

    def outer_loops(self, stmts):
        """A loop variable that is still used after its loop: the loop gets its own, and hands the value over."""
        for word in sorted({w for s in walk(stmts) for w in binds(s)}):
            using = [s for s in stmts if mentions(s, word)]
            if all(alone(s, word) for s in using):
                continue
            for s in walk(stmts):
                if word in binds(s):
                    new = self.spare(word)
                    self.types[new] = self.types.get(word)
                    if s.var == word:
                        s.var = new
                    else:
                        s.var2 = new
                    give = name(new)
                    give.t = self.types.get(word)
                    s.body.insert(0, assign(name(word), give))
                    s.body[0].target.t = give.t

    def spare(self, stem):
        stem, n = stem.split("#")[0], 2
        while stem + str(n) in self.taken:
            n += 1
        self.taken.add(stem + str(n))
        return stem + str(n)

    # -- lists built in one line --
    def unfold(self, stmts):
        out = []
        for s in stmts:
            for b in BLOCKS.get(s.kind, ()):
                setattr(s, b, self.unfold(getattr(s, b)))
            if s.kind == "bad":
                out.append(s)
                continue
            before = []
            if self.lang == "go" and s.kind == "ret" and s.value is not None and s.value.kind == "cond":
                c = s.value                                # return a if test else b
                s = N("if", test=c.test, body=[N("ret", value=c.a, line=s.line)], orelse=[], line=s.line, span=span(s))
                out += self.unfold([s, N("ret", value=c.b, line=s.line, span=s.span)])
                continue
            try:
                self.take_out(s, before)
            except Cant as e:
                out.append(self.p.kept(s, e))
                continue
            for b in before:
                b.line = b.line or s.line
            out += before + ([] if s.kind == "gone" else [s])
        return out

    def take_out(self, s, before):
        if s.kind == "assign" and s.value.kind == "comp" and s.target.kind == "name" and \
                s.target.id not in names_in(s.value) and self.unfolds(s.value):
            self.dig(s.value.iter, before)
            self.loop(s.value, s.target, before)
            s.become(N("gone"))
            return
        parts = [getattr(s, h) for h in HEADERS[s.kind] if getattr(s, h) is not None] if s.kind in HEADERS else \
            list(children(s))
        for e in parts:
            self.dig(e, before)
        if s.kind == "while" and before:
            raise Cant("a list built inside a while test", s.line)

    def unfolds(self, c):
        """JavaScript has filter and map for lists and text; everything else becomes a loop."""
        return self.typed or c.iter.kind == "span" or not (is_a(c.iter.t, "list") or c.iter.t in ("str", None))

    def dig(self, e, before):
        if e.kind == "lib" and e.op in ("any", "all") and e.args[0].kind == "comp":
            self.dig(e.args[0].iter, before)
            self.search(e, before)
            return
        if self.lang == "go" and e.kind == "cond" and any(
                x.kind in ("call", "method", "index", "lib", "bin", "cond", "comp") for x in walk([e.a, e.b])):
            self.dig(e.test, before)                       # Go has no a ? b : c, and must not work out both
            target = name(self.spare("choice"))
            target.t = self.types[target.id] = e.t
            before.append(N("if", test=e.test, body=self.unfold([assign(clone(target), e.a)]),
                            orelse=self.unfold([assign(clone(target), e.b)])))
            e.become(clone(target))
            return
        for c in list(children(e)):
            self.dig(c, before)
        if e.kind == "lib" and e.op in ("any", "all") and is_a(e.args[0].t, "list"):
            x = name("item")                           # a list of true and false
            x.t = "bool"
            e.args[0] = N("comp", e=x, var="item", iter=e.args[0], test=None, t=e.args[0].t, vt="bool")
            self.search(e, before)
        elif e.kind == "comp" and self.unfolds(e):
            target = name(self.spare("items"))
            target.t = self.types[target.id] = e.t
            self.loop(e, target, before)
            e.become(clone(target))
        elif e.kind == "lib" and e.op == "fill" and isinstance(e.args[0].t, tuple):   # a new inner list every time
            target = name(self.spare("rows"))
            target.t = self.types[target.id] = e.t
            span = N("span", start=num_(0), stop=e.args[1], step=num_(1), t=("list", "int"))
            self.loop(N("comp", e=e.args[0], var=self.spare("row"), iter=span, test=None, t=e.t, vt="int"), target, before)
            e.become(clone(target))

    def loop(self, c, target, before):
        """target = []; for var in iter: if test: target.push(e)"""
        start = assign(clone(target), N("empty", type=c.t, t=c.t))
        push = lib("push", clone(target), c.e)
        push.t = "void"
        body = [N("expr", value=push)]
        before += [start, self.each(c, body)]

    def each(self, c, body):
        if c.test is not None:
            body = [N("if", test=c.test, body=body, orelse=[])]
        var = c.var
        if var in self.taken:
            var = self.spare(var)
            for n in walk(body):
                if n.kind == "name" and n.id == c.var:
                    n.id = var
        self.taken.add(var)
        self.types[var] = c.vt if c.vt != "char" else "str"
        if c.iter.kind == "span":
            i = c.iter
            return N("range", var=var, start=i.start, stop=i.stop, step=i.step, body=body)
        inner = []
        if any(n.kind == "comp" for n in walk(body)):
            body = self.unfold(body)
        return N("each", var=var, iter=c.iter, body=inner + body)

    def search(self, e, before):
        """any(test for x in xs) -> a loop that stops at the first one."""
        c, want = e.args[0], e.op == "any"
        found = name(self.spare("found" if want else "every"))
        found.t = self.types[found.id] = "bool"
        test = c.e if want else N("not", a=c.e, t="bool")
        body = [N("if", test=test, orelse=[], body=[assign(clone(found), N("bool", value=want, t="bool")), N("brk")])]
        before += [assign(clone(found), N("bool", value=not want, t="bool")), self.each(c, body)]
        e.become(clone(found))


def span(s):
    return getattr(s, "span", (0, 0))


def num_(v):
    n = N("num", text=str(v))
    n.t = "int"
    return n
