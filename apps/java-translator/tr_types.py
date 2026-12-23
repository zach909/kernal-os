"""Works out what a program means before it is written again: which names belong together, the type of everything,
and what the source language's own rules quietly do (empty lists counting as false, whole-number division, text plus
number). After this pass the tree says all of that openly, so a writer can spell it in any language."""

import re

from tr_library import CONSTANTS, FUNCTIONS, METHODS, PROPERTIES, PROPERTY_OF, RESULT, STATICS
from tr_tree import (Cant, N, cant, assign, assigned, binop, children, clone, compare, from_end, is_a, is_num, is_number, is_text,
                     is_whole, lib, name, num, string, unify, walk, whole, zero)

SCRIPT = ("javascript", "typescript")
EMPTY_FALSE = ("python",)                 # an empty list counts as false here; in JavaScript it does not


class Program:
    """A read program: classes, functions, the code that runs, and the notes for the person."""

    def __init__(self, stmts, lang, notes, text=""):
        self.text, self.lang, self.notes, self.told = text, lang, list(notes), set()
        self.classes, self.funcs, self.order, self.top = {}, {}, [], []
        self.shared_by = {}                            # a value of a whole class -> the class
        self.sort_out(stmts)

    def note(self, line, text, once=""):
        if once and once in self.told:
            return
        self.told.add(once)
        self.notes.append((line, text))

    def kept(self, s, e):
        """The comment that stands in for a statement that cannot be translated."""
        self.note(e.line or s.line, e.why)
        return N("bad", lines=self.source(s), why=e.why, line=s.line)

    def source(self, s):
        span = getattr(s, "span", None)
        if span is None:
            return ["line " + str(s.line)]
        return self.text[span[0]:span[1]].split("\n")

    def orphans(self):
        """A class made from one that is not in this program cannot be translated."""
        lost = True
        while lost:
            lost = [c for c in self.classes.values() if c.base and c.base not in self.classes]
            for c in lost:
                del self.classes[c.name]
                self.order.remove(c)
                self.top.insert(0, self.kept(c, Cant("the parent class '" + c.base + "' is not in this program")))

    def sort_out(self, stmts):
        """Functions and classes to one side, running code to the other, and main() put in line."""
        held, main_blocks = [], []
        for s in stmts:
            if s.kind == "comment" and s.own:
                held.append(s)
                continue
            if s.kind == "proto":
                continue
            if s.kind in ("func", "class"):
                s.before = held + (getattr(s, "before", None) or [])
                held = []
                table = self.funcs if s.kind == "func" else self.classes
                if s.name in table:
                    table = None
                    self.top.append(N("bad", lines=[s.kind + " " + s.name], line=s.line,
                                      why="'" + s.name + "' is written twice with different parameters"))
                    self.note(s.line, "'" + s.name + "' is written twice; only the first is translated")
                    continue
                table[s.name] = s
                self.order.append(s)
                continue
            self.top += held
            held = []
            if s.kind == "assign" and getattr(s, "owner", None):
                if s.target.id in self.shared_by:
                    self.top.append(self.kept(s, Cant("two classes that each share a value called '" + s.target.id + "'")))
                    continue
                self.shared_by[s.target.id] = s.owner
            if s.kind == "main":
                main_blocks.append(s)
                self.top += s.body
            else:
                self.top.append(s)
        self.top += held
        self.orphans()
        for f in self.funcs.values():
            f.init, f.vars = False, {}
        self.inline_main()

    def inline_main(self):
        f = self.funcs.get("main")
        if f is None or f.params:
            if f is not None and getattr(f, "is_main", False):
                if any(n.kind == "name" and n.id == f.params[0].name for n in walk(f.body)):
                    self.note(f.line, "the words given on the command line (" + f.params[0].name + ") are not translated")
                f.params = []
            else:
                return
        body = list(f.body)
        while body and body[-1].kind == "ret" and (body[-1].value is None or is_num(body[-1].value, 0)):
            body.pop()
        calls = [s for s in self.top if s.kind == "expr" and s.value.kind == "call" and s.value.name == "main"]
        auto = getattr(f, "is_main", False)
        inside = any(n.kind == "call" and n.name == "main" for g in self.order for n in walk(g))
        clash = assigned(body) & assigned(self.top)
        if auto:
            if any(n.kind == "ret" for n in walk(body)) or clash:
                f.name = "run_main"
                self.funcs["run_main"] = self.funcs.pop("main")
                for r in walk(f.body):
                    if r.kind == "ret":
                        r.value = None
                f.hint = "void"
                self.top.append(N("expr", value=N("call", name="run_main", args=[]), line=f.line))
                return
            self.top += (f.before or []) + body
        else:
            if len(calls) != 1 or inside or clash or any(n.kind == "ret" for n in walk(body)):
                return
            at = self.top.index(calls[0])
            self.top[at:at + 1] = (f.before or []) + body
        del self.funcs["main"]
        self.order.remove(f)

    def bases(self):
        return {c.name: c.base for c in self.classes.values()}

    def functions(self):
        """Every function and method, with the class it is in (or None)."""
        for s in self.order:
            if s.kind == "func":
                yield s, None
            else:
                for m in s.methods:
                    if m.kind == "func":
                        yield m, s

    def class_line(self, cname):
        """The class and its parents, nearest first."""
        out = []
        while cname in self.classes and cname not in [c.name for c in out]:
            out.append(self.classes[cname])
            cname = out[-1].base
        return out

    def method(self, cname, mname):
        for c in self.class_line(cname):
            for m in c.methods:
                if m.kind == "func" and m.name == mname:
                    return m
        return None


# ---- names: blocks, shadowing, fields without this. -----------------------------------------------

class Scopes:
    """C-style languages: a name lives in its block. The tree has one set of names for each function, so an inner
    variable that hides an outer one gets a name of its own."""

    def __init__(self, prog):
        self.prog, self.py = prog, prog.lang == "python"

    def run(self):
        p = self.prog
        for f, c in p.functions():
            f.owner_class = c
            self.fields = set()
            if c is not None and p.lang in ("java", "cpp", "csharp"):
                for k in p.class_line(c.name):
                    self.fields |= {x.name for x in k.fields}
            self.cls, self.used = c, {"comp": set(), "lambda": set()}
            f.declared = {q.name for q in f.params}
            self.clash = f.declared | assigned(f.body)
            f.body = self.block(f.body, [{q.name: q.name for q in f.params}], f.declared)
            f.locals = f.declared | ((assigned(f.body) - set(f.shared or [])) if self.py else set())
        self.cls, self.fields = None, set()
        p.top_declared, self.clash, self.used = set(), assigned(p.top), {"comp": set(), "lambda": set()}
        p.top = self.block(p.top, [{}], p.top_declared)

    def block(self, body, env, declared):
        env, out = env + [{}], []
        for s in body:
            if s.kind == "block":
                out += self.block(s.body, env, declared)
                continue
            out.append(s)
            self.statement(s, env, declared)
        return out

    def declare(self, word, env, declared):
        if self.py:
            declared.add(word)
            return word
        if word in env[-1]:
            return env[-1][word]
        new, n = word, 2
        mark = "" if any(word in e for e in env[:-1]) else "#"    # k#2: another k, in a block of its own
        while new in declared:
            new = word + mark + str(n)
            n += 1
        env[-1][word] = new
        declared.add(new)
        return new

    def statement(self, s, env, declared):
        k = s.kind
        if k == "let":
            s.name = self.declare(s.name, env, declared)
            return
        if k == "assign":
            self.rename(s.value, env)
            if s.decl and s.target.kind == "name":
                s.target.id = self.declare(s.target.id, env, declared)
            else:
                self.rename(s.target, env, s, "target")
            return
        if k in ("range", "each", "enum", "items", "pairs", "gorange"):
            for part in ("iter", "start", "stop", "step"):
                if hasattr(s, part):
                    self.rename(getattr(s, part), env)
            inner = env + [{}]
            s.var = self.declare(s.var, inner, declared) if s.var != "_" else "_"
            if getattr(s, "var2", None):
                s.var2 = self.declare(s.var2, inner, declared) if s.var2 != "_" else "_"
            s.body = self.block(s.body, inner, declared)
            return
        if k == "try":
            s.body = self.block(s.body, env, declared)
            inner = env + [{}]
            if s.name:
                s.name = self.declare(s.name, inner, declared)
            s.handler = self.block(s.handler, inner, declared)
            s.final = self.block(s.final, env, declared)
            return
        if k in ("if", "while"):
            self.rename(s.test, env)
            s.body = self.block(s.body, env, declared)
            if k == "if":
                s.orelse = self.block(s.orelse, env, declared)
            return
        self.rename(s, env)

    def rename(self, node, env, *_where):
        if not isinstance(node, N):
            return
        if node.kind == "name":
            for e in reversed(env):
                if node.id in e:
                    node.id = e[node.id]
                    return
            if node.id in self.fields:
                node.become(N("attr", obj=N("self"), name=node.id))
            return
        if node.kind in ("comp", "lambda"):
            own, other = {}, self.used["lambda" if node.kind == "comp" else "comp"]
            for w in [node.var] if node.kind == "comp" else node.params:     # its own name, not a variable's
                own[w], n = w, 2
                while own[w] in self.clash or own[w] in other:
                    own[w], n = w + str(n), n + 1
                self.used[node.kind].add(own[w])
            inner = env + [own]
            if node.kind == "comp":
                self.rename(node.iter, env)
                self.rename(node.test, inner)
                self.rename(node.e, inner)
                node.var = own[node.var]
            else:
                self.rename(node.body, inner)
                if getattr(node, "stmts", None):
                    self.block(node.stmts, inner, set())
                node.params = [own[w] for w in node.params]
            return
        if node.kind == "call" and self.cls is not None and self.prog.lang in ("java", "cpp", "csharp") and \
                self.prog.method(self.cls.name, node.name) and node.name not in self.prog.funcs:
            node.become(N("method", obj=N("self"), name=node.name, args=node.args))
        for c in list(children(node)):
            self.rename(c, env)


# ---- types ----------------------------------------------------------------------------------------

class Types:
    def __init__(self, prog):
        self.p, self.lang, self.changes, self.phase = prog, prog.lang, 0, 0
        self.f, self.extra = None, []
        self.top_vars, self.fixed = {}, {}
        self.table, self.quick = METHODS[self.lang], FUNCTIONS[self.lang]
        self.static = STATICS[self.lang]

    def run(self):
        p = self.p
        for c in p.classes.values():
            c.types, c.locked = {}, set()
            for f in c.fields:
                self.pin(c.types, c.locked, f.name, f.hint)
        for f, _c in p.functions():
            f.vars, f.locked, f.ret = {}, set(), None
            for q in f.params:
                self.pin(f.vars, f.locked, q.name, q.hint)
            f.ret_locked = settled(f.hint)
            f.ret = f.hint
        self.top_locked = set()
        self.top = N("func", name="", body=p.top, params=[], vars=self.top_vars, locked=self.top_locked,
                     locals=None, ret=None, ret_locked=True, owner_class=None, shared=None)
        for self.phase in (0, 1, 2):
            for _ in range(14):
                self.changes = 0
                self.sweep()
                if not self.changes:
                    break
        self.phase = 3                             # the types are known: now say openly what the language does
        self.sweep()
        for f, _c in p.functions():
            f.vars = {k: self.sure(t) for k, t in f.vars.items()}
            f.ret = self.sure(f.ret) if f.ret is not None else "void" if not returns(f.body) else None
        for c in p.classes.values():
            c.types = {k: self.sure(t) for k, t in c.types.items()}
        p.vars = {k: self.sure(t) for k, t in self.top_vars.items()}
        self.top.vars = p.vars
        for n in walk([p.top] + [f.body for f, _c in p.functions()] + [q for f, _c in p.functions() for q in f.params]):
            n.t = self.last(n.t)
        for self.f in [f for f, _c in p.functions()] + [self.top]:
            for n in reversed(list(walk(self.f.body))):                     # inner things before outer ones
                self.final(n)

    def final(self, n):
        """Names, fields and list places get the type their variable ended up with."""
        if n.kind == "name":
            n.t = self.home(n.id).vars.get(n.id) or n.t
        elif n.kind == "attr" and is_a(n.obj.t, "cls"):
            n.t = next((c.types[n.name] for c in self.p.class_line(n.obj.t[1]) if n.name in c.types), n.t)
        elif n.kind == "index" and isinstance(n.obj.t, tuple) and n.obj.t[0] != "cls":
            n.t = n.obj.t[-1] or n.t

    def last(self, t):
        if t == "num":
            return "float"
        if t == "char":
            return "str"
        if isinstance(t, tuple) and t[0] != "cls":
            return (t[0],) + tuple(self.last(x) for x in t[1:])
        return t

    def sure(self, t):
        """The type of a variable. A list nothing is ever put into can be a list of anything: say text."""
        t = self.last(t)
        return (t[0],) + tuple(self.sure(x) or "str" for x in t[1:]) if isinstance(t, tuple) and t[0] != "cls" else t

    def pin(self, table, locked, word, hint):
        table[word] = hint
        if settled(hint):
            locked.add(word)

    def sweep(self):
        for f, _c in self.p.functions():
            self.f = f
            for q in f.params:
                if q.default is not None:
                    self.put(f, q.name, self.ex(q.default))
            self.stmts(f.body, True)
            if _c is not None and _c.base and not f.init:
                self.like_parent(f, self.p.method(_c.base, f.name))
        self.f = self.top
        self.stmts(self.p.top, True)

    def like_parent(self, f, up):
        """A method that replaces its parent's takes and gives back the same types."""
        if up is None or up.init:
            return
        ret = unify(f.ret, up.ret, self.p.bases())
        for m, other in ((f, up), (up, f)):
            if ret != m.ret and not m.ret_locked:
                m.ret = ret
                self.changes += 1
            for q, p in zip(m.params, other.params):
                self.put(m, q.name, other.vars.get(p.name))

    # -- names --
    def home(self, word):
        """The table a name lives in: this function's, or the program's."""
        f = self.f
        if f is self.top or f.locals is None or word in f.locals:
            return f
        return self.top

    def put(self, f, word, t):
        if t is None or t == "void":
            return
        if word in f.locked:
            return
        new = unify(f.vars.get(word), t, self.p.bases())
        if new != f.vars.get(word):
            f.vars[word] = new
            self.changes += 1

    def get(self, word):
        for scope in reversed(self.extra):
            if word in scope:
                return scope[word]
        return self.home(word).vars.get(word)

    def refine(self, node, t):
        """Something in the program shows that this expression has this type: remember it where it came from."""
        if t is None or node is None:
            return
        k = node.kind
        if k == "name":
            for scope in reversed(self.extra):
                if node.id in scope:
                    return
            self.put(self.home(node.id), node.id, t)
        elif k == "attr":
            owner = "self" if node.obj.kind == "self" else node.obj.t
            c = self.f.owner_class if owner == "self" else self.p.classes.get(owner[1]) if is_a(owner, "cls") else None
            for one in self.p.class_line(c.name) if c is not None else []:
                if node.name in one.types:
                    self.field(one, node.name, t)
                    return
            if c is not None:
                self.field(c, node.name, t)
        elif k == "index":
            if is_a(node.obj.t, "dict"):
                self.refine(node.obj, ("dict", None, t))
            elif not is_text(node.obj.t):
                self.refine(node.obj, ("list", t))
        elif k in ("paren",):
            self.refine(node.a, t)

    def field(self, c, word, t):
        if word in c.locked or t is None or t == "void":
            return
        new = unify(c.types.get(word), t, self.p.bases())
        if new != c.types.get(word) or word not in c.types:
            c.types[word] = new
            self.changes += 1

    def want(self, node, t):
        """Last resort: nothing says what this is, but it is used as a ``t``."""
        if self.phase >= 2 and node.t in (None, "num") and t is not None:
            self.refine(node, t)

    # -- statements --
    def stmts(self, body, outer=False):
        for i, s in enumerate(body):
            deep = len(self.extra)
            try:
                self.stmt(s)
            except (Cant, IndexError) as e:                          # keep this statement as a comment, go on with the rest
                e = cant(e, s.line)
                del self.extra[deep:]
                if not outer and not hasattr(s, "span"):
                    raise                              # part of a bigger statement (an elif): keep all of that
                body[i] = self.p.kept(s, e)
                self.changes += 1

    def stmt(self, s):
        m = {"assign": self.s_assign, "aug": self.s_aug, "multi": self.s_multi, "let": self.s_let, "if": self.s_if,
             "while": self.s_while, "range": self.s_range, "each": self.s_each, "enum": self.s_enum, "pairs": self.s_enum,
             "items": self.s_items, "gorange": self.s_gorange, "ret": self.s_ret, "try": self.s_try}.get(s.kind)
        if m:
            m(s)
        elif s.kind == "print":
            for a in s.args:
                self.ex(a)
        elif s.kind == "raise":
            self.ex(s.value)
        elif s.kind == "expr":
            self.ex(s.value)
            if s.value.kind == "lib" and s.value.op in ("reverse", "sort") and is_text(s.value.args[0].t):
                if s.value.op == "sort":
                    raise Cant("sorting the letters of a text", s.line)
                s.become(assign(s.value.args[0], lib("reversed", clone(s.value.args[0]))))
                self.changes += 1
                return
            self.as_statement(s)

    def as_statement(self, s):
        e = s.value
        if e.kind == "put":
            s.become(assign(N("index", obj=e.obj, i=e.i), e.value))
            self.changes += 1
        elif e.kind == "lib" and e.op == "addtext":
            s.become(N("aug", op="+", target=e.args[0], value=e.args[1]))
            self.changes += 1
        elif e.kind == "lib" and e.op in ("reversed", "sorted") and getattr(e, "inplace", False):
            e.op = {"reversed": "reverse", "sorted": "sort"}[e.op]
        elif e.kind == "lib" and e.op == "delat":
            t = e.args[0].t
            if t is not None:
                e.op = "delkey" if is_a(t, "dict") else "popat"

    def s_assign(self, s):
        t = self.ex(s.value)
        if s.target.kind == "name":
            f = self.home(s.target.id)
            if s.hint is not None and s.target.id not in f.vars:
                self.pin(f.vars, f.locked, s.target.id, s.hint)
                self.changes += 1
            if s.value.kind != "empty" or s.value.type is not None:
                self.put(f, s.target.id, t)
        else:
            s.target.stored = True
            self.ex(s.target)
            if s.target.kind == "index":
                self.key(s.target)
            self.refine(s.target, t)
        if self.lang == "cpp" and self.phase == 3 and t == "float":            # int x = 7.9; keeps 7
            if is_whole(self.ex(s.target)):
                s.value = num(s.value.text.split(".")[0]) if s.value.kind == "num" and "e" not in s.value.text else \
                    self.wrap("trunc", s.value, "int")
        if self.lang == "cpp" and self.phase == 3 and s.value.kind in ("name", "attr", "index") and \
                isinstance(s.value.t, tuple) and s.value.t[0] != "cls":
            s.value = lib("copy", s.value)
            s.value.t = s.value.args[0].t

    def key(self, node):
        if is_a(node.obj.t, "dict"):
            self.refine(node.obj, ("dict", node.i.t, None))
            self.want(node.i, node.obj.t[1])

    def s_let(self, s):
        f = self.home(s.name)
        if s.name not in f.vars:
            self.pin(f.vars, f.locked, s.name, s.hint)

    def s_aug(self, s):
        s.target.stored = True
        a, b = self.ex(s.target), self.ex(s.value)
        if s.target.kind == "index":
            self.key(s.target)
            if self.lang in ("cpp", "go") and is_a(s.target.obj.t, "dict") and self.phase == 3:
                read = clone(s.target)
                read.stored = False
                s.become(assign(s.target, binop(s.op, read, s.value)))
                self.stmt(s)
                return
        t = self.arith(s.op, a, b, s.target, s.value)
        if s.op == "+" and is_text(a) and self.phase == 3 and not is_text(b):
            if self.lang == "cpp" and is_whole(b):
                raise_note(self.p, s, "a number added to text as a character")
            s.value = self.text(s.value)
        if s.op == "+" and is_a(a, "list") and is_a(b, "list"):
            s.become(N("expr", value=lib("extend", s.target, s.value)))
            self.changes += 1
            return
        if s.op == "cdiv" and self.phase == 3:
            s.op = "quo" if is_whole(a) and is_whole(b) else "/"
        self.refine(s.target, t)

    def s_multi(self, s):
        for t, v in zip(s.targets, s.values):
            t.stored = True
            self.ex(t)
            self.refine(t, self.ex(v))

    def s_if(self, s):
        self.ex(s.test)
        s.test = self.truth(s.test)
        self.stmts(s.body)
        self.stmts(s.orelse)

    def s_while(self, s):
        self.ex(s.test)
        s.test = self.truth(s.test)
        self.stmts(s.body)

    def s_range(self, s):
        for x in (s.start, s.stop, s.step):
            self.ex(x)
            self.want(x, "int")
        self.put(self.home(s.var), s.var, "long" if getattr(s, "hint", None) == "long" else "int")
        self.stmts(s.body)

    def s_each(self, s):
        t = self.ex(s.iter)
        if getattr(s, "keys", False) and (is_a(t, "list") or is_text(t)):       # for (i in xs): positions
            s.become(N("range", var=s.var, start=num(0), stop=lib("len", s.iter), step=num(1), body=s.body))
            self.changes += 1
            return self.stmt(s)
        if t is None and self.phase >= 2:
            self.refine(s.iter, ("list", None))
        self.put(self.home(s.var), s.var, inside(t, self.lang))
        self.stmts(s.body)
        if is_a(t, "list"):
            self.refine(s.iter, ("list", self.get(s.var)))

    def s_enum(self, s):
        t = self.ex(s.iter)
        if s.kind == "pairs" and is_a(t, "dict"):               # map.forEach((value, key) => ...)
            s.kind = "items"
            self.changes += 1
            return self.stmt(s)
        if s.kind == "pairs" and (t is not None or self.phase):
            s.kind = "enum"
        self.put(self.home(s.var), s.var, "int")
        self.put(self.home(s.var2), s.var2, inside(t, self.lang))
        self.stmts(s.body)

    def s_items(self, s):
        t = self.ex(s.iter)
        if t is None and self.phase:
            self.refine(s.iter, ("dict", None, None))
        if is_a(t, "dict"):
            self.put(self.home(s.var), s.var, t[1])
            self.put(self.home(s.var2), s.var2, t[2])
        self.stmts(s.body)

    def s_gorange(self, s):
        """Go's range means a different loop for each type of thing."""
        t = self.ex(s.iter)
        if t is None:
            self.stmts(s.body)
            return
        self.changes += 1
        first, second = s.var, s.var2 if s.var2 != "_" else None
        if is_whole(t):
            s.become(N("range", var=self.spare(first), start=num(0), stop=s.iter, step=num(1), body=s.body))
        elif is_a(t, "dict") or is_a(t, "set"):
            if second and first != "_":
                s.become(N("items", var=first, var2=second, iter=s.iter, body=s.body))
            elif second:
                s.become(N("each", var=second, iter=lib("values", s.iter), body=s.body))
            else:
                s.become(N("each", var=self.spare(first), iter=s.iter, body=s.body))
        elif second and first != "_":
            s.become(N("enum", var=first, var2=second, iter=s.iter, body=s.body))
        elif second:
            s.become(N("each", var=second, iter=s.iter, body=s.body))
        else:
            s.become(N("range", var=self.spare(first), start=num(0), stop=lib("len", s.iter), step=num(1), body=s.body))
        self.stmt(s)

    def spare(self, word):
        if word != "_":
            return word
        f = self.f
        n = 1
        while "n" + str(n) in f.vars:
            n += 1
        if f.locals is not None:
            f.locals.add("n" + str(n))
        return "n" + str(n)

    def s_ret(self, s):
        t = "null" if s.value is None else self.ex(s.value)
        if s.value is None or self.f.ret_locked:
            return
        new = unify(self.f.ret, t, self.p.bases())
        if new != self.f.ret and t != "void":
            self.f.ret = new
            self.changes += 1

    def s_try(self, s):
        self.stmts(s.body)
        if s.name:
            self.put(self.home(s.name), s.name, "str")          # an error is its message everywhere
        self.stmts(s.handler)
        self.stmts(s.final)

    # -- expressions --
    def ex(self, n):
        t = getattr(self, "x_" + n.kind, self.x_other)(n)
        if t is None and n.kind in ("list", "dict", "set"):
            t = n.t
        n.t = t
        return t

    def x_other(self, n):
        raise Cant("this expression (" + n.kind + ")", n.line)

    def x_num(self, n):
        if "." in n.text or "e" in n.text:
            return "float"
        return "long" if getattr(n, "long", False) or n.text.isdigit() and int(n.text) > 2147483647 else "int"

    def x_str(self, n):
        return "char" if getattr(n, "char", False) else "str"

    def x_bool(self, n):
        return "bool"

    def x_none(self, n):
        return "null"

    def x_self(self, n):
        return ("cls", self.f.owner_class.name) if self.f.owner_class is not None else None

    def x_super(self, n):
        return None

    def x_name(self, n):
        return self.get(n.id)

    def x_paren(self, n):
        t = self.ex(n.a)
        inner = n.a
        n.become(inner)
        return t

    def x_empty(self, n):
        return n.type

    def x_fmt(self, n):
        for p in n.parts:
            self.ex(p)
        return "str"

    def x_fixed(self, n):
        self.ex(n.a)
        return "str"

    def x_neg(self, n):
        t = self.ex(n.a)
        self.want(n.a, "int")
        return t

    def x_inv(self, n):
        self.ex(n.a)
        return "int"

    def x_not(self, n):
        self.ex(n.a)
        n.a = self.truth(n.a)
        return "bool"

    def x_list(self, n):
        t = getattr(n, "hint", None)
        t = t[1] if t else None
        for x in n.items:
            if x.kind == "spread":
                if len(n.items) == 1:                                       # [...xs] is a copy of xs
                    return self.shared(n, "tolist", [x.a])
                raise Cant("spreading ... into a list", n.line)
            t = unify(t, self.ex(x), self.p.bases())
        return ("list", t)

    def x_set(self, n):
        t = None
        for x in n.items:
            t = unify(t, self.ex(x), self.p.bases())
        return ("set", t)

    def x_tuple(self, n):
        for x in n.items:
            self.ex(x)
        return "any"

    def x_brace(self, n):
        """{...} in C++, Java or C#: what it is depends on where it stands, so the caller turns it into one."""
        raise Cant("{ } without a type", n.line)

    def x_dict(self, n):
        t = getattr(n, "hint", None) or ("dict", None, None)
        k, v = t[1:]
        for a, b in n.pairs:
            k = unify(k, self.ex(a), self.p.bases())
            v = unify(v, self.ex(b), self.p.bases())
        return ("dict", k, v)

    def x_span(self, n):
        for x in (n.start, n.stop, n.step):
            self.ex(x)
            self.want(x, "int")
        return ("list", "int")

    def x_comp(self, n):
        if n.iter.kind == "call" and n.iter.name == "range":
            n.iter = span(n.iter)
        t = self.ex(n.iter)
        self.extra.append({n.var: inside(t, self.lang)})
        if n.test is not None:
            self.ex(n.test)
            n.test = self.truth(n.test)
        e = self.ex(n.e)
        self.extra.pop()
        n.vt = inside(t, self.lang)
        return ("list", e)

    def x_lambda(self, n):
        raise Cant("a function used as a value", n.line)

    def x_spread(self, n):
        raise Cant("spreading ... into a call", n.line)

    def x_kw(self, n):
        return self.ex(n.value)

    def x_cast(self, n):
        t = self.ex(n.a)
        if isinstance(n.to, tuple) and n.to[0] == "cls" or n.to is None:
            return n.to
        if t is None and self.phase < 3:
            return n.to
        if n.to in ("int", "long"):
            if t == "char":
                n.become(lib("ord", n.a))
            elif t == "float":
                n.become(num(n.a.text.split(".")[0]) if n.a.kind == "num" and "e" not in n.a.text else lib("trunc", n.a))
            elif is_whole(t) or t is None or t == "num":
                shorter = n.to == "int" and t == "long" and self.lang in ("java", "cpp", "csharp")
                n.become(n.a)
                if shorter:                                        # only the last 32 bits of it stay
                    n.shorter = True
                    self.p.note(n.line, "(int) of a larger number keeps its last 32 bits; check that it fits", "shorter")
                return self.ex(n)
            elif t == "bool":
                n.become(N("cond", test=n.a, a=num(1), b=num(0)))
            else:
                raise Cant("this conversion to a whole number", n.line)
        elif n.to == "float":
            n.become(lib("tofloat", n.a))
        elif n.to == "char":
            n.become(lib("chr", n.a) if is_whole(t) else n.a)
            self.ex(n)
            return "char"
        elif n.to == "str":
            n.become(n.a if is_text(t) else lib("str", n.a))
        elif n.to == ("list", "char"):
            n.become(lib("chars", n.a))
        elif isinstance(n.to, tuple):
            n.become(lib("copy", n.a))
        elif n.to == "bool":
            n.become(N("not", a=N("not", a=n.a)))
        else:
            raise Cant("this conversion", n.line)
        self.changes += 1
        return self.ex(n)

    def x_cond(self, n):
        self.ex(n.test)
        n.test = self.truth(n.test)
        return unify(self.ex(n.a), self.ex(n.b), self.p.bases())

    def x_and(self, n):
        return self.logic(n)

    def x_or(self, n):
        a, b = n.a, n.b
        if a.kind == "paren":
            n.a = a = a.a
        self.ex(a)
        inner = a
        if inner.kind == "lib" and inner.op == "get" or inner.kind == "index" and is_a(inner.obj.t, "dict"):
            d, k = (inner.args if inner.kind == "lib" else (inner.obj, inner.i))
            if b.kind in ("num", "str", "bool", "list", "dict", "name"):         # counts[w] || 0
                n.become(lib("getor", d, k, b))
                self.changes += 1
                return self.ex(n)
        return self.logic(n)

    def logic(self, n):
        a, b = self.ex(n.a), self.ex(n.b)
        t = unify(a, b, self.p.bases())
        if self.phase == 3 and t != "bool" and not getattr(n, "tested", False):
            if any(x.kind in ("call", "method", "lib") for x in walk(n.a)):
                raise_note(self.p, n, "'and'/'or' used to pick a value, with a call that would run twice")
            test = n.a if getattr(n, "null", False) else self.truth(n.a)
            if getattr(n, "null", False):
                test = compare("!=", n.a, N("none"))
                self.ex(test)
            keep = clone(n.a)
            n.become(N("cond", test=test, a=keep, b=n.b) if n.kind == "or" else N("cond", test=test, a=n.b, b=keep))
        return t

    def truth(self, n):
        """A test in an if, while, and/or/not: say openly what counts as true."""
        if self.phase < 3:
            for x in walk(n):
                if x.kind in ("and", "or"):
                    x.tested = True
            return n
        if n.kind in ("and", "or"):
            n.a, n.b, n.t = self.truth(n.a), self.truth(n.b), "bool"
            return n
        t, line = n.t, n.line
        if is_number(t):
            out = compare("!=", n, num(0))
        elif is_text(t):
            out = compare("!=", n, string(""))
        elif isinstance(t, tuple) and t[0] != "cls":
            if self.lang not in EMPTY_FALSE:
                return N("bool", value=True, t="bool") if n.kind == "name" else n
            out = compare(">", lib("len", n), num(0))
            out.a.t = "int"
        elif is_a(t, "cls"):
            out = compare("!=", n, N("none"))
            out.b.t = "null"
        else:
            return n
        out.t, out.line = "bool", line
        out.b.t = out.b.t or ("int" if is_number(t) or not is_text(t) else "str")
        return out

    def x_cmp(self, n):
        a, b = self.ex(n.a), self.ex(n.b)
        if n.b.kind != "none" and n.a.kind != "none":
            self.want(n.a, b)
            self.want(n.b, a)
        if self.phase == 3:
            if a == "char" and is_whole(b):
                n.a = self.wrap("ord", n.a, "int")
            elif b == "char" and is_whole(a):
                n.b = self.wrap("ord", n.b, "int")
        return "bool"

    def wrap(self, op, node, t):
        out = lib(op, node)
        out.t, out.line = t, node.line
        return out

    def text(self, node):
        return node if is_text(node.t) else self.wrap("str", node, "str")

    def x_bin(self, n):
        a, b = self.ex(n.a), self.ex(n.b)
        if n.op == "*" and self.lang == "python":
            for one, other in ((n.a, n.b), (n.b, n.a)):
                if is_a(one.t, "list") and (is_whole(other.t) or other.t is None):
                    if one.kind != "list" or len(one.items) != 1:
                        raise Cant("repeating a list", n.line)
                    n.become(lib("fill", one.items[0], other))
                    self.changes += 1
                    return self.ex(n)
                if is_text(one.t) and (is_whole(other.t) or other.t is None):
                    n.become(lib("repeat", one, other))
                    self.changes += 1
                    return self.ex(n)
        if n.op == "*" and is_a(a, "list"):
            raise Cant("repeating a list", n.line)
        chars = self.lang in ("java", "cpp", "csharp", "go") and "char" in (a, b)
        if chars and (n.op != "+" or is_whole(a) or is_whole(b)) and not (n.op == "+" and "str" in (a, b)):
            if self.phase == 3:
                n.a = self.wrap("ord", n.a, "int") if a == "char" else n.a
                n.b = self.wrap("ord", n.b, "int") if b == "char" else n.b
            return "int"
        t = self.arith(n.op, a, b, n.a, n.b)
        if self.phase == 3:
            if n.op == "+" and t == "str":
                if self.lang in ("python", "cpp", "go") and (is_number(a) or is_number(b)):
                    raise_note(self.p, n, "text plus a number")
                n.a, n.b = self.text(n.a), self.text(n.b)
            elif n.op == "cdiv":
                n.op = "quo" if is_whole(a) and is_whole(b) else "/"
            elif n.op == "%" and not (is_number(a) and is_number(b)) and is_text(a):
                raise_note(self.p, n, "text formatting with %")
        return t

    def arith(self, op, a, b, na, nb):
        self.want(na, b)
        self.want(nb, a)
        if op == "+" and (is_text(a) or is_text(b)):
            return "str"
        if op == "+" and (is_a(a, "list") or is_a(b, "list")):
            return unify(a, b, self.p.bases())
        if op in ("-", "&", "|") and (is_a(a, "set") or is_a(b, "set")):
            raise Cant("arithmetic with sets")
        if op == "/":
            return "float"
        if op in ("&", "|", "^", "<<", ">>"):
            return "long" if "long" in (a, b) else "int"
        if op == "**":
            e = whole(nb)
            return "float" if "float" in (a, b) or e is not None and e < 0 else "int" if a and b else a
        if op == "cdiv" and None in (a, b):
            return "float" if "float" in (a, b) else None
        t = unify(a, b)
        t = "int" if t == "bool" else t
        if t in ("num", "any", "null"):
            return "num" if t == "num" else None
        return t

    def x_attr(self, n):
        path = path_of(n)
        if path in CONSTANTS and self.unknown(path):
            v = CONSTANTS[path]
            n.become(lib(v) if v in ("pi", "e") else N("neg", a=num(v[1:])) if v[0] == "-" else num(v))
            self.changes += 1
            return self.ex(n)
        if n.obj.kind == "name" and self.unknown(n.obj.id, True) and \
                self.p.shared_by.get(n.name) in [n.obj.id] + [c.name for c in self.p.class_line(n.obj.id)]:
            return self.of_class(n)                                          # Counter.made: one for the whole class
        t = self.ex(n.obj)
        if is_a(t, "cls"):
            for c in self.p.class_line(t[1]):
                if n.name in c.types:
                    return c.types[n.name]
            f = self.p.method(t[1], n.name)
            if f is not None and getattr(f, "getter", False):                # box.area, worked out when it is read
                if getattr(n, "stored", False):
                    raise Cant("giving a value to '" + n.name + "', which is worked out", n.line)
                n.become(N("method", obj=n.obj, name=n.name, args=[]))
                self.changes += 1
                return self.ex(n)
            if self.p.shared_by.get(n.name) in [c.name for c in self.p.class_line(t[1])]:
                return self.of_class(n)
            return None
        if n.name in PROPERTY_OF[self.lang] and (t is not None or self.phase):
            op = PROPERTIES[n.name]
            if op == "same":
                if t != "str":
                    return None
                n.become(n.obj)
            else:
                n.become(lib(op, n.obj))
            self.changes += 1
            return self.ex(n)
        if t is None and self.phase or is_a(t, "dict") and self.lang in SCRIPT:
            owners = [c for c in self.p.classes.values() if n.name in c.types]
            if is_a(t, "dict"):                                              # point.x on { x: 1, y: 2 }
                n.become(N("index", obj=n.obj, i=string(n.name)))
                self.changes += 1
                return self.ex(n)
            if len(owners) == 1:
                self.refine(n.obj, ("cls", owners[0].name))
        return None

    def of_class(self, n):
        """A value that belongs to a class is a variable of the whole program in the translation."""
        if n.name in (self.f.locals or ()):
            raise Cant("a value of the whole class with the same name as a variable ('" + n.name + "')", n.line)
        n.become(name(n.name))
        self.changes += 1
        return self.ex(n)

    def unknown(self, path, a_class=False):
        """Is the first word of math.sqrt a library here, not something of the program's own?"""
        first = path.split(".")[0]
        return self.get(first) is None and (a_class or first not in self.p.classes)

    def x_index(self, n):
        t, i = self.ex(n.obj), self.ex(n.i)
        if is_a(t, "dict"):
            self.key(n)
            if self.lang in ("cpp", "go") and self.phase == 3 and not getattr(n, "stored", False) and \
                    settled(t[2]) and not is_a(t[2], "cls"):                  # a missing key reads as zero there
                n.become(lib("getor", n.obj, n.i, N("empty", type=t[2], t=t[2])))
            return t[2]
        self.want(n.i, "int")
        if is_text(t):
            return "char" if self.lang in ("java", "cpp", "csharp", "go") else "str"
        if t is None and is_whole(i) and self.phase:
            self.refine(n.obj, ("list", None))
        if t is None and is_text(i):
            self.refine(n.obj, ("dict", i, None))
        return t[1] if is_a(t, "list") else None

    def x_slice(self, n):
        t = self.ex(n.obj)
        for x in (n.lo, n.hi):
            if x is not None:
                self.ex(x)
                self.want(x, "int")
        return "str" if is_text(t) else t

    # -- calls --
    def x_new(self, n):
        t = n.type
        if not isinstance(t, tuple):
            raise Cant("new for this type", n.line)
        if is_a(t, "cls") and t[1] not in self.p.classes:
            raise Cant("'" + t[1] + "' is not in this program", n.line)
        if is_a(t, "cls"):
            self.arguments(self.p.method(t[1], "__init__"), n)
            return t
        if n.items is not None:
            n.become(filled(n.items, t, n.line))
            self.changes += 1
            return self.ex(n)
        if t[0] == "list" and len(n.args) == 2:                              # vector<int>(n, 0)
            n.become(lib("fill", n.args[1], n.args[0]))
        elif t[0] == "list" and len(n.args) == 1:
            self.ex(n.args[0]) if n.args[0].kind not in ("brace",) else None
            if n.args[0].kind == "brace":
                n.become(filled(n.args[0].items, t, n.line))
            elif is_whole(n.args[0].t):                                       # vector<int>(n) but ArrayList(10) is empty
                n.become(lib("fill", N("empty", type=t[1]), n.args[0]) if self.lang in ("cpp",) + SCRIPT
                         else N("empty", type=t))
            else:
                return self.shared(n, "tolist", n.args) or t
        elif n.args and t[0] == "set":
            return self.shared(n, "toset", n.args) or t
        elif n.args and not (t[0] == "dict" and n.args[0].kind == "list" and all(
                x.kind == "list" and len(x.items) == 2 for x in n.args[0].items)):
            raise Cant("making a dictionary from something else", n.line)
        elif n.args:                                                         # new Map([["a", 1]])
            n.become(N("dict", pairs=[tuple(x.items) for x in n.args[0].items], hint=t))
        else:
            n.become(N("empty", type=t))
        self.changes += 1
        return self.ex(n)

    def arguments(self, f, n):
        """Check a call against the function it calls: names, missing values, and what the types teach."""
        for a in n.args:
            self.ex(a)
        if f is None:
            if n.args:
                raise Cant("too many values for '" + getattr(n, "name", "new") + "'", n.line)
            return
        if any(a.kind == "kw" for a in n.args):
            out, left = [], {a.name: a.value for a in n.args if a.kind == "kw"}
            plain = [a for a in n.args if a.kind != "kw"]
            for i, q in enumerate(f.params):
                v = plain[i] if i < len(plain) else left.pop(q.name, None)
                if v is None and q.default is not None:
                    v = clone(q.default)
                if v is None:
                    raise Cant("a call that leaves out '" + q.name + "'", n.line)
                out.append(v)
            if left:
                raise Cant("a call with an unknown '" + sorted(left)[0] + "'", n.line)
            n.args = out
            self.changes += 1
            for a in n.args:
                self.ex(a)
        least = len([q for q in f.params if q.default is None])
        if not least <= len(n.args) <= len(f.params):
            if self.lang not in SCRIPT:
                raise Cant("a call with " + str(len(n.args)) + " values to '" + f.name + "', which takes "
                           + str(len(f.params)), n.line)
            raise Cant("a call with a different number of values than '" + f.name + "' takes", n.line)
        n.missing = [q.default for q in f.params[len(n.args):]]
        for q, a in zip(f.params, n.args):
            self.put(f, q.name, a.t)
            known = f.vars.get(q.name)
            if isinstance(known, tuple) and known[0] != "cls":
                self.refine(a, known)
            else:
                self.want(a, known)

    def x_call(self, n):
        if n.name == "super":
            return self.parent(n)
        if n.name in self.p.funcs:
            f = self.p.funcs[n.name]
            self.arguments(f, n)
            return f.ret
        if n.name in self.p.classes:
            n.become(N("new", type=("cls", n.name), args=n.args, items=None))
            self.changes += 1
            return self.ex(n)
        op = self.quick.get(n.name)
        if op is None:
            raise Cant("'" + n.name + "' is not in this program and has no translation", n.line)
        wide = n.name == "stol"
        t = self.shared(n, op, n.args)
        n.wide = wide
        return t

    def parent(self, n):
        c = self.f.owner_class
        if c is None or c.base is None or not self.f.init:
            raise Cant("super outside a class that has a parent", n.line)
        n.become(N("superinit", args=n.args))
        self.changes += 1
        return self.ex(n)

    def x_superinit(self, n):
        self.arguments(self.p.method(self.f.owner_class.base, "__init__"), n)
        return "void"

    def x_supercall(self, n):
        f = self.p.method(self.f.owner_class.base or "", n.name)
        if f is None:
            raise Cant("the parent has no '" + n.name + "'", n.line)
        self.arguments(f, n)
        return f.ret

    def x_method(self, n):
        o = n.obj
        if o.kind == "super" or o.kind == "call" and o.name == "super" and not o.args:
            if self.f.owner_class is None:
                raise Cant("super outside a class", n.line)
            n.become(N("superinit", args=n.args) if n.name == "__init__" else
                     N("supercall", name=n.name, args=n.args))
            self.changes += 1
            return self.ex(n)
        path = path_of(n)
        if path in self.static and self.unknown(path):
            wide = path in ("Long.parseLong", "long.Parse", "Math.round")        # may be more than 32 bits
            t = self.shared(n, self.static[path], n.args)
            n.wide = wide
            return t
        if o.kind == "name" and self.unknown(o.id, True):                    # Main.area(3)
            f = self.p.funcs.get(n.name)
            if f is not None and getattr(f, "owner", "") in [o.id] + [c.name for c in self.p.class_line(o.id)]:
                n.become(N("call", name=n.name, args=n.args))
                self.changes += 1
                return self.ex(n)
        if self.lang == "cpp" and n.name in ("begin", "end"):
            raise Cant("iterators (begin and end)", n.line)
        t = self.ex(o)
        if is_a(t, "cls"):
            name_ = "__str__" if n.name in ("toString", "ToString") and not n.args else n.name
            f = self.p.method(t[1], name_)
            if f is None and name_ == "Equals" or f is None and name_ == "equals":
                n.become(compare("==", o, n.args[0]))
                return self.ex(n)
            free = self.p.funcs.get(n.name)
            if f is None and free is not None and getattr(free, "owner", "") in [c.name for c in self.p.class_line(t[1])]:
                n.become(N("call", name=n.name, args=n.args))                # a static method, by way of an object
                self.changes += 1
                return self.ex(n)
            if f is None:
                raise Cant("'" + t[1] + "' has no method '" + n.name + "' in this program", n.line)
            if name_ == "__str__":
                n.become(lib("str", o))
                return self.ex(n)
            self.arguments(f, n)
            return f.ret
        t = None if t == "null" else t                       # None so far: the rest of the program says what else
        for kind, count, op in self.table.get(n.name, []):
            if count not in (-1, len(n.args)):
                continue
            fits = not kind or kind == "str" and is_text(t) or is_a(t, kind)
            if fits and (kind or t is not None or self.phase):
                return self.shared(n, op, [o] + n.args)
            if t is None and self.phase and not [c for c in self.p.classes if self.p.method(c, n.name)]:
                self.refine(o, "str" if kind == "str" else (kind, None, None) if kind == "dict" else (kind, None))
                return self.shared(n, op, [o] + n.args)
        if t is None:
            owners = [c for c in self.p.classes if self.p.method(c, n.name)]
            if self.phase and owners:
                first = next((c for c in owners if self.p.classes[c].base not in owners), owners[0])
                self.refine(o, ("cls", first))
                return self.p.method(first, n.name).ret
            for a in n.args:
                if a.kind != "lambda":
                    self.ex(a)
            if self.phase < 2:
                return None
        raise Cant("'." + n.name + "()' has no translation here", n.line)

    def shared(self, n, op, args):
        """Turn a library call into the shared operation it is."""
        args = list(args)
        if any(a.kind == "spread" for a in args):
            if op in ("max", "min") and len(args) == 1:                      # Math.max(...xs)
                args, op = [args[0].a], op + "l"
            else:
                raise Cant("spreading ... into a call", n.line)
        new = special(self, n, op, args)
        if new is None:
            return None                                                      # not known yet: next time round
        keep = n.line
        n.become(new)
        n.line = keep
        self.changes += 1
        return self.ex(n)

    def x_put(self, n):
        self.ex(n.obj)
        self.ex(n.i)
        self.ex(n.value)
        return "void"

    def x_lib(self, n):
        a, op = n.args, n.op
        t = [self.ex(x) for x in a]
        first = t[0] if t else None
        if op == "push":
            self.refine(a[0], ("list", t[1]))
            if is_a(first, "list"):
                self.want(a[1], first[1])
        elif op == "setadd":
            self.refine(a[0], ("set", t[1]))
        elif op == "extend":
            self.refine(a[0], ("list", inside(t[1], self.lang)))
        elif op == "insert":
            self.refine(a[0], ("list", t[2]))
        elif op in ("upper", "lower", "strip", "split", "words", "replace", "startswith", "endswith", "find", "repeat",
                    "isdigit", "isalpha", "ord", "toint") and first is None:
            self.want(a[0], "str")
        elif op == "join":
            self.refine(a[1], ("list", "str"))
        elif op in ("getor", "get", "has", "delkey") and is_a(first, "dict"):
            self.refine(a[0], ("dict", t[1], t[2] if op == "getor" else None))
            self.want(a[1], first[1])
        elif op == "getor" and first is None and self.phase:
            self.refine(a[0], ("dict", t[1], t[2]))
        elif op in ("chr", "sqrt", "abs", "floor", "ceil"):
            self.want(a[0], "int" if op in ("chr", "abs") else "float")
        elif op in ("fill",):
            self.want(a[1], "int")
            return ("list", first)
        if op == "sorted" and (is_a(first, "dict") or is_a(first, "set")):       # the names in it, in order
            a[0] = lib("keys", a[0]) if first[0] == "dict" else N("comp", e=name("item"), var="item", iter=a[0], test=None)
            first = t[0] = self.ex(a[0])
            self.changes += 1
        if op == "len" and self.phase >= 2:
            self.want(a[0], ("list", None))
        if op in ("suml", "minl", "maxl", "sorted", "sort", "any", "all") and first is None and self.phase:
            self.refine(a[0], ("list", None))
        if op in ("sorted", "sort") and getattr(n, "key", None) is not None:
            self.extra.append({n.key.params[0]: inside(first, self.lang)})
            n.key.t = self.ex(n.key.body)
            self.extra.pop()
        if op in ("min", "max"):
            return unify(t[0], t[1]) if len(t) == 2 else unify(unify(t[0], t[1]), t[2])
        r = RESULT.get(op)
        if r is None:
            raise Cant("'" + op + "' has no translation", n.line)
        if r == "0":
            return first
        if r == "0e":
            return inside(first, self.lang)
        if r == "0v":
            v = first[2] if is_a(first, "dict") else None
            return unify(v, t[2]) if op == "getor" else v
        if r in ("ks", "vs"):
            return ("list", first[1 if r == "ks" else 2]) if is_a(first, "dict") else ("list", None)
        return r


# ---- helpers --------------------------------------------------------------------------------------

def span(call):
    """range(a, b, c) as a thing to go through"""
    from tr_expr import counted_range
    r = counted_range("i", call.args, [], call.line)
    return N("span", start=r.start, stop=r.stop, step=r.step, line=call.line)


def settled(t):
    """A type hint with nothing left open: the program may not widen it."""
    if t is None or t in ("num", "null", "any"):
        return False
    return all(settled(x) for x in t[1:]) if isinstance(t, tuple) and t[0] != "cls" else True


def raise_note(prog, n, why):
    raise Cant(why, n.line)


def inside(t, lang=""):
    """What a loop over something of this type gives."""
    if is_text(t):
        return "char" if lang in ("java", "cpp", "csharp", "go") else "str"
    return t[1] if isinstance(t, tuple) and t[0] != "cls" else None


def returns(body):
    return any(n.kind == "ret" and n.value is not None for n in walk(body))


def path_of(n):
    out, o = [n.name], n.obj
    while o.kind == "attr":
        out.append(o.name)
        o = o.obj
    return ".".join([o.id] + out[::-1]) if o.kind == "name" else ""


def filled(items, t, line=0):
    """{...} where a ``t`` is expected -> the list, set or dictionary it means."""
    if is_a(t, "dict"):
        if any(x.kind != "brace" or len(x.items) != 2 for x in items):
            raise Cant("this way of filling a dictionary", line)
        return N("dict", pairs=[(x.items[0], braces(x.items[1], t[2])) for x in items], hint=t, line=line)
    if is_a(t, "list") or is_a(t, "set"):
        return N(t[0], items=[braces(x, t[1]) for x in items], hint=t, line=line)
    if is_a(t, "cls"):
        return N("new", type=t, args=items, items=None, line=line)
    raise Cant("{ } without a type", line)


def braces(x, t):
    return filled(x.items, t, x.line) if x.kind == "brace" else x


def give_braces_types(prog):
    """C++ and C# and Java: vector<int> v = {1, 2} - the type is on the left."""
    for c in prog.classes.values():
        for s in walk(c.methods):
            if s.kind == "assign" and s.value.kind == "brace" and s.target.kind == "attr":
                hint = next((f.hint for f in c.fields if f.name == s.target.name), None)
                if isinstance(hint, tuple):
                    s.value = filled(s.value.items, hint, s.line)
    for f, _c in list(prog.functions()) + [(N("func", body=prog.top, hint=None), None)]:
        for s in walk(f.body):
            try:
                if s.kind == "assign" and s.value.kind == "brace":
                    s.value = filled(s.value.items, s.hint, s.line)
                elif s.kind == "ret" and s.value is not None and s.value.kind == "brace":
                    s.value = filled(s.value.items, f.hint, s.line)
            except Cant:
                pass                                         # x_brace says so when it gets there
            if s.kind in ("call", "method"):
                g = prog.funcs.get(s.name)
                for i, a in enumerate(s.args):
                    if a.kind != "brace":
                        continue
                    if s.kind == "method" and s.name in ("push_back", "Add"):
                        s.args[i] = N("list", items=a.items)
                    elif g is not None and i < len(g.params):
                        s.args[i] = filled(a.items, g.params[i].hint, s.line)


def special(ty, n, op, a):
    """Operations whose meaning needs a look at the arguments. -> the node to use, or None: not known yet."""
    t = [ty.ex(x) if x.kind not in ("lambda", "kw") and not (x.kind == "call" and x.name == "range") else None
         for x in a]
    first, late = t[0] if t else None, ty.phase > 0
    if op in ("jsort", "sort", "sorted"):
        return sorting(ty, n, op, a, first)
    if any(x.kind == "kw" for x in a):
        raise Cant("this call with named values", n.line)
    if op == "same":
        return a[0]
    if op in ("min", "max"):
        if len(a) == 1:
            return lib(op + "l", a[0])
        out = a[0]
        for x in a[1:]:
            out = lib(op, out, x)
        return out
    if op == "at":
        return N("index", obj=a[0], i=a[1])
    if op == "first":
        return N("index", obj=a[0], i=num(0))
    if op == "last":
        return N("index", obj=a[0], i=binop("-", lib("len", clone(a[0])), num(1)))
    if op == "put":
        return N("put", obj=a[0], i=a[1], value=a[2])
    if op == "ordat":
        return lib("ord", N("index", obj=a[0], i=a[1]))
    if op == "slice":
        ends = []
        for x in a[1:]:
            v = whole(x)
            ends.append(from_end(a[0], -v) if v is not None and v < 0 else x)
        return N("slice", obj=a[0], lo=ends[0] if ends else None, hi=ends[1] if len(ends) > 1 else None)
    if op == "substr":
        stop = a[2] if is_num(a[1], 0) else num(whole(a[1]) + whole(a[2])) \
            if whole(a[1]) is not None and whole(a[2]) is not None else binop("+", clone(a[1]), a[2])
        return N("slice", obj=a[0], lo=a[1], hi=stop)
    if op == "splice":
        if len(a) == 3 and is_num(a[2], 1):
            return lib("popat", a[0], a[1])
        if len(a) == 4 and is_num(a[2], 0):
            return lib("insert", a[0], a[1], a[3])
        raise Cant("this use of splice", n.line)
    if op == "unshift":
        return lib("insert", a[0], num(0), a[1])
    if op == "isempty":
        return compare("==", lib("len", a[0]), num(0)) if not is_text(first) else compare("==", a[0], string(""))
    if op in ("equals", "equalstwo"):
        return compare("==", a[0], a[1])
    if op == "compareto":
        raise Cant("compareTo", n.line)
    if op == "removejava":
        return lib("popat" if is_whole(t[1]) else "removeval", *a)
    if op == "joinpy":
        return lib("join", a[0], a[1])
    if op == "joinlist":
        if ty.phase < 2 and not (is_a(first, "list") and first[1] is not None):
            return None
        if is_a(first, "list") and not is_text(first[1]) and first[1] is not None:
            a[0] = N("comp", e=lib("str", name("item")), var="item", iter=a[0], test=None)
        return lib("join", a[1] if len(a) > 1 else string(","), a[0])
    if op == "join" and is_a(t[1], "list") and t[1][1] is not None and not is_text(t[1][1]):
        return lib("join", a[0], N("comp", e=lib("str", name("item")), var="item", iter=a[1], test=None))
    if op == "splitjava":
        if a[1].kind != "str":
            raise Cant("split with a pattern that is not written out", n.line)
        text = a[1].value
        if text in ("\\s+", " +"):
            return lib("words", a[0])
        text = text[1:] if len(text) == 2 and text[0] == "\\" else text
        if len(text) > 1 and any(ch in "\\[](){}.*+?^$|" for ch in text) or text in tuple(".|*+?^$()[]{}") and \
                len(a[1].value) == 1:
            raise Cant("split with a pattern", n.line)
        return lib("split", a[0], string(text)) if text else chars(a[0])
    if op == "split" and a[1].kind == "str" and not a[1].value:
        return chars(a[0])
    if op == "chars":
        return chars(a[0])
    if op == "format":
        return ty_format(ty, a, n.line)
    if op == "tofixed":
        if whole(a[1]) is None:
            raise Cant("toFixed with a number that is not written out", n.line)
        return N("fixed", a=a[0], digits=whole(a[1]))
    if op == "tostringf":
        spec = a[1].value if a[1].kind == "str" else ""
        if spec[:1] == "F" and spec[1:].isdigit():
            return N("fixed", a=a[0], digits=int(spec[1:]))
        raise Cant("this number format", n.line)
    if op == "str":
        if first == "bool" and ty.lang == "python":
            ty.p.note(n.line, "True and False become the text true and false here", "bool as text")
        return a[0] if is_text(first) else lib("str", a[0])
    if op == "tonumber":
        if is_number(first):
            return a[0]
        return lib("tofloat", a[0]) if first is not None or late else None
    if op == "toint":
        if is_whole(first):
            return a[0]
        if first == "float":
            return cut(a[0]) or lib("trunc", a[0])
        if first == "bool":
            return N("cond", test=a[0], a=num(1), b=num(0))
        if len(a) > 1 and not is_num(a[1], 10):
            raise Cant("reading a number in another base", n.line)
        return lib("toint", a[0]) if first is not None or ty.phase >= 2 else None
    if op == "tobool":
        return N("not", a=N("not", a=a[0]))
    if op in ("floor", "ceil", "trunc", "floorf", "ceilf"):
        x = a[0]
        while x.kind == "paren":
            x = x.a
        if op == "floor" and x.kind == "bin" and x.op == "/":
            return binop("//", x.a, x.b)
        if op == "trunc" and x.kind == "bin" and x.op == "/":
            return binop("quo", x.a, x.b)
        if is_whole(first):
            return a[0] if op in ("floor", "ceil", "trunc") else lib("tofloat", a[0])
        return (cut(x) if op in ("trunc", "floor") else None) or lib(op, a[0])
    if op in ("floordiv", "floormod"):
        return binop("//" if op == "floordiv" else "%", a[0], a[1])
    if op == "roundf":
        return lib("tofloat", lib("roundhalfup", a[0]))
    if op == "round":
        if len(a) == 1:
            return a[0] if is_whole(first) else lib("round", a[0])
        if whole(a[1]) is None or not 0 <= whole(a[1]) <= 15 or len(a) > 2:
            raise Cant("rounding to this number of digits", n.line)
        if is_whole(first):
            return a[0]
        return None if first is None and not ty.phase else lib("tofloat", N("fixed", a=a[0], digits=whole(a[1]), t="str"))
    if op == "pow":
        return binop("**", a[0], a[1]) if ty.lang != "cpp" else lib("powf", a[0], a[1])
    if op == "isinteger":
        return compare("==", binop("rem", a[0], num(1)), num(0))
    if op in ("upperc", "lowerc"):
        return lib(op[:5], a[0])
    if op == "listof":
        return N("list", items=a)
    if op == "setof":
        return N("set", items=a)
    if op == "newdict":
        if a:
            raise Cant("dict() with values", n.line)
        return N("dict", pairs=[])
    if op in ("tolist", "toset"):
        want = op[2:]
        if not a:
            return N(want, items=[])
        x = a[0]
        if x.kind in ("call",) and x.name == "range":
            if want == "set":
                raise Cant("a set of a range", n.line)
            return N("comp", e=name("item"), var="item", iter=span(x), test=None)
        if want == "set" and x.kind == "list":
            return N("set", items=x.items)
        if first is None and not late:
            return None
        if want == "list":
            return chars(x) if is_text(first) else lib("keys", x) if is_a(first, "dict") else \
                N("comp", e=name("item"), var="item", iter=x, test=None) if is_a(first, "set") else lib("copy", x)
        raise Cant("making a set from something else", n.line)
    if op in ("some", "every"):
        got = special(ty, n, "map", a)
        return lib("any" if op == "some" else "all", got) if got.kind == "comp" else None
    if op in ("map", "filter"):
        f = a[1]
        if f.kind != "lambda" or f.body is None or len(f.params) != 1:
            raise Cant("this use of " + op, n.line)
        xs, var = a[0], f.params[0]
        if xs.kind == "comp" and xs.e.kind == "name" and xs.e.id == xs.var:        # xs.filter(...).map(...) in one go
            test = xs.test
            for x in walk(test) if test is not None else []:
                if x.kind == "name" and x.id == xs.var:
                    x.id = var
            both = f.body if test is None else N("and", a=test, b=f.body)
            return N("comp", e=f.body if op == "map" else name(var), var=var, iter=xs.iter,
                     test=test if op == "map" else both)
        return N("comp", e=f.body if op == "map" else name(var), var=var, iter=xs, test=None if op == "map" else f.body)
    if op == "reduce":                                                       # (sum, x) => sum + x.price
        f = a[1]
        start = a[2] if len(a) > 2 else num(0)
        if f.kind != "lambda" or f.body is None or len(f.params) != 2 or f.body.kind != "bin" or f.body.op != "+" or \
                f.body.a.kind != "name" or f.body.a.id != f.params[0] or not is_num(start) or \
                f.params[0] in {x.id for x in walk(f.body.b) if x.kind == "name"}:
            raise Cant("this use of reduce (only adding up is translated)", n.line)
        one = f.body.b
        out = lib("suml", a[0] if one.kind == "name" and one.id == f.params[1] else
                  N("comp", e=one, var=f.params[1], iter=a[0], test=None))
        return out if is_num(start, 0) else binop("+", start, out)
    if op == "refill":
        if a[0].kind == "lib" and a[0].op == "fill":                          # new Array(n).fill(0)
            return lib("fill", a[1], a[0].args[1])
        raise Cant("fill on a list that already exists", n.line)
    if op == "addtext":
        return lib("addtext", a[0], a[1])
    if op == "appended":
        raise Cant("append into a different list", n.line)
    if op == "suml" and len(a) != 1:
        raise Cant("sum with a starting value", n.line)
    if op == "input":
        return lib("input", a[0] if a else string(""))
    if op == "popat" and is_num(a[1], 0):
        return lib("shift", a[0])
    if op == "reverse" and ty.lang in SCRIPT:
        out = lib("reversed", a[0])
        out.inplace = True
        return out
    return lib(op, *a)


def cut(x):
    """int(3.9) is 3: C# and Go refuse to do that sum on a number written out in full."""
    return num(x.text.split(".")[0]) if x.kind == "num" and re.fullmatch(r"\d+\.\d*", x.text) else None


def chars(x):
    return N("comp", e=name("letter"), var="letter", iter=x, test=None)


def ty_format(ty, a, line):
    from tr_expr import Reader
    return Reader("", ty.lang, []).printf(a, line)


def sorting(ty, n, op, a, first):
    key, down, rest = None, False, []
    for x in a[1:]:
        if x.kind == "kw" and x.name == "key" and x.value.kind == "lambda" and len(x.value.params) == 1:
            key = x.value
        elif x.kind == "kw" and x.name == "reverse" and x.value.kind == "bool":
            down = x.value.value
        else:
            rest.append(x)
    if op == "jsort" and len(rest) == 1 and rest[0].kind == "lambda" and rest[0].body is not None \
            and len(rest[0].params) == 2 and rest[0].body.kind == "bin" and rest[0].body.op == "-":
        p, q = rest[0].params
        left, right = rest[0].body.a, rest[0].body.b
        down = q in {x.id for x in walk(left) if x.kind == "name"}
        one, var = (right, p) if down else (left, p)
        twin = clone(left if down else right)
        for x in walk(twin):
            if x.kind == "name" and x.id == q:
                x.id = p
        if repr(twin) != repr(one):
            raise Cant("this way of sorting", n.line)
        key = None if one.kind == "name" else N("lambda", params=[var], body=one)
        rest = []
    elif op == "jsort" and not rest:
        if first is None and not ty.phase:
            return None
        if is_a(first, "list") and first[1] is not None and not is_text(first[1]):
            raise Cant("sort() without a rule puts numbers in alphabetical order", n.line)
    if rest:
        raise Cant("this way of sorting", n.line)
    out = lib("sort" if op == "sort" else "sorted", a[0])
    out.key, out.down = key, down
    out.inplace = op == "jsort"
    return out


# ---- everything in order --------------------------------------------------------------------------

def fields_ready(prog):
    """Give every class a constructor that sets the fields the class starts with."""
    for c in prog.classes.values():
        make = next((m for m in c.methods if m.kind == "func" and m.name == "__init__"), None)
        if make is None and getattr(c, "plain", False) and not c.base and c.fields and all(
                f.value is None and (isinstance(f.hint, str) or is_a(f.hint, "cls")) for f in c.fields):
            make = N("func", name="__init__", init=True, hint="void", shared=None, line=c.line, before=[],
                     params=[N("param", name=f.name, hint=f.hint, default=zero(f.hint)) for f in c.fields],
                     body=[assign(N("attr", obj=N("self"), name=f.name), name(f.name)) for f in c.fields])
            c.methods.insert(0, make)
        if make is None and any(f.name for f in c.fields):
            make = N("func", name="__init__", init=True, params=[], hint="void", shared=None, line=c.line, before=[],
                     body=[])
            up = prog.method(c.base, "__init__") if c.base else None
            if up is not None:
                make.params = clone(up.params)
                make.body = [N("expr", value=N("superinit", args=[name(q.name) for q in up.params]))]
            c.methods.insert(0, make)
        if make is None:
            continue
        starts = [s for s in make.body if s.kind == "expr" and s.value.kind in ("call", "superinit", "method")
                  and (s.value.kind == "superinit" or getattr(s.value, "name", "") in ("super",) or
                       s.value.kind == "method" and s.value.name == "__init__")]
        up = prog.method(c.base, "__init__") if c.base else None
        if up is not None and not starts and prog.lang in ("java", "cpp", "csharp"):
            starts = [N("expr", value=N("superinit", args=[]), line=make.line)]
            make.body[:0] = starts
        done = {s.target.name for s in make.body if s.kind == "assign" and s.target.kind == "attr"
                and s.target.obj.kind == "self"}
        bare = {s.target.id for s in make.body if s.kind == "assign" and s.target.kind == "name" and not s.decl}
        own = {q.name for q in make.params}
        first = []
        for f in c.fields:
            if f.name in done or f.name in bare and f.name not in own:
                continue
            first.append(assign(N("attr", obj=N("self"), name=f.name), f.value or N("empty", type=f.hint)))
            first[-1].line = f.line
        at = 1 if make.body and starts and make.body[0] is starts[0] else 0
        make.body[at:at] = first


def understand(stmts, lang, notes, text=""):
    prog = Program(stmts, lang, notes, text)
    fields_ready(prog)
    Scopes(prog).run()
    give_braces_types(prog)
    ty = Types(prog)
    ty.run()
    return prog
