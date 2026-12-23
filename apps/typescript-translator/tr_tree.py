"""The tree every reader builds and every writer reads: one small node class and the types.

A program is a list of statement nodes. The readers (tr_python, tr_cfamily, tr_go) make the same nodes whatever
language they read, so a writer never needs to know where a program came from."""


class Cant(Exception):
    """This piece cannot be translated faithfully. The statement it is in is kept as a comment with this reason."""

    def __init__(self, why, line=0):
        super().__init__(why)
        self.why, self.line = why, line


def cant(e, line):
    """A call with too few values shows up as a missing place in its list of values."""
    return e if isinstance(e, Cant) else Cant("a call with too few values", line)


class N:
    """A node: a kind and its named parts. ``t`` is the type tr_types finds for an expression."""

    def __init__(self, kind, **parts):
        self.kind, self.t, self.line = kind, None, 0
        self.__dict__.update(parts)

    def copy(self):
        n = N(self.kind)
        for k, v in self.every():
            setattr(n, k, v)
        return n

    def every(self):
        return list(self.__dict__.items())

    def become(self, other):
        """Turn into ``other`` in place (whoever points at this node sees the change). ``other`` must not hold
        this node itself: wrap a copy() of it."""
        new = other.every()
        line = self.line
        self.__dict__.clear()
        for k, v in new:
            setattr(self, k, v)
        self.line = self.line or line

    def __repr__(self):
        return "(" + self.kind + " " + " ".join(k + "=" + repr(v) for k, v in self.every()
                                                 if k not in ("kind", "t", "line")) + ")"


def children(node):
    for k, v in node.every():
        if k != "owner_class":                  # points back up, from a method to its class
            yield from _nodes(v)


def _nodes(v):
    if isinstance(v, N):
        yield v
    elif isinstance(v, (list, tuple)):
        for x in v:
            yield from _nodes(x)


def walk(node):
    """The node and everything under it. Give it a node or a list."""
    for n in _nodes(node):
        yield n
        yield from walk(list(children(n)))


def clone(v):
    if isinstance(v, N):
        n = N(v.kind)
        for k, x in v.every():
            setattr(n, k, clone(x))
        return n
    if isinstance(v, list):
        return [clone(x) for x in v]
    if isinstance(v, tuple):
        return tuple(clone(x) for x in v)
    return v


# ---- making nodes ---------------------------------------------------------------------------------

def name(s):
    return N("name", id=s)


def num(text):
    return N("num", text=str(text))


def string(s):
    return N("str", value=s)


def lib(op, *args):
    """One of the shared operations (len, push, upper ...). Each writer knows how to spell each one."""
    n = N("lib", op=op, args=list(args))
    if op in ("sort", "sorted"):
        n.key, n.down = None, False
    return n


def binop(op, a, b):
    return N("bin", op=op, a=a, b=b)


def compare(op, a, b):
    return N("cmp", op=op, a=a, b=b)


def assign(target, value, decl=False, hint=None):
    return N("assign", target=target, value=value, decl=decl, hint=hint)


def from_end(node, n):
    """The place ``n`` before the end, as Python's [-n]. ``back`` says so: with fewer than n things, the size minus n is
    below zero and means something else."""
    out = binop("-", lib("len", clone(node)), num(n))
    out.back = n
    return out


def is_num(node, text=None):
    return node is not None and node.kind == "num" and (text is None or node.text == str(text))


def whole(node):
    """The value of a whole-number literal (-3, 10), or None."""
    if node is None:
        return None
    if node.kind == "neg":
        v = whole(node.a)
        return None if v is None else -v
    if node.kind == "num" and node.text.isdigit():
        return int(node.text)
    return None


def assigned(stmts):
    """Names given a value anywhere in these statements (loop variables too)."""
    out = set()
    for n in walk(stmts):
        if n.kind in ("assign", "aug") and n.target.kind == "name":
            out.add(n.target.id)
        elif n.kind == "multi":
            out.update(t.id for t in n.targets if t.kind == "name")
        elif n.kind in ("range", "each"):
            out.add(n.var)
        elif n.kind in ("enum", "items"):
            out.update((n.var, n.var2))
        elif n.kind == "try" and n.name:
            out.add(n.name)
    return out


CHANGES = frozenset({"push", "pop", "shift", "popat", "insert", "removeval", "sort", "reverse", "extend", "clear",
                     "delkey", "setadd", "setdel"})


def root(node):
    """The variable an expression such as a.b[i].c starts from, or ''."""
    while node.kind in ("attr", "index"):
        node = node.obj
    return node.id if node.kind == "name" else "self" if node.kind == "self" else ""


def changed(stmts):
    """Names whose contents are changed in place (x.append, x[i] = ..., x.y = ...)."""
    out = set()
    for n in walk(stmts):
        if n.kind in ("assign", "aug") and n.target.kind in ("index", "attr"):
            out.add(root(n.target))
        elif n.kind == "multi":
            out.update(root(t) for t in n.targets if t.kind != "name")
        elif n.kind == "lib" and n.op in CHANGES:
            out.add(root(n.args[0]))
        elif n.kind == "method":
            out.add(root(n.obj))
    out.discard("")
    return out


def names_in(node):
    return {n.id for n in walk(node) if n.kind == "name"}


def ends(body):
    """True when running these statements never falls off the end."""
    real = [s for s in body if s.kind != "comment"]
    if not real:
        return False
    s = real[-1]
    if s.kind in ("ret", "raise"):
        return True
    if s.kind == "if":
        return ends(s.body) and ends(s.orelse)
    if s.kind == "while" and s.test.kind == "bool" and s.test.value:
        return not has_break(s.body)
    if s.kind == "try":
        return ends(s.body) and ends(s.handler)
    return False


def has_break(body, kind="brk"):
    """A break (or continue: kind='cont') that belongs to the loop these statements are the body of."""
    for s in body:
        if s.kind == kind:
            return True
        if s.kind == "if" and (has_break(s.body, kind) or has_break(s.orelse, kind)):
            return True
        if s.kind == "try" and (has_break(s.body, kind) or has_break(s.handler, kind)):
            return True
    return False


# ---- types ----------------------------------------------------------------------------------------
# 'int' 'long' 'float' 'str' 'char' 'bool' 'null' 'void' 'any', ('list', T) ('set', T) ('dict', K, V)
# ('cls', NAME), or None: not known. 'num' is TypeScript's number: int or float, whichever the program shows.

def unify(a, b, bases=None):
    """The one type that fits both."""
    if a == b or b is None:
        return a
    if a is None:
        return b
    if "any" in (a, b):
        return "any"
    if a == "null" or b == "null":
        return b if a == "null" else a
    if a == "num" or b == "num":
        other = b if a == "num" else a
        return other if other in ("int", "long", "float") else "any"
    pair = {x for x in (a, b) if isinstance(x, str)}
    if len(pair) == 2:
        if pair <= {"int", "long", "float"}:
            return "float" if "float" in pair else "long"
        if pair == {"char", "str"}:
            return "str"
        return "any"
    if isinstance(a, tuple) and isinstance(b, tuple) and a[0] == b[0]:
        if a[0] == "cls":
            return _common(a, b, bases or {})
        return (a[0],) + tuple(unify(x, y, bases) for x, y in zip(a[1:], b[1:]))
    return "any"


def _common(a, b, bases):
    line, c = set(), a[1]
    while c:
        line.add(c)
        c = bases.get(c)
    c = b[1]
    while c:
        if c in line:
            return ("cls", c)
        c = bases.get(c)
    return "any"


def is_a(t, kind):
    return isinstance(t, tuple) and t[0] == kind


def is_text(t):
    return t in ("str", "char")


def is_number(t):
    return t in ("int", "long", "float", "num")


def is_whole(t):
    return t in ("int", "long")


def complete(t):
    """No unknown part left in the type."""
    if t is None or t in ("any", "null"):
        return False
    return all(complete(x) for x in t[1:]) if isinstance(t, tuple) and t[0] != "cls" else True


def zero(t):
    if t in ("int", "long"):
        return num(0)
    if t == "float":
        return num("0.0")
    if t == "bool":
        return N("bool", value=False)
    if t in ("str", "char"):
        return string("")
    return N("none")
