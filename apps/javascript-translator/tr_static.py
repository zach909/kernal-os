"""Writes Java, C++, C# and Go: the languages that need the type of everything said out loud."""

import re

from tr_shape import mentions
from tr_tree import (Cant, N, assigned, changed, children, clone, complete, ends, has_break, is_a, is_num, is_text, is_whole, walk, whole)
from tr_write import CLOSED, Writer

TEXT = re.compile(r'"(\\.|[^"\\])*"' + r"|'(\\.|[^'\\])*'")


class Typed(Writer):
    typed, integer32 = True, True
    params_know = False                 # does a default value for a parameter exist here?

    # -- types --
    def var_type(self, word):
        if self.f is not None and word in self.f.vars and word not in getattr(self.f, "free", ()):
            return self.f.vars[word]
        return self.p.vars.get(word)

    def sure(self, t, what, line=0):
        """The type written out, or a note and the language's 'anything'."""
        if complete(t):
            return self.type(t)
        if self.anything is None:
            raise Cant("nothing in the program shows the type of '" + what + "'", line)
        self.note(line, "nothing in the program shows the whole type of '" + what + "'; it is written as "
                  + self.type(t))
        return self.type(t)

    def co(self, n, t, boxed=False):
        """The expression, made to fit a variable of this type."""
        if isinstance(t, tuple) and t[0] != "cls":
            self.push_down(n, t)
        if n.kind == "none" and t in ("int", "long", "float", "bool") or n.kind == "none" and t == "str" and \
                self.lang in ("cpp", "go"):
            raise Cant("None (null) in a place that holds a " + {"str": "text", "bool": "true or false value"}.get(
                t, "number"), n.line)
        if t == "float" and is_whole(n.t):
            if n.kind == "num":
                return n.text + ".0"
            if n.kind == "neg" and n.a.kind == "num":
                return "-" + n.a.text + ".0"
            return self.widen(n, boxed)
        if is_whole(t) and n.t == "float":
            return self.ex(N("lib", op="trunc", args=[n], t="int", line=n.line))
        if t == "int" and n.t == "long":
            return self.narrow(n)
        return self.ex(n)

    def push_down(self, n, t):
        """[] takes its type from where it goes."""
        if n.kind in ("list", "dict", "set", "comp") and not complete(n.t) or n.kind == "list" and n.t != t:
            n.t = t
        if n.kind == "empty":
            n.type = n.t = t
        if n.kind == "cond":
            for x in (n.a, n.b):
                self.push_down(x, t)
        if n.kind == "lib" and n.op == "fill":
            n.t = t
            if isinstance(t[1], tuple):
                self.push_down(n.args[0], t[1])
        if n.kind == "list" and is_a(t, "list") and isinstance(t[1], tuple):
            for x in n.items:
                self.push_down(x, t[1])

    def widen(self, n, boxed):
        return self.ex(n)

    def narrow(self, n):
        return self.ex(n)

    def as_float(self, n):
        return self.co(n, "float", True)

    def called(self, n):
        f = self.p.funcs.get(n.name) if n.kind == "call" else None
        if n.kind == "new":
            f = self.p.method(n.type[1], "__init__")
        elif n.kind == "superinit":
            f = self.p.method(self.f.owner_class.base, "__init__")
        elif n.kind == "supercall":
            f = self.p.method(self.f.owner_class.base, n.name)
        elif n.kind == "method" and is_a(n.obj.t, "cls"):
            f = self.p.method(n.obj.t[1], n.name)
        if f is None:
            if n.args or n.kind == "method":
                raise Cant("this call: what it is called on is not known", n.line)
            return ""
        args = list(n.args)
        if not self.params_know:
            args += list(getattr(n, "missing", []))
        return ", ".join(self.passed(a, f.vars.get(q.name), q, f) for a, q in zip(args, f.params))

    def passed(self, a, t, _q, _f):
        return self.co(a, t)

    def x_name(self, n):
        return self.name(n.id), CLOSED

    def x_cond(self, n):
        return self.ex(n.test, 1) + " ? " + self.co_tight(n.a, n.t) + " : " + self.co_tight(n.b, n.t), 0

    def co_tight(self, n, t):
        text = self.co(n, t)
        return "(" + text + ")" if n.kind == "cond" else text

    # letters: s[i] == "a" is a comparison of two characters
    def letter(self, n):
        """This one-character text as the language's character, or None."""
        if n.kind == "str" and len(n.value) == 1 and " " <= n.value <= "~":
            return "'" + ("\\" + n.value if n.value in "'\\" else n.value) + "'"
        if n.kind == "index" and is_text(n.obj.t):
            self.index_note(n)
            return self.ex(n.obj, CLOSED) + self.spot(n.i)
        return None

    def spot(self, i):
        return "[" + self.position(i) + "]"

    def position(self, i):
        return self.co(i, "int")

    def x_cmp(self, n):
        if is_text(n.a.t) and is_text(n.b.t) and "index" in (n.a.kind, n.b.kind):
            a, b = self.letter(n.a), self.letter(n.b)
            if a and b:
                return a + " " + n.op + " " + b, 4
        return super().x_cmp(n)

    def op_ord(self, n):
        return None

    def divided(self, op, a, b, same):
        if op in ("//", "%") and not same:
            word = "floorDiv" if op == "//" else "floorMod"
            return self.helper(word) + "(" + self.ex(a) + ", " + self.ex(b) + ")", CLOSED
        return self.ex(a, 7) + (" / " if op in ("//", "quo") else " % ") + self.ex(b, 8), 7

    def divided_float(self, op, a, b):
        if op in ("//", "quo"):
            whole_ = N("bin", op="/", a=a, b=b, t="float")
            return self.x_lib(N("lib", op="floorf" if op == "//" else "trunc", args=[whole_], t="float"))
        return self.x_lib(N("lib", op="fmod", args=[a, b], t="float"))

    def x_bin(self, n):
        if n.t != "str" and (n.a.t in (None, "any") or n.b.t in (None, "any")):
            raise Cant("a sum with a value of unknown type (this language has to know it)", n.line)
        if n.op == "/" and is_whole(n.a.t) and is_whole(n.b.t):
            a = n.a.text + ".0" if n.a.kind == "num" else self.to_float(n.a)
            return a + " / " + self.ex(n.b, 8), 7
        return super().x_bin(n)

    def to_float(self, n):
        return "(double) " + self.ex(n, 8)

    def power(self, a, b):
        return self.x_lib(N("lib", op="powi" if is_whole(a.t) and is_whole(b.t) else "powf", args=[a, b], t="float"))

    def element(self, n):
        t = n.t[1] if isinstance(n.t, tuple) and len(n.t) > 1 else None
        return self.sure(t, "the things in this list", n.line)

    # -- statements --
    def s_decl(self, s):
        t = self.var_type(s.name)
        self.line(self.declared(t, s.name, self.ex(N("empty", type=t, t=t)) if complete(t) else None) + self.end)

    def declared(self, t, word, value):
        kind = self.sure(t, word)
        return kind + " " + self.name(word) + (" = " + value if value is not None else "")

    def s_assign(self, s):
        t = s.target
        kind = self.var_type(t.id) if t.kind == "name" else t.t
        if t.kind == "name" and self.f is None and t.id in self.p.globals:
            if t.id in self.outside:
                self.outside.discard(t.id)
                return
        elif getattr(s, "declare", False):
            if s.value.kind == "none" and not is_a(kind, "cls"):
                raise Cant("nothing (None, null) in a variable that later holds something else", s.line)
            return self.line(self.declared(kind, t.id, self.co(s.value, kind)) + self.end)
        self.store(t, self.co(s.value, kind, t.kind == "index"), s)

    def store(self, t, value, s):
        self.line(self.ex(t) + " = " + value + self.end)

    def value_of(self, s):
        """x += y written out: x + y"""
        return N("bin", op=s.op, a=s.target, b=s.value, t=s.target.t, line=s.line)

    def s_aug(self, s):
        t = s.target
        if t.t in (None, "any"):
            raise Cant("a sum with a value of unknown type (this language has to know it)", s.line)
        if t.kind == "index" and self.by_calls(t) or s.op in ("//", "%", "**") or s.op == "/" and is_whole(t.t):
            return self.store(t, self.co(self.value_of(s), t.t), s)
        if s.op == "/" or s.op in ("quo", "rem"):
            return self.line(self.ex(t) + " " + {"quo": "/", "rem": "%", "/": "/"}[s.op] + "= " + self.co(s.value, t.t)
                             + self.end)
        if is_num(s.value, 1) and s.op in ("+", "-") and not is_text(t.t):
            return self.line(self.ex(t) + s.op * 2 + self.end)
        self.line(self.ex(t) + " " + s.op + "= " + (self.co(s.value, t.t) if s.op in "+-*" else self.ex(s.value)) + self.end)

    def by_calls(self, t):
        return False

    def s_multi(self, s):
        held = []
        for v, t in zip(s.values, s.targets):
            word = self.spare("next")
            self.line(self.declared(t.t if t.t is not None else v.t, word, self.co(v, t.t)) + self.end)
            held.append(word)
        for word, t in zip(held, s.targets):
            self.store(t, word, s)

    def s_ret(self, s):
        if s.value is None:
            return self.line("return" + ((" " + self.ex(N("empty", type=self.f.ret, t=self.f.ret)))
                                         if self.f is not None and self.f.ret not in (None, "void") else "") + self.end)
        if self.f is None:
            raise Cant("return outside a function", s.line)
        self.line("return " + self.co(s.value, self.f.ret) + self.end)

    def hold(self, word, value, t="int"):
        self.line(self.declared(t, word, self.co(value, t)) + self.end)

    def s_range(self, s):
        start, sign, stop, step = self.range_parts(s)
        v = self.name(s.var)
        self.line("for (" + self.type("long" if self.var_type(s.var) == "long" else "int") + " " + v + " = " + start + "; " + v + " " + sign + " " + stop + "; " + self.stepped(v, step) + ") {")
        self.block(s.body)
        self.line("}")

    def s_expr(self, s):
        v = s.value
        if v.kind not in ("call", "method", "lib", "superinit", "supercall", "new"):
            raise Cant("a line that does nothing", s.line)
        self.line(self.ex(v) + self.end)

    # -- the program --
    def program(self):
        self.sizes()
        self.outside = set()
        shared = self.shared_vars()
        return self.whole(shared)

    def sizes(self):
        """The differences between languages that a person should know about, said once."""
        code = [self.p.top] + [f.body for f, _c in self.p.functions()]
        if self.source in ("python", "javascript", "typescript", "go") and self.integer32 and any(
                n.kind in ("bin", "aug") and n.op in ("*", "**", "<<") for n in walk(code)):
            self.note(0, "whole numbers hold at most about 2 billion here; use a long type where they grow past that")
        for n in walk(code):
            if n.kind == "num" and n.text.isdigit() and int(n.text) > 2147483647:
                n.t = "long"

    def shared_vars(self):
        """Variables of the whole program: (name, type, starting value). A plain value moves up to the declaration."""
        out, first = [], {}
        for s in self.p.top:
            if s.kind == "assign" and s.target.kind == "name":
                first.setdefault(s.target.id, s)
        for word in sorted(self.p.globals, key=lambda w: (first[w].line if w in first else 0, w)):
            t, s = self.p.vars.get(word), first.get(word)
            plain = s is not None and getattr(s, "declare", False) and all(
                n.kind in ("num", "str", "bool", "neg", "list", "dict", "set", "empty") for n in walk(s.value))
            value = s.value if plain else N("empty", type=t, t=t)
            if plain:
                self.outside.add(word)
            out.append((word, t, value))
        self.p.top[:] = [s for s in self.p.top if s.kind != "decl" or s.name not in self.p.globals]
        return out

    def alone(self, f):
        """A function outside every class."""
        self.f = f
        self.line(self.opening(f) + " {")
        self.body_of(f)
        self.finish(f)
        self.line("}")

    def opening(self, f):
        return "static " + self.ret_type(f) + " " + self.name(f.name) + "(" + self.params(f) + ")"

    def finish(self, f):
        """A function that can fall off its end gives back nothing in Python; here it has to give something."""
        if f.ret not in (None, "void") and not ends(f.body):
            self.deep += 1
            self.f = f
            self.line("return " + self.ex(N("empty", type=f.ret, t=f.ret)) + self.end)
            self.deep -= 1
            if self.source in ("python", "javascript"):
                self.note(f.line, "'" + f.name + "' can end without giving a value back; here it then gives "
                          "an empty one (0, \"\" or null)")

    def ret_type(self, f):
        if f.ret in (None, "void", "null"):
            return "void"
        return self.sure(f.ret, f.name, f.line)

    def code_only(self):
        return "\n".join(TEXT.sub('""', l.split(self.comment)[0] if l.lstrip().startswith(self.comment) else l)
                         for l in self.out)

    def print_note(self, s):
        for a in s.args:
            for x in a.parts if a.kind == "fmt" else [a]:
                if x.t == "float" and self.lang != "java" and self.source in ("python", "java"):
                    self.note(s.line, "a number such as 3.0 prints as 3 here", "print float")
                if x.t == "bool" and self.source in ("python", "csharp") and self.lang != "csharp":
                    self.note(s.line, "True and False print as true and false here", "print bool")


JAVA_WORDS = """abstract assert boolean break byte case catch char class const continue default do double else enum extends
final finally float for goto if implements import instanceof int interface long native new package private protected public
return short static strictfp super switch synchronized this throw throws transient try void volatile while true false null
_ var record yield String Integer Math List Map Set System Object Main main""".split()


class Java(Typed):
    lang, anything = "java", "Object"
    reserved = frozenset(JAVA_WORDS)
    ops = {
        "len": "@0.size()", "len:str": "@0.length()", "str": "String.valueOf($0)", "toint": "Integer.parseInt($0)",
        "tofloat": "8|(double) @0", "tofloat:str": "Double.parseDouble($0)", "abs": "Math.abs($0)",
        "min": "Math.min($0, $1)", "max": "Math.max($0, $1)", "minl": "Collections.min($0)", "maxl": "Collections.max($0)",
        "reversed": "~reversed($0)", "reversed:str": "new StringBuilder($0).reverse().toString()",
        "copy": "new ArrayList<>($0)", "copy:dict": "new LinkedHashMap<>($0)", "copy:set": "new LinkedHashSet<>($0)",
        "chr": "String.valueOf((char) ($0))", "round": "8|(int) Math.rint($0)", "floor": "8|(int) Math.floor($0)",
        "ceil": "8|(int) Math.ceil($0)", "floorf": "Math.floor($0)", "ceilf": "Math.ceil($0)",
        "roundhalfup": "8|(int) Math.round($0)", "trunc": "8|(int) @0", "sqrt": "Math.sqrt($0)",
        "powf": "Math.pow($0, $1)", "powi": "8|(int) Math.pow($0, $1)", "fmod": "7|@0 % @1", "pi": "Math.PI",
        "e": "Math.E", "input": "~readLine($0)", "pop": "@0.remove(@0.size() - 1)", "shift": "@0.remove(0)",
        "popat": "@0.remove($1)", "removeval": "@0.remove((Object) @1)", "reverse": "Collections.reverse($0)",
        "extend": "@0.addAll($1)", "clear": "@0.clear()", "upper": "@0.toUpperCase()", "lower": "@0.toLowerCase()",
        "strip": "@0.strip()", "words": "~words($0)",
        "split": "new ArrayList<>(Arrays.asList(@0.split(java.util.regex.Pattern.quote($1), -1)))",
        "join": "String.join($0, $1)", "replace": "@0.replace($1, $2)", "startswith": "@0.startsWith($1)",
        "endswith": "@0.endsWith($1)", "find": "@0.indexOf($1)", "indexof": "@0.indexOf($1)",
        "count": "Collections.frequency($0, $1)", "count:str": "8|(@0.length() - @0.replace($1, \"\").length()) / @1.length()",
        "isdigit": "@0.matches(\"[0-9]+\")", "isalpha": "@0.matches(\"\\\\p{L}+\")", "has": "@0.contains($1)",
        "has:dict": "@0.containsKey($1)", "delkey": "@0.remove($1)", "setadd": "@0.add($1)", "setdel": "@0.remove($1)",
        "repeat": "@0.repeat($1)", "get": "@0.get($1)", "keys": "new ArrayList<>(@0.keySet())",
        "values": "new ArrayList<>(@0.values())", "concat": "~joinLists($0, $1)"}
    helpers = {
        "reversed": """static <T> List<T> reversed(List<T> items) {
    List<T> out = new ArrayList<>(items);
    Collections.reverse(out);
    return out;
}""",
        "sorted": """static <T> List<T> sorted(Collection<T> items, Comparator<? super T> order) {
    List<T> out = new ArrayList<>(items);
    out.sort(order);
    return out;
}""",
        "joinLists": """static <T> List<T> joinLists(List<T> a, List<T> b) {
    List<T> out = new ArrayList<>(a);
    out.addAll(b);
    return out;
}""",
        "words": """static List<String> words(String text) {
    List<String> out = new ArrayList<>();
    for (String word : text.trim().split("\\\\s+")) {
        if (!word.isEmpty()) {
            out.add(word);
        }
    }
    return out;
}""",
        "readLine": """static final Scanner INPUT = new Scanner(System.in);

static String readLine(String prompt) {
    System.out.print(prompt);
    return INPUT.nextLine();
}"""}

    def type(self, t, boxed=False):
        if isinstance(t, tuple):
            if t[0] == "cls":
                return self.name(t[1])
            return {"list": "List", "dict": "Map", "set": "Set"}[t[0]] + "<" + ", ".join(
                self.type(x, True) for x in t[1:]) + ">"
        if boxed and t in ("int", "long", "float", "bool"):
            return {"int": "Integer", "long": "Long", "float": "Double", "bool": "Boolean"}[t]
        return {"int": "int", "long": "long", "float": "double", "str": "String", "bool": "boolean"}.get(t, "Object")

    def x_num(self, n):
        return n.text + ("L" if n.t == "long" else ""), CLOSED

    def widen(self, n, boxed):
        return "(double) " + self.ex(n, 8) if boxed else self.ex(n)

    def narrow(self, n):
        return "(int) " + self.ex(n, 8)

    def spot(self, i):
        return ".charAt(" + self.position(i) + ")"

    def boxed(self, n):
        """A number that comes out of a list or map is an object; == would compare the objects, not the numbers."""
        return n.kind == "index" and not is_text(n.obj.t) or n.kind == "lib" and n.op in (
            "getor", "get", "pop", "shift", "popat", "minl", "maxl")

    def compared(self, op, a, b, n):
        if op in ("==", "!=") and a.kind != "none" and b.kind != "none":
            if is_text(a.t) or is_text(b.t) or isinstance(a.t, tuple) and a.t[0] != "cls":
                return ("!" if op == "!=" else "") + self.ex(a, CLOSED) + ".equals(" + self.ex(b) + ")", \
                    8 if op == "!=" else CLOSED
            if self.boxed(a) and self.boxed(b) and a.t in ("int", "long", "float", "bool"):
                return "(" + self.type(a.t) + ") " + self.ex(a, 8) + " " + op + " " + self.ex(b, 6), 4
        elif is_text(a.t) and is_text(b.t) and op not in ("==", "!="):
            return self.ex(a, CLOSED) + ".compareTo(" + self.ex(b) + ") " + op + " 0", 4
        return super().compared(op, a, b, n)

    def divided(self, op, a, b, same):
        if op in ("//", "%") and not same:
            word = "Math.floorDiv(" if op == "//" else "Math.floorMod("
            return word + self.ex(a) + ", " + self.ex(b) + ")", CLOSED
        return super().divided(op, a, b, True)

    def joined(self, n):
        a, b = self.bare_text(n.a, n.b), self.bare_text(n.b, n.a)
        return self.ex(a, 6) + " + " + self.ex(b, 7), 6

    def bare_text(self, n, other):
        if n.kind == "lib" and n.op == "str" and is_text(other.t) and not (other.kind == "lib" and other.op == "str"):
            return n.args[0]
        return n

    def op_str(self, n):
        a = n.args[0]
        return self.ex(a, CLOSED) + ".toString()" if is_a(a.t, "cls") else "String.valueOf(" + self.ex(a) + ")", CLOSED

    def op_toint(self, n):
        """Java alone refuses a number with spaces around it."""
        return None if self.source == "java" else ("Integer.parseInt(" + self.ex(n.args[0], CLOSED) + ".trim())", CLOSED)

    def op_ord(self, n):
        c = self.letter(n.args[0]) or self.ex(n.args[0], CLOSED) + ".charAt(0)"
        return "(int) " + c, 8

    def op_isdigit(self, n):
        if n.args[0].kind == "index" or n.args[0].kind == "name" and False:
            return "Character.isDigit(" + self.letter(n.args[0]) + ")", CLOSED
        return None

    def op_suml(self, n):
        t = n.args[0].t[1] if is_a(n.args[0].t, "list") else "int"
        how = {"float": "mapToDouble(Double::doubleValue)", "long": "mapToLong(Long::longValue)"}.get(
            t, "mapToInt(Integer::intValue)")
        return self.ex(n.args[0], CLOSED) + ".stream()." + how + ".sum()", CLOSED

    def op_push(self, n):
        a = n.args[0]
        return self.ex(a, CLOSED) + ".add(" + self.co(n.args[1], a.t[1] if is_a(a.t, "list") else None, True) + ")", CLOSED

    def op_insert(self, n):
        a = n.args[0]
        return self.ex(a, CLOSED) + ".add(" + self.position(n.args[1]) + ", " + self.co(
            n.args[2], a.t[1] if is_a(a.t, "list") else None, True) + ")", CLOSED

    def op_getor(self, n):
        t = n.args[0].t[2] if is_a(n.args[0].t, "dict") else None
        return self.ex(n.args[0], CLOSED) + ".getOrDefault(" + self.ex(n.args[1]) + ", " + self.co(n.args[2], t, True) + \
            ")", CLOSED

    def op_fill(self, n):
        t = n.t[1] if is_a(n.t, "list") else None
        return "new ArrayList<>(Collections.nCopies(" + self.position(n.args[1]) + ", " + self.co(n.args[0], t, True) + \
            "))", CLOSED

    def order(self, n):
        if n.key is None:
            return "Comparator.reverseOrder()" if n.down else "Comparator.naturalOrder()"
        t = n.args[0].t[1] if isinstance(n.args[0].t, tuple) else None
        word = self.name(n.key.params[0])
        how = {"int": "comparingInt", "long": "comparingLong", "float": "comparingDouble"}.get(n.key.t, "comparing")
        kind = "(" + self.type(t, True) + " " + word + ")" if n.down else word
        return "Comparator." + how + "(" + kind + " -> " + self.ex(n.key.body) + ")" + (".reversed()" if n.down else "")

    def op_sort(self, n):
        return self.ex(n.args[0], CLOSED) + ".sort(" + self.order(n) + ")", CLOSED

    def op_sorted(self, n):
        return self.helper("sorted") + "(" + self.ex(n.args[0]) + ", " + self.order(n) + ")", CLOSED

    def x_fmt(self, n):
        out, parts = "", list(n.parts)
        if not parts:
            return '""', CLOSED
        if not is_text(parts[0].t) and not (len(parts) > 1 and is_text(parts[1].t)):
            out = '""'
        for p in parts:
            p = p.args[0] if p.kind == "lib" and p.op == "str" and out else p
            out += (" + " if out else "") + self.ex(p, 7)
        return out, 6 if len(parts) > 1 or out.startswith('""') else 6

    def x_fixed(self, n):
        value = self.co(n.a, "float", True)
        return 'String.format("%.' + str(n.digits) + 'f", ' + value + ")", CLOSED

    def x_list(self, n):
        t = n.t[1] if is_a(n.t, "list") else None
        if not n.items:
            return "new ArrayList<>()", CLOSED
        return "new ArrayList<>(List.of(" + ", ".join(self.co(x, t, True) for x in n.items) + "))", CLOSED

    def x_set(self, n):
        return "new LinkedHashSet<>(" + ("List.of(" + ", ".join(self.ex(x) for x in n.items) + ")" if n.items else "") \
            + ")", CLOSED

    def x_dict(self, n):
        if not n.pairs:
            return "new LinkedHashMap<>()", CLOSED
        self.helpers = dict(self.helpers, mapOf="""@SafeVarargs
static <K, V> Map<K, V> mapOf(Map.Entry<K, V>... entries) {
    Map<K, V> out = new LinkedHashMap<>();
    for (Map.Entry<K, V> entry : entries) {
        out.put(entry.getKey(), entry.getValue());
    }
    return out;
}""")
        return self.helper("mapOf") + "(" + ", ".join(
            "Map.entry(" + self.ex(k) + ", " + self.co(v, n.t[2], True) + ")" for k, v in n.pairs) + ")", CLOSED

    def x_index(self, n):
        self.index_note(n)
        if is_text(n.obj.t):
            return "String.valueOf(" + self.letter(n) + ")", CLOSED
        i = self.ex(n.i) if is_a(n.obj.t, "dict") else self.position(n.i)
        return self.ex(n.obj, CLOSED) + ".get(" + i + ")", CLOSED

    def by_calls(self, t):
        return True

    def store(self, t, value, s):
        if t.kind == "index":
            word = ".put(" if is_a(t.obj.t, "dict") else ".set("
            i = self.ex(t.i) if is_a(t.obj.t, "dict") else self.position(t.i)
            return self.line(self.ex(t.obj, CLOSED) + word + i + ", " + value + ");")
        super().store(t, value, s)

    def x_slice(self, n):
        lo = self.position(n.lo) if n.lo is not None else "0"
        if is_text(n.obj.t):
            return self.ex(n.obj, CLOSED) + ".substring(" + lo + (", " + self.position(n.hi) if n.hi is not None else "") + \
                ")", CLOSED
        o = self.ex(n.obj if n.hi is not None else self.steady(n.obj), CLOSED)
        return "new ArrayList<>(" + o + ".subList(" + lo + ", " + (self.position(n.hi) if n.hi is not None else
                                                                    o + ".size()") + "))", CLOSED

    def x_superinit(self, n):
        return "super(" + self.called(n) + ")", CLOSED

    def x_supercall(self, n):
        return "super." + self.method_name(n.name) + "(" + self.called(n) + ")", CLOSED

    def method_name(self, word):
        return "toString" if word == "__str__" else self.name(word)

    def s_print(self, s):
        self.print_note(s)
        word = "System.out.println(" if s.newline else "System.out.print("
        if not s.args:
            return self.line(word + ");")
        if len(s.args) == 1:
            return self.line(word + self.ex(s.args[0]) + ");")
        parts = []
        for i, a in enumerate(s.args):
            parts += ([N("str", value=" ", t="str")] if i else []) + (a.parts if a.kind == "fmt" else [a])
        self.line(word + self.ex(N("fmt", parts=merged(parts), t="str")) + ");")

    def s_raise(self, s):
        self.line("throw new RuntimeException(" + self.ex(s.value) + ");")

    def catch(self, s):
        word = self.spare("error")
        self.line("} catch (RuntimeException " + word + ") {")
        if s.name and mentions(s.handler, s.name):
            self.deep += 1
            self.line("String " + self.name(s.name) + " = " + word + ".getMessage();")
            self.deep -= 1
        self.block(s.handler)

    def s_each(self, s):
        t = s.iter.t
        v, body = self.name(s.var), s.body
        if is_text(t):
            ch = self.spare("ch")
            self.line("for (char " + ch + " : " + self.ex(s.iter, CLOSED) + ".toCharArray()) {")
            self.deep += 1
            self.line("String " + v + " = String.valueOf(" + ch + ");")
            self.deep -= 1
        else:
            kind = self.sure(self.var_type(s.var), s.var, s.line)
            self.line("for (" + kind + " " + v + " : " + self.ex(s.iter, CLOSED) + (".keySet()" if is_a(t, "dict") else "")
                      + ") {")
        self.block(body)
        self.line("}")

    def s_enum(self, s):
        i, v = self.name(s.var), self.name(s.var2)
        self.positive.add(s.var)
        it = s.iter
        if it.kind not in ("name", "attr"):
            word = self.spare("items")
            self.line(self.sure(it.t, "items", s.line) + " " + word + " = " + self.ex(it) + ";")
            it = N("name", id=word, t=it.t)
        size = self.ex(N("lib", op="len", args=[it], t="int"))
        self.line("for (int " + i + " = 0; " + i + " < " + size + "; " + i + "++) {")
        self.deep += 1
        self.line(self.sure(self.var_type(s.var2), s.var2, s.line) + " " + v + " = " +
                  self.ex(N("index", obj=it, i=N("name", id=s.var, t="int"), t=self.var_type(s.var2))) + ";")
        self.deep -= 1
        self.block(s.body)
        self.line("}")

    def s_items(self, s):
        entry, t = self.spare("entry"), s.iter.t
        if not is_a(t, "dict") or not complete(t):
            raise Cant("a loop over a dictionary whose types are not known", s.line)
        self.line("for (Map.Entry<" + self.type(t[1], True) + ", " + self.type(t[2], True) + "> " + entry + " : " +
                  self.ex(s.iter, CLOSED) + ".entrySet()) {")
        self.deep += 1
        for word, get, kind in ((s.var, "getKey", t[1]), (s.var2, "getValue", t[2])):
            if mentions(s.body, word):
                self.line(self.type(kind) + " " + self.name(word) + " = " + entry + "." + get + "();")
        self.deep -= 1
        self.block(s.body)
        self.line("}")

    def params(self, f):
        return ", ".join(self.sure(f.vars.get(q.name), q.name, f.line) + " " + self.name(q.name) for q in f.params)

    def whole(self, shared):
        self.deep = 1
        for word, t, value in shared:
            self.line("static " + self.declared(t, word, self.co(value, t)) + ";")
        for s in self.p.order:
            self.blank()
            self.apart(s, self.klass if s.kind == "class" else self.alone)
        self.f, self.positive = None, set()
        self.blank()
        self.line("public static void main(String[] args) {")
        self.block(self.p.top)
        self.line("}")
        for code in self.add_helpers():
            self.out += [""] + ["    " + l if l else "" for l in code.split("\n")]
        code = self.code_only()
        head = ["import java.util.*;", ""] if re.search(
            r"\b(List|ArrayList|Map|LinkedHashMap|Set|LinkedHashSet|Arrays|Collections|Comparator|Scanner)\b", code) else []
        self.out = head + ["public class Main {"] + self.out + ["}"]
        return self.text()

    def klass(self, c):
        self.line("static class " + self.name(c.name) + (" extends " + self.name(c.base) if c.base else "") + " {")
        self.deep += 1
        for word, t in c.types.items():
            self.line(self.sure(t, word, c.line) + " " + self.name(word) + ";")
        inherit(self.p, c)
        for m in c.methods:
            self.blank()
            if m.kind == "bad":
                self.s_bad(m)
                continue
            self.before(m)
            self.f = m
            if m.name == "__str__":
                self.line("@Override")
                self.line("public String toString() {")
            elif m.init:
                self.line(self.name(c.name) + "(" + self.params(m) + ") {")
            else:
                self.line(self.ret_type(m) + " " + self.name(m.name) + "(" + self.params(m) + ") {")
            self.body_of(m)
            if not m.init:
                self.finish(m)
            self.line("}")
        self.deep -= 1
        self.line("}")


CS_WORDS = """abstract as base bool break byte case catch char checked class const continue decimal default delegate do double
else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long
namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof
stackalloc static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using virtual void
volatile while var _ Console Math List Dictionary HashSet Program Main String""".split()


class CSharp(Java):
    lang, anything, params_know = "csharp", "dynamic", True
    reserved = frozenset(CS_WORDS)
    ops = {
        "len": "@0.Count", "len:str": "@0.Length", "str": "@0.ToString()", "toint": "int.Parse($0)",
        "tofloat": "8|(double) @0", "tofloat:str": "double.Parse($0)", "abs": "Math.Abs($0)", "min": "Math.Min($0, $1)",
        "max": "Math.Max($0, $1)", "minl": "@0.Min()", "maxl": "@0.Max()", "suml": "@0.Sum()",
        "reversed": "@0.AsEnumerable().Reverse().ToList()", "reversed:str": "new string(@0.Reverse().ToArray())",
        "copy": "@0.ToList()", "chr": "((char) ($0)).ToString()",
        "round": "8|(int) Math.Round($0)", "floor": "8|(int) Math.Floor($0)", "ceil": "8|(int) Math.Ceiling($0)",
        "floorf": "Math.Floor($0)", "ceilf": "Math.Ceiling($0)", "roundhalfup": "8|(int) Math.Floor(@0 + 0.5)",
        "trunc": "8|(int) @0", "sqrt": "Math.Sqrt($0)", "powf": "Math.Pow($0, $1)", "powi": "8|(int) Math.Pow($0, $1)",
        "fmod": "7|@0 % @1", "pi": "Math.PI", "e": "Math.E", "input": "~readLine($0)", "pop": "~pop($0, @0.Count - 1)",
        "shift": "~pop($0, 0)", "popat": "~pop($0, $1)", "removeval": "@0.Remove($1)", "reverse": "@0.Reverse()",
        "extend": "@0.AddRange($1)", "clear": "@0.Clear()", "upper": "@0.ToUpper()", "lower": "@0.ToLower()",
        "strip": "@0.Trim()", "words": "@0.Split((char[]) null, StringSplitOptions.RemoveEmptyEntries).ToList()",
        "split": "@0.Split($1).ToList()", "join": "string.Join($0, $1)", "replace": "@0.Replace($1, $2)",
        "startswith": "@0.StartsWith($1)", "endswith": "@0.EndsWith($1)", "find": "@0.IndexOf($1)",
        "indexof": "@0.IndexOf($1)", "count:str": "8|(@0.Split($1).Length - 1)",
        "isdigit": "8|(@0 != \"\" && @0.All(char.IsDigit))", "isalpha": "8|(@0 != \"\" && @0.All(char.IsLetter))",
        "has": "@0.Contains($1)", "has:dict": "@0.ContainsKey($1)", "delkey": "@0.Remove($1)", "setadd": "@0.Add($1)",
        "setdel": "@0.Remove($1)", "keys": "@0.Keys.ToList()", "values": "@0.Values.ToList()",
        "concat": "@0.Concat($1).ToList()", "repeat": "string.Concat(Enumerable.Repeat($0, $1))"}
    helpers = {
        "floorDiv": """static int floorDiv(int a, int b)
{
    return a / b - (a % b != 0 && (a < 0) != (b < 0) ? 1 : 0);
}""",
        "floorMod": """static int floorMod(int a, int b)
{
    return (a % b + b) % b;
}""",
        "pop": """static T pop<T>(List<T> items, int i)
{
    T value = items[i];
    items.RemoveAt(i);
    return value;
}""",
        "show": """static string show(object value)
{
    if (value is string || value is not System.Collections.IEnumerable items)
    {
        return System.Convert.ToString(value);
    }
    return "[" + string.Join(", ", items.Cast<object>().Select(show)) + "]";
}""",
        "readLine": """static string readLine(string prompt)
{
    Console.Write(prompt);
    return Console.ReadLine() ?? "";
}"""}

    def type(self, t, boxed=False):
        if isinstance(t, tuple):
            if t[0] == "cls":
                return self.name(t[1])
            return {"list": "List", "dict": "Dictionary", "set": "HashSet"}[t[0]] + "<" + ", ".join(
                self.type(x) for x in t[1:]) + ">"
        return {"int": "int", "long": "long", "float": "double", "str": "string", "bool": "bool"}.get(t, "dynamic")

    def boxed(self, n):
        return False

    def widen(self, n, boxed):
        return self.ex(n)

    def spot(self, i):
        return "[" + self.position(i) + "]"

    def compared(self, op, a, b, n):
        if is_text(a.t) and is_text(b.t) and op not in ("==", "!="):
            return "string.CompareOrdinal(" + self.ex(a) + ", " + self.ex(b) + ") " + op + " 0", 4
        return Writer.compared(self, op, a, b, n)

    def divided(self, op, a, b, same):
        return Typed.divided(self, op, a, b, same)

    def op_toint(self, n):
        return None

    def op_str(self, n):
        a = n.args[0]
        if isinstance(a.t, tuple) and a.t[0] != "cls":
            return self.helper("show") + "(" + self.ex(a) + ")", CLOSED
        if a.t == "bool":
            return "(" + self.ex(a, 1) + ' ? "true" : "false")', CLOSED
        return self.ex(a, CLOSED) + ".ToString()", CLOSED

    def op_ord(self, n):
        c = self.letter(n.args[0]) or self.ex(n.args[0], CLOSED) + "[0]"
        return "(int) " + c, 8

    def op_isdigit(self, n):
        if n.args[0].kind == "index":
            return "char.IsDigit(" + self.letter(n.args[0]) + ")", CLOSED
        return None

    def op_suml(self, n):
        return None

    def op_copy(self, n):
        t = n.args[0].t
        return None if is_a(t, "list") else ("new " + self.type(t) + "(" + self.ex(n.args[0]) + ")", CLOSED)

    def op_count(self, n):
        if is_text(n.args[0].t):
            return None
        return self.ex(n.args[0], CLOSED) + ".Count(x => x == " + self.ex(n.args[1], 6) + ")", CLOSED

    def op_push(self, n):
        a = n.args[0]
        return self.ex(a, CLOSED) + ".Add(" + self.co(n.args[1], a.t[1] if is_a(a.t, "list") else None) + ")", CLOSED

    def op_insert(self, n):
        return self.ex(n.args[0], CLOSED) + ".Insert(" + self.position(n.args[1]) + ", " + self.ex(n.args[2]) + ")", CLOSED

    def op_getor(self, n):
        t = n.args[0].t[2] if is_a(n.args[0].t, "dict") else None
        return self.ex(n.args[0], CLOSED) + ".GetValueOrDefault(" + self.ex(n.args[1]) + ", " + self.co(n.args[2], t) + \
            ")", CLOSED

    def op_fill(self, n):
        t = n.t[1] if is_a(n.t, "list") else None
        return "Enumerable.Repeat(" + self.co(n.args[0], t) + ", " + self.position(n.args[1]) + ").ToList()", CLOSED

    def op_sorted(self, n):
        t = n.key.t if n.key else n.args[0].t[1] if isinstance(n.args[0].t, tuple) else None
        word = self.name(n.key.params[0]) if n.key else "x"
        rule = ", StringComparer.Ordinal" if is_text(t) else ""
        return self.ex(n.args[0], CLOSED) + (".OrderByDescending(" if n.down else ".OrderBy(") + word + " => " + (
            self.ex(n.key.body) if n.key else "x") + rule + ").ToList()", CLOSED

    def op_sort(self, n):
        return self.ex(n.args[0], CLOSED) + " = " + self.op_sorted(n)[0], 0

    def s_expr(self, s):
        v = s.value
        if v.kind == "lib" and v.op == "sort" and n_param(self.f, v.args[0]):
            self.note(s.line, "this sorts a new list; the list that was passed in stays as it was", "sort copy")
        if v.kind == "lib" and v.op in ("pop", "shift", "popat"):
            at = {"pop": self.ex(v.args[0], CLOSED) + ".Count - 1", "shift": "0"}.get(v.op) or self.position(v.args[1])
            return self.line(self.ex(v.args[0], CLOSED) + ".RemoveAt(" + at + ");")
        super().s_expr(s)

    def x_fmt(self, n):
        out = []
        for p in n.parts:
            if p.kind == "str":
                out.append(self.quote(p.value)[1:-1].replace("{", "{{").replace("}", "}}"))
                continue
            spec = ""
            if p.kind == "fixed":
                p, spec = p.a, ":F" + str(p.digits)
            p = p.args[0] if p.kind == "lib" and p.op == "str" and p.args[0].t not in ("bool",) and not (
                isinstance(p.args[0].t, tuple) and p.args[0].t[0] != "cls") else p
            if isinstance(p.t, tuple) and p.t[0] != "cls" or p.t == "bool":
                p = N("lib", op="str", args=[p], t="str")
            text = self.ex(p, 1)
            if '"' in text or "\\" in text:
                return self.pieces(n)
            out.append("{" + text + spec + "}")
        return '$"' + "".join(out) + '"', CLOSED

    def pieces(self, n):
        out = [self.ex(p, 7) if is_text(p.t) else self.op_str(N("lib", op="str", args=[p]))[0] for p in n.parts]
        return " + ".join(out), 6

    def x_fixed(self, n):
        return self.ex(n.a, CLOSED if n.a.kind != "num" else 11) + '.ToString("F' + str(n.digits) + '")', CLOSED

    def bare_text(self, n, other):
        if n.kind == "lib" and n.op == "str" and is_text(other.t) and n.args[0].t in ("int", "long", "float") and not (
                other.kind == "lib" and other.op == "str"):
            return n.args[0]
        return n

    def x_list(self, n):
        t = n.t[1] if is_a(n.t, "list") else None
        self.element(n)
        return "new " + self.type(n.t) + (" { " + ", ".join(self.co(x, t) for x in n.items) + " }" if n.items else "()"), \
            CLOSED

    def x_set(self, n):
        self.element(n)
        return "new " + self.type(n.t) + (" { " + ", ".join(self.ex(x) for x in n.items) + " }" if n.items else "()"), CLOSED

    def x_dict(self, n):
        self.element(n)
        inside = ", ".join("[" + self.ex(k) + "] = " + self.co(v, n.t[2]) for k, v in n.pairs)
        return "new " + self.type(n.t) + (" { " + inside + " }" if inside else "()"), CLOSED

    def x_index(self, n):
        self.index_note(n)
        if is_text(n.obj.t):
            return self.letter(n) + ".ToString()", CLOSED
        i = self.ex(n.i) if is_a(n.obj.t, "dict") else self.position(n.i)
        return self.ex(n.obj, CLOSED) + "[" + i + "]", CLOSED

    def by_calls(self, t):
        return False

    def store(self, t, value, s):
        Typed.store(self, t, value, s)

    def x_slice(self, n):
        o = self.ex(n.obj if n.hi is not None else self.steady(n.obj), CLOSED)
        lo = self.position(n.lo) if n.lo is not None else "0"
        size = "Length" if is_text(n.obj.t) else "Count"
        hi = self.ex(n.hi, 6) if n.hi is not None else o + "." + size
        a, b = whole(n.lo) if n.lo is not None else 0, whole(n.hi) if n.hi is not None else None
        count = str(b - a) if a is not None and b is not None else hi if a == 0 else hi + " - " + (
            self.ex(n.lo, 7) if n.lo is not None else "0")
        if is_text(n.obj.t):
            return o + ".Substring(" + lo + (", " + count if n.hi is not None else "") + ")", CLOSED
        return o + ".GetRange(" + lo + ", " + count + ")", CLOSED

    def x_supercall(self, n):
        return "base." + self.method_name(n.name) + "(" + self.called(n) + ")", CLOSED

    def method_name(self, word):
        return "ToString" if word == "__str__" else self.name(word)

    def s_multi(self, s):
        self.line("(" + ", ".join(self.ex(t) for t in s.targets) + ") = (" + ", ".join(
            self.co(v, t.t) for v, t in zip(s.values, s.targets)) + ");")

    def s_print(self, s):
        self.print_note(s)
        word = "Console.WriteLine(" if s.newline else "Console.Write("
        if len(s.args) == 1:
            a = s.args[0]
            a = N("lib", op="str", args=[a], t="str") if isinstance(a.t, tuple) and a.t[0] != "cls" or a.t == "bool" else a
            return self.line(word + self.ex(a) + ");")
        if not s.args:
            return self.line(word + ");")
        parts = []
        for i, a in enumerate(s.args):
            parts += ([N("str", value=" ", t="str")] if i else []) + (a.parts if a.kind == "fmt" else [a])
        self.line(word + self.ex(N("fmt", parts=merged(parts), t="str")) + ");")

    def s_raise(self, s):
        self.line("throw new Exception(" + self.ex(s.value) + ");")

    def catch(self, s):
        used = s.name and mentions(s.handler, s.name)
        word = self.spare("error") if used else ""
        self.line("} catch (Exception" + (" " + word if used else "") + ") {")
        if used:
            self.deep += 1
            self.line("string " + self.name(s.name) + " = " + word + ".Message;")
            self.deep -= 1
        self.block(s.handler)

    def s_each(self, s):
        v, it = self.name(s.var), self.ex(s.iter, CLOSED)
        moved = s.var in assigned(s.body)
        word = self.spare(s.var + "_in") if moved else v
        if is_text(s.iter.t):
            ch = self.spare("ch")
            self.line("foreach (char " + ch + " in " + it + ") {")
            self.deep += 1
            self.line("string " + v + " = " + ch + ".ToString();")
            self.deep -= 1
        else:
            kind = self.sure(self.var_type(s.var), s.var, s.line)
            self.line("foreach (" + kind + " " + word + " in " + it + (".Keys" if is_a(s.iter.t, "dict") else "") + ") {")
            if moved:
                self.deep += 1
                self.line(kind + " " + v + " = " + word + ";")
                self.deep -= 1
        self.block(s.body)
        self.line("}")

    def s_items(self, s):
        self.line("foreach (var (" + self.name(s.var) + ", " + self.name(s.var2) + ") in " + self.ex(s.iter, CLOSED) + ") {")
        self.block(s.body)
        self.line("}")

    def params(self, f):
        out = []
        for q in f.params:
            t = f.vars.get(q.name)
            out.append(self.sure(t, q.name, f.line) + " " + self.name(q.name) +
                       (" = " + self.co(q.default, t) if q.default is not None else ""))
        return ", ".join(out)

    def whole(self, shared):
        self.deep = 1
        for word, t, value in shared:
            self.line("static " + self.declared(t, word, self.co(value, t)) + ";")
        for s in self.p.order:
            if s.kind == "func":
                self.blank()
                self.apart(s, self.alone)
        self.f, self.positive = None, set()
        self.blank()
        self.line("static void Main() {")
        self.block(self.p.top)
        self.line("}")
        inside, self.out, self.deep = self.out, [], 0
        # helpers can be needed by classes too, so everything sits in one Program class with the classes inside it
        self.deep = 1
        for s in self.p.order:
            if s.kind == "class":
                self.blank()
                self.apart(s, self.klass)
        classes = self.out + [""] if self.out else []
        for code in self.add_helpers():
            inside += [""] + ["    " + l if l else "" for l in code.split("\n")]
        self.out = ["using System;", "using System.Collections.Generic;", "using System.Linq;", "",
                    "class Program", "{"] + classes + inside + ["}"]
        return self.text()

    def klass(self, c):
        self.line("class " + self.name(c.name) + (" : " + self.name(c.base) if c.base else "") + " {")
        self.deep += 1
        for word, t in c.types.items():
            self.line("public " + self.sure(t, word, c.line) + " " + self.name(word) + ";")
        inherit(self.p, c)
        for m in c.methods:
            self.blank()
            if m.kind == "bad":
                self.s_bad(m)
                continue
            self.before(m)
            self.f, body = m, m.body
            if m.init:
                head = [s for s in body if s.kind == "expr" and s.value.kind == "superinit"]
                body = [s for s in body if s not in head]
                self.line("public " + self.name(c.name) + "(" + self.params(m) + ")" +
                          (" : base(" + self.called(head[0].value) + ")" if head else "") + " {")
            else:
                over = m.name == "__str__" or c.base and self.p.method(c.base, m.name)
                child = any(k.kind == "func" and k.name == m.name and self.below(o.name, c.name)
                            for o in self.p.classes.values() for k in o.methods)
                ret = "string" if m.name == "__str__" else self.ret_type(m)
                self.line("public " + ("override " if over else "virtual " if child else "") + ret + " " +
                          self.method_name(m.name) + "(" + self.params(m) + ") {")
            self.body_of(m, body)
            if not m.init:
                self.finish(m)
            self.line("}")
        self.deep -= 1
        self.line("}")

    def below(self, one, top):
        return one != top and top in [c.name for c in self.p.class_line(one)]


def n_param(f, node):
    return f is not None and node.kind == "name" and node.id in {q.name for q in f.params}


def flat(n):
    """"a" + b + "c" as its pieces."""
    if n.kind == "bin" and n.op == "+" and n.t == "str":
        return flat(n.a) + flat(n.b)
    return n.parts if n.kind == "fmt" else [n]


def merged(parts):
    """Neighbouring pieces of plain text as one."""
    out = []
    for p in parts:
        if p.kind == "str" and out and out[-1].kind == "str":
            out[-1] = N("str", value=out[-1].value + p.value, t="str")
        else:
            out.append(p)
    return out


def inherit(prog, c):
    """Java, C# and C++ do not pass on a parent's constructor: a child without one gets a copy that calls it."""
    if not c.base or any(m.kind == "func" and m.init for m in c.methods):
        return
    up = prog.method(c.base, "__init__")
    if up is None:
        return
    args = [N("name", id=q.name, t=up.vars.get(q.name)) for q in up.params]
    make = N("func", name="__init__", init=True, params=up.params, hint="void", shared=None, line=c.line, before=[],
             body=[N("expr", value=N("superinit", args=args))], vars=dict(up.vars), ret="void", owner_class=c,
             locals={q.name for q in up.params}, free=set(), sets=set())
    c.methods.insert(0, make)


CPP_WORDS = """alignas alignof and asm auto bool break case catch char class const constexpr continue decltype default delete
do double else enum explicit export extern false float for friend goto if inline int long mutable namespace new noexcept not
nullptr operator or private protected public register return short signed sizeof static struct switch template this throw
true try typedef typeid typename union unsigned using virtual void volatile while xor std main""".split()


class Cpp(Typed):
    lang, anything, params_know = "cpp", None, True
    reserved = frozenset(CPP_WORDS)
    ops = {
        "len": "8|(int) @0.size()", "toint": "std::stoi($0)", "tofloat": "8|(double) @0", "tofloat:str": "std::stod($0)",
        "abs": "std::abs($0)", "min": "std::min($0, $1)", "max": "std::max($0, $1)",
        "minl": "*std::min_element(@0.begin(), @0.end())", "maxl": "*std::max_element(@0.begin(), @0.end())",
        "reversed": "~reversed($0)", "copy": "$0", "chr": "std::string(1, (char) ($0))",
        "round": "8|(int) std::nearbyint($0)", "floor": "8|(int) std::floor($0)", "ceil": "8|(int) std::ceil($0)",
        "floorf": "std::floor($0)", "ceilf": "std::ceil($0)", "roundhalfup": "8|(int) std::floor(@0 + 0.5)",
        "trunc": "8|(int) @0", "sqrt": "std::sqrt($0)", "powf": "std::pow($0, $1)",
        "powi": "8|(int) std::round(std::pow($0, $1))", "fmod": "std::fmod($0, $1)", "pi": "std::acos(-1.0)",
        "e": "std::exp(1.0)", "input": "~readLine($0)", "pop": "~popAt($0, @0.size() - 1)", "shift": "~popAt($0, 0)",
        "popat": "~popAt($0, $1)", "insert": "@0.insert(@0.begin() + @1, $2)",
        "removeval": "@0.erase(std::find(@0.begin(), @0.end(), $1))", "reverse": "std::reverse(@0.begin(), @0.end())",
        "extend": "~extend($0, $1)", "clear": "@0.clear()", "upper": "~upper($0)", "lower": "~lower($0)",
        "strip": "~strip($0)", "words": "~words($0)", "split": "~split($0, $1)", "join": "~join($0, $1)",
        "replace": "~replaceAll($0, $1, $2)", "startswith": "4|@0.rfind($1, 0) == 0", "endswith": "~endsWith($0, $1)",
        "find": "8|(int) @0.find($1)", "indexof": "~indexOf($0, $1)", "count": "8|(int) std::count(@0.begin(), @0.end(), $1)",
        "count:str": "~countText($0, $1)", "isdigit": "~isDigits($0)", "isalpha": "~isLetters($0)",
        "has": "4|std::find(@0.begin(), @0.end(), $1) != @0.end()", "has:str": "4|@0.find($1) != std::string::npos",
        "has:dict": "4|@0.count($1) > 0", "has:set": "4|@0.count($1) > 0", "delkey": "@0.erase($1)",
        "setadd": "@0.insert($1)", "setdel": "@0.erase($1)", "repeat": "~repeat($0, $1)", "keys": "~keysOf($0)",
        "values": "~valuesOf($0)", "concat": "~joinLists($0, $1)"}
    helpers = {
        "floorDiv": """int floorDiv(int a, int b) {
    return a / b - (a % b != 0 && (a < 0) != (b < 0) ? 1 : 0);
}""",
        "floorMod": """int floorMod(int a, int b) {
    return (a % b + b) % b;
}""",
        "reversed": """template <class T>
T reversed(T items) {
    std::reverse(items.begin(), items.end());
    return items;
}""",
        "popAt": """template <class T>
T popAt(std::vector<T>& items, size_t i) {
    T value = items.at(i);
    items.erase(items.begin() + i);
    return value;
}""",
        "extend": """template <class T>
void extend(std::vector<T>& items, const std::vector<T>& more) {
    items.insert(items.end(), more.begin(), more.end());
}""",
        "joinLists": """template <class T>
std::vector<T> joinLists(std::vector<T> a, const std::vector<T>& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}""",
        "sorted": """template <class T, class Less>
std::vector<T> sorted(std::vector<T> items, Less less) {
    std::stable_sort(items.begin(), items.end(), less);
    return items;
}""",
        "upper": """std::string upper(std::string text) {
    for (char& c : text) c = (char) std::toupper((unsigned char) c);
    return text;
}""",
        "lower": """std::string lower(std::string text) {
    for (char& c : text) c = (char) std::tolower((unsigned char) c);
    return text;
}""",
        "strip": """std::string strip(const std::string& text) {
    size_t a = text.find_first_not_of(" \\t\\r\\n");
    if (a == std::string::npos) return "";
    return text.substr(a, text.find_last_not_of(" \\t\\r\\n") - a + 1);
}""",
        "words": """std::vector<std::string> words(const std::string& text) {
    std::istringstream in(text);
    std::vector<std::string> out;
    for (std::string word; in >> word;) out.push_back(word);
    return out;
}""",
        "split": """std::vector<std::string> split(const std::string& text, const std::string& mark) {
    std::vector<std::string> out;
    size_t from = 0, at;
    while ((at = text.find(mark, from)) != std::string::npos) {
        out.push_back(text.substr(from, at - from));
        from = at + mark.size();
    }
    out.push_back(text.substr(from));
    return out;
}""",
        "join": """std::string join(const std::string& mark, const std::vector<std::string>& items) {
    std::string out;
    for (size_t i = 0; i < items.size(); i++) out += (i ? mark : "") + items[i];
    return out;
}""",
        "replaceAll": """std::string replaceAll(std::string text, const std::string& from, const std::string& to) {
    for (size_t at = 0; (at = text.find(from, at)) != std::string::npos; at += to.size()) text.replace(at, from.size(), to);
    return text;
}""",
        "endsWith": """bool endsWith(const std::string& text, const std::string& end) {
    return text.size() >= end.size() && text.compare(text.size() - end.size(), end.size(), end) == 0;
}""",
        "indexOf": """template <class T>
int indexOf(const std::vector<T>& items, const T& value) {
    auto at = std::find(items.begin(), items.end(), value);
    return at == items.end() ? -1 : (int) (at - items.begin());
}""",
        "countText": """int countText(const std::string& text, const std::string& part) {
    int n = 0;
    for (size_t at = 0; (at = text.find(part, at)) != std::string::npos; at += part.size()) n++;
    return n;
}""",
        "isDigits": """bool isDigits(const std::string& text) {
    return !text.empty() && std::all_of(text.begin(), text.end(), [](unsigned char c) { return std::isdigit(c); });
}""",
        "isLetters": """bool isLetters(const std::string& text) {
    return !text.empty() && std::all_of(text.begin(), text.end(), [](unsigned char c) { return std::isalpha(c); });
}""",
        "repeat": """std::string repeat(const std::string& text, int times) {
    std::string out;
    for (int i = 0; i < times; i++) out += text;
    return out;
}""",
        "keysOf": """template <class K, class V>
std::vector<K> keysOf(const std::map<K, V>& items) {
    std::vector<K> out;
    for (const auto& item : items) out.push_back(item.first);
    return out;
}""",
        "valuesOf": """template <class K, class V>
std::vector<V> valuesOf(const std::map<K, V>& items) {
    std::vector<V> out;
    for (const auto& item : items) out.push_back(item.second);
    return out;
}""",
        "getOr": """template <class K, class V>
V getOr(const std::map<K, V>& items, const K& key, const V& other) {
    auto at = items.find(key);
    return at == items.end() ? other : at->second;
}""",
        "toInt": """int toInt(const std::string& text) {
    size_t used = 0;
    int value = std::stoi(text, &used);
    if (text.find_first_not_of(" \\t\\n", used) != std::string::npos) {
        throw std::invalid_argument("not a whole number: " + text);
    }
    return value;
}""",
        "toDouble": """double toDouble(const std::string& text) {
    size_t used = 0;
    double value = std::stod(text, &used);
    if (text.find_first_not_of(" \\t\\n", used) != std::string::npos) {
        throw std::invalid_argument("not a number: " + text);
    }
    return value;
}""",
        "toText": """template <class T>
std::string toText(const T& value) {
    std::ostringstream out;
    out.precision(15);
    out << value;
    return out.str();
}""",
        "show": """template <class T>
std::string show(const T& value) {
    std::ostringstream out;
    out.precision(15);
    out << std::boolalpha << value;
    return out.str();
}

template <class T>
std::string show(const std::vector<T>& items) {
    std::string out = "[";
    for (const T& item : items) {
        out += (out == "[" ? "" : ", ") + show(item);
    }
    return out + "]";
}""",
        "fixed": """std::string fixed(double value, int digits) {
    std::ostringstream out;
    out.setf(std::ios::fixed);
    out.precision(digits);
    out << value;
    return out.str();
}""",
        "readLine": """std::string readLine(const std::string& prompt) {
    std::cout << prompt;
    std::string line;
    std::getline(std::cin, line);
    return line;
}"""}
    HEADERS = (("algorithm", r"std::(min|max|sort|stable_sort|find|count|reverse|min_element|max_element|all_of)\b"),
               ("cctype", r"std::(toupper|tolower|isdigit|isalpha)\b"),
               ("cmath", r"std::(sqrt|pow|floor|ceil|round|fmod|acos|exp|nearbyint)\b"), ("cstdlib", r"std::abs\b"),
               ("iostream", r"std::(cout|cin|getline)\b"), ("map", r"std::map\b"),
               ("memory", r"std::(shared_ptr|make_shared|enable_shared_from_this)\b"), ("numeric", r"std::accumulate\b"),
               ("set", r"std::set\b"),
               ("sstream", r"std::(o|i)stringstream\b"), ("stdexcept", r"std::(runtime_error|exception|invalid_argument)\b"),
               ("string", r"std::(string|stoi|stod)\b"), ("vector", r"std::vector\b"))

    def type(self, t):
        if isinstance(t, tuple):
            if t[0] == "cls":
                return "std::shared_ptr<" + self.name(t[1]) + ">"
            return "std::" + {"list": "vector", "dict": "map", "set": "set"}[t[0]] + "<" + ", ".join(
                self.type(x) for x in t[1:]) + ">"
        if t not in ("int", "long", "float", "str", "bool"):
            raise Cant("a value that can be of several types (C++ needs one)")
        return {"int": "int", "long": "long long", "float": "double", "str": "std::string", "bool": "bool"}[t]

    def x_none(self, n):
        return "nullptr", CLOSED

    def ex(self, n, need=0):
        text = super().ex(n, need)
        return "std::string(" + text + ")" if n.kind == "str" and need == CLOSED else text

    def declared(self, t, word, value):
        """std::vector<int> v = {1, 2}; without saying the type twice."""
        kind = self.sure(t, word)
        if value is not None and isinstance(t, tuple) and t[0] != "cls":
            if value == kind + "{}":
                return kind + " " + self.name(word)
            if value.startswith(kind + "{"):
                return kind + " " + self.name(word) + " = " + value[len(kind):]
            if value.startswith(kind + "("):
                return kind + " " + self.name(word) + value[len(kind):]
        return super().declared(t, word, value)

    def x_num(self, n):
        return n.text + ("LL" if n.t == "long" else ""), CLOSED

    def quote(self, s):
        if any(ord(ch) > 126 for ch in s):
            self.note(0, "letters outside plain English take several places in C++ text: lengths and positions differ")
        return super().quote(s)

    def hexa(self, code):
        return format(code, "04x")

    def compared(self, op, a, b, n):
        if a.kind == "str" and b.kind == "str":
            return "std::string(" + self.ex(a) + ") " + op + " " + self.ex(b, 6), 4
        return super().compared(op, a, b, n)

    def joined(self, n):
        left = self.ex(n.a, 6)
        if n.a.kind == "str":
            left = "std::string(" + left + ")"
        return left + " + " + self.ex(n.b, 7), 6

    def op_str(self, n):
        a = n.args[0]
        if is_a(a.t, "cls"):
            return self.ex(a, CLOSED) + "->toString()", CLOSED
        if a.t in ("int", "long"):
            return "std::to_string(" + self.ex(a) + ")", CLOSED
        if a.t == "bool":
            return "std::string(" + self.ex(a, 1) + ' ? "true" : "false")', CLOSED
        inner = a.t
        while is_a(inner, "list"):
            inner = inner[1]
        if isinstance(inner, tuple):
            raise Cant("a dictionary, a set or a list of objects as text", n.line)
        return self.helper("show" if isinstance(a.t, tuple) else "toText") + "(" + self.ex(a) + ")", CLOSED

    def op_toint(self, n):
        """std::stoi("12x") is 12; in the other languages that is an error."""
        return None if self.source == "cpp" else (self.helper("toInt") + "(" + self.ex(n.args[0]) + ")", CLOSED)

    def op_tofloat(self, n):
        return (self.helper("toDouble") + "(" + self.ex(n.args[0]) + ")", CLOSED) if is_text(n.args[0].t) and \
            self.source != "cpp" else None

    def op_ord(self, n):
        c = self.letter(n.args[0]) or self.ex(n.args[0], CLOSED) + "[0]"
        return "(int) " + c, 8

    def op_min(self, n):
        t = n.t
        if n.args[0].t != n.args[1].t or not all(a.kind in ("name", "num", "index", "attr") for a in n.args):
            return "std::" + n.op + "<" + self.type(t) + ">(" + ", ".join(self.co(a, t) for a in n.args) + ")", CLOSED
        return None

    op_max = op_min

    def op_suml(self, n):
        t = n.args[0].t[1] if is_a(n.args[0].t, "list") else "int"
        o = self.ex(self.steady(n.args[0]), CLOSED)
        return "std::accumulate(" + o + ".begin(), " + o + ".end(), " + {"float": "0.0", "long": "0LL"}.get(t, "0") + ")", \
            CLOSED

    def op_push(self, n):
        a = n.args[0]
        return self.ex(a, CLOSED) + ".push_back(" + self.co(n.args[1], a.t[1] if is_a(a.t, "list") else None) + ")", CLOSED

    def op_reversed(self, n):
        return None

    def op_indexof(self, n):
        t = n.args[0].t[1] if is_a(n.args[0].t, "list") else None
        return self.helper("indexOf") + "<" + self.sure(t, "the list") + ">(" + self.ex(n.args[0]) + ", " + \
            self.co(n.args[1], t) + ")", CLOSED

    def op_get(self, n):
        raise Cant("reading a dictionary key that may be missing without saying what to use instead", n.line)

    def op_getor(self, n):
        t = n.args[0].t
        if not complete(t):
            raise Cant("a dictionary whose types are not known", n.line)
        return self.helper("getOr") + "<" + self.type(t[1]) + ", " + self.type(t[2]) + ">(" + self.ex(n.args[0]) + ", " + \
            self.ex(n.args[1]) + ", " + self.co(n.args[2], t[2]) + ")", CLOSED

    def op_fill(self, n):
        return self.sure(n.t, "this list", n.line) + "(" + self.ex(n.args[1]) + ", " + self.co(n.args[0], n.t[1]) + ")", CLOSED

    def order(self, n):
        t = n.args[0].t[1] if isinstance(n.args[0].t, tuple) else None
        kind = self.sure(t, "the list")
        kind = "const " + kind + "&"

        def side(word):
            if n.key is None:
                return word
            keep, self.names = self.names, dict(self.names, **{n.key.params[0]: word})
            out = self.ex(n.key.body, 6)
            self.names = keep
            return out
        return "[](" + kind + " a, " + kind + " b) { return " + side("b" if n.down else "a") + " < " + \
            side("a" if n.down else "b") + "; }"

    def op_sort(self, n):
        o = self.ex(n.args[0], CLOSED)
        if n.key is None and not n.down:
            return "std::sort(" + o + ".begin(), " + o + ".end())", CLOSED
        return "std::stable_sort(" + o + ".begin(), " + o + ".end(), " + self.order(n) + ")", CLOSED

    def op_sorted(self, n):
        if is_a(n.args[0].t, "set"):
            raise Cant("a sorted list of a set", n.line)
        return self.helper("sorted") + "(" + self.ex(n.args[0]) + ", " + self.order(n) + ")", CLOSED

    def x_fmt(self, n):
        out = []
        for p in n.parts:
            text = self.ex(p if is_text(p.t) else N("lib", op="str", args=[p], t="str"), 7)
            if p.kind == "str" and len(out) < 2 and not any(o.startswith("std::") for o in out[:1]) and (
                    not out or n.parts[0].kind == "str"):
                text = "std::string(" + text + ")" if not out else text
            out.append(text)
        return " + ".join(out) or '""', 6

    def x_fixed(self, n):
        return self.helper("fixed") + "(" + self.ex(n.a) + ", " + str(n.digits) + ")", CLOSED

    def x_list(self, n):
        t = n.t[1] if is_a(n.t, "list") else None
        self.element(n)
        return self.type(n.t) + "{" + ", ".join(self.co(x, t) for x in n.items) + "}", CLOSED

    def x_set(self, n):
        self.element(n)
        return self.type(n.t) + "{" + ", ".join(self.ex(x) for x in n.items) + "}", CLOSED

    def x_dict(self, n):
        self.element(n)
        return self.type(n.t) + "{" + ", ".join("{" + self.ex(k) + ", " + self.co(v, n.t[2]) + "}" for k, v in n.pairs) + \
            "}", CLOSED

    def x_attr(self, n):
        return self.owner(n.obj) + "->" + self.name(n.name), CLOSED

    def owner(self, obj):
        return "this" if obj.kind == "self" else self.ex(obj, CLOSED)

    def x_method(self, n):
        return self.owner(n.obj) + "->" + self.method_name(n.name) + "(" + self.called(n) + ")", CLOSED

    def x_new(self, n):
        return "std::make_shared<" + self.name(n.type[1]) + ">(" + self.called(n) + ")", CLOSED

    def x_supercall(self, n):
        return self.name(self.f.owner_class.base) + "::" + self.method_name(n.name) + "(" + self.called(n) + ")", CLOSED

    def x_self(self, n):
        """The object itself as a value: every object is held by a shared_ptr, so it has to be one too."""
        if self.f.init:
            raise Cant("the object handing itself out while it is still being made", n.line)
        c = self.f.owner_class
        return "shared_from_this()" if not c.base else \
            "std::static_pointer_cast<" + self.name(c.name) + ">(shared_from_this())", CLOSED

    def method_name(self, word):
        return "toString" if word == "__str__" else self.name(word)

    def x_index(self, n):
        self.index_note(n)
        if is_text(n.obj.t):
            return "std::string(1, " + self.letter(n) + ")", CLOSED
        if is_a(n.obj.t, "dict"):
            return self.ex(n.obj, CLOSED) + ".at(" + self.ex(n.i) + ")", CLOSED
        return self.ex(n.obj, CLOSED) + "[" + self.ex(n.i) + "]", CLOSED

    def store(self, t, value, s):
        if t.kind == "index" and is_a(t.obj.t, "dict"):
            return self.line(self.ex(t.obj, CLOSED) + "[" + self.ex(t.i) + "] = " + value + ";")
        super().store(t, value, s)

    def s_assign(self, s):
        if isinstance(s.value.t, tuple) and s.value.t[0] != "cls" and s.value.kind in ("name", "attr", "index") and \
                self.source != "cpp":
            self.note(s.line, "C++ copies a list here; in the original both names are the same list", "copies")
        super().s_assign(s)

    def x_slice(self, n):
        o = self.ex(n.obj if is_text(n.obj.t) else self.steady(n.obj), CLOSED)
        lo = self.ex(n.lo, 6) if n.lo is not None else "0"
        if is_text(n.obj.t):
            a, b = whole(n.lo) if n.lo is not None else 0, whole(n.hi) if n.hi is not None else None
            if n.hi is None:
                return o + ".substr(" + lo + ")", CLOSED
            count = str(b - a) if a is not None and b is not None else self.ex(n.hi, 6) + (
                "" if a == 0 else " - " + self.ex(n.lo, 7))
            return o + ".substr(" + lo + ", " + count + ")", CLOSED
        end = o + ".begin() + " + self.ex(n.hi, 7) if n.hi is not None else o + ".end()"
        return self.type(n.t) + "(" + o + ".begin()" + ("" if lo == "0" else " + " + self.ex(n.lo, 7)) + ", " + end + ")", CLOSED

    def x_superinit(self, n):
        raise Cant("the parent's constructor called late", n.line)

    def s_print(self, s):
        self.print_note(s)
        out = ["std::cout"]
        for i, a in enumerate(s.args):
            if i:
                out.append('" "')
            for p in flat(a):
                p = p.args[0] if p.kind == "lib" and p.op == "str" and p.args[0].t in ("int", "long") else p
                if p.t in ("int", "long") or is_text(p.t):
                    out.append(self.ex(p, 6))
                elif p.t == "bool":
                    out.append("(" + self.ex(p, 1) + ' ? "true" : "false")')
                else:
                    if p.t is None:
                        raise Cant("printing something whose type is not known", s.line)
                    out.append(self.op_str(N("lib", op="str", args=[p], line=s.line))[0])
        if s.newline:
            out.append('"\\n"')
        text = " << ".join(out).replace('" << "', "") if len(out) > 1 else ""
        if text:
            self.line(text + ";")

    def s_raise(self, s):
        self.line("throw std::runtime_error(" + self.ex(s.value) + ");")

    def s_try(self, s):
        after = s.final
        if after:                          # C++ has no finally: the same lines go below, if nothing can skip them
            if not s.caught or any(n.kind in ("ret", "brk", "cont", "raise") for n in walk([s.body, s.handler])
                                   if n.kind != "raise" or any(n is x for x in walk(s.handler))):
                raise Cant("finally around code that leaves early (C++ has no finally)", s.line)
            s.final = []
        super().s_try(s)
        self.stmts(after)
        s.final = after

    def catch(self, s):
        word = self.spare("error")
        used = s.name and mentions(s.handler, s.name)
        self.line("} catch (const std::exception&" + (" " + word if used else "") + ") {")
        if used:
            self.deep += 1
            self.line("std::string " + self.name(s.name) + " = " + word + ".what();")
            self.deep -= 1
        self.block(s.handler)

    def s_each(self, s):
        t, v, it = s.iter.t, self.name(s.var), self.ex(s.iter, CLOSED)
        if is_text(t):
            ch = self.spare("ch")
            self.line("for (char " + ch + " : " + it + ") {")
            self.deep += 1
            self.line("std::string " + v + "(1, " + ch + ");")
            self.deep -= 1
        elif is_a(t, "dict"):
            self.map_note(s)
            item = self.spare("item")
            self.line("for (const auto& " + item + " : " + it + ") {")
            self.deep += 1
            self.line(self.type(self.var_type(s.var)) + " " + v + " = " + item + ".first;")
            self.deep -= 1
        else:
            kind = self.sure(self.var_type(s.var), s.var, s.line)
            small = self.var_type(s.var) in ("int", "long", "float", "bool")
            moved = s.var in assigned(s.body) | changed(s.body) - self.objects(s)
            self.line("for (" + (kind + " " if small or s.var in assigned(s.body) else kind + "& " if moved else
                                 "const " + kind + "& ") + v + " : " + it + ") {")
        self.block(s.body)
        self.line("}")

    def objects(self, s):
        return {s.var} if is_a(self.var_type(s.var), "cls") else set()

    def map_note(self, s):
        if self.source != "cpp":
            self.note(s.line, "C++ goes through a map (and a set) in order of its keys, not in the order they were added",
                      "map order")

    def s_enum(self, s):
        Java.s_enum(self, s)

    def s_items(self, s):
        self.map_note(s)
        self.line("for (const auto& [" + self.name(s.var) + ", " + self.name(s.var2) + "] : " + self.ex(s.iter, CLOSED) + ") {")
        self.block(s.body)
        self.line("}")

    def passed(self, a, t, q, f):
        """A list the function may change has to be a variable: a new one is given a name first."""
        if isinstance(t, tuple) and t[0] != "cls" and a.kind not in ("name", "attr", "index") and q.name in self.moved(f):
            word = self.spare("given")
            self.line(self.declared(t, word, self.co(a, t)) + ";")
            return word
        return self.co(a, t)

    def moved(self, f):
        return assigned(f.body) | changed(f.body) | self.handed_on(f)

    def params(self, f, defaults=True):
        out, moved = [], self.moved(f)
        for q in f.params:
            t = f.vars.get(q.name)
            kind = self.sure(t, q.name, f.line)
            if isinstance(t, tuple) and t[0] != "cls":
                kind = kind + "&" if q.name in moved else "const " + kind + "&"
            elif is_text(t) and q.name not in assigned(f.body):
                kind = "const " + kind + "&"
            out.append(kind + " " + self.name(q.name) + (
                " = " + self.co(q.default, t) if defaults and q.default is not None else ""))
        return ", ".join(out)

    def handed_on(self, f):
        """Parameters passed to another function that may change them."""
        out = set()
        for n in walk(f.body):
            if n.kind in ("call", "method", "new"):
                out |= {a.id for a in n.args if a.kind == "name"}
        return {w for w in out if isinstance(f.vars.get(w), tuple)} if self.any_change() else set()

    def any_change(self):
        if not hasattr(self, "_moves"):
            self._moves = any(changed(f.body) & {q.name for q in f.params} for f, _c in self.p.functions())
        return self._moves

    def opening(self, f):
        return self.head(f, f.name not in self.early)

    def head(self, f, defaults=True):
        return self.ret_type(f) + " " + self.name(f.name) + "(" + self.params(f, defaults) + ")"

    def whole(self, shared):
        funcs = [s for s in self.p.order if s.kind == "func"]
        classes = [s for s in self.p.order if s.kind == "class"]
        early = self.called_early(funcs, classes)
        if len(classes) > 1:
            for c in classes:
                self.line("struct " + self.name(c.name) + ";")
        for f in funcs:
            if f.name in early:
                self.line(self.head(f) + ";")
        self.blank()
        for word, t, value in shared:
            self.line(self.declared(t, word, self.co(value, t)) + ";")
        self.late = []                     # methods that need a class written further down
        for i, c in enumerate(classes):
            self.blank()
            self.below = {k.name for k in classes[i + 1:]}
            self.apart(c, self.klass)
        for m, head, body in self.late:
            self.blank()
            self.method_body(m, head, body)
        for s in funcs:
            self.blank()
            self.early = early
            self.apart(s, self.alone)
        self.f, self.positive = None, set()
        self.blank()
        self.line("int main() {")
        self.block(self.p.top)
        self.line("}")
        helpers = []
        for code in reversed(self.add_helpers()):
            helpers += code.split("\n") + [""]
        self.out = helpers + self.out
        code = self.code_only()
        heads = ["#include <" + h + ">" for h, seen in self.HEADERS if re.search(seen, code)]
        self.out = heads + [""] + self.out
        return self.text()

    def called_early(self, funcs, classes):
        """Functions used above the place they are written: C++ wants to hear about them first."""
        out, seen = set(), set()
        for s in classes + funcs:
            if s.kind == "func":
                seen.add(s.name)
            for n in walk(s.methods if s.kind == "class" else s.body):
                if n.kind == "call" and n.name in self.p.funcs and n.name not in seen:
                    out.add(n.name)
        return out

    def hands_out(self, c):
        """Does this class, or one made from it, use the object itself as a value?"""
        for o in self.p.classes.values():
            if c in self.p.class_line(o.name):
                for n in walk([m.body for m in o.methods if m.kind == "func"]):
                    if any(x.kind == "self" for x in children(n)) and not (
                            n.kind in ("attr", "method") and n.obj.kind == "self" and
                            not any(x.kind == "self" for x in children(n) if x is not n.obj)):
                        return True
        return False

    def method_body(self, m, head, body):
        self.f = m
        self.line(head + " {")
        self.body_of(m, body)
        if not m.init:
            self.finish(m)
        self.line("}")

    def klass(self, c):
        own = "std::enable_shared_from_this<" + self.name(c.name) + ">" if self.hands_out(c) else ""
        base = self.name(c.base) if c.base else own
        self.line("struct " + self.name(c.name) + (" : " + base if base else "") + " {")
        self.deep += 1
        for word, t in c.types.items():
            self.line(self.sure(t, word, c.line) + " " + self.name(word) + ("{}" if isinstance(t, str) else "") + ";")
        inherit(self.p, c)
        for m in c.methods:
            self.blank()
            if m.kind == "bad":
                self.s_bad(m)
                continue
            self.before(m)
            self.f, body = m, m.body
            if m.init:
                head = [s for s in body if s.kind == "expr" and s.value.kind == "superinit"]
                body = [s for s in body if s not in head]
                front, word, back = "", self.name(c.name), ""
                up = " : " + self.name(c.base) + "(" + self.called(head[0].value) + ")" if head else ""
            else:
                over = c.base and self.p.method(c.base, m.name)
                child = any(k.kind == "func" and k.name == m.name and CSharp.below(self, o.name, c.name)
                            for o in self.p.classes.values() for k in o.methods)
                ret = "std::string" if m.name == "__str__" else self.ret_type(m)
                front, word, up = "virtual " if child and not over else "", ret + " " + self.method_name(m.name), ""
                back = " override" if over else ""
            if any(is_a(n.t, "cls") and n.t[1] in self.below for n in walk(m.body)):
                self.line(front + word + "(" + self.params(m) + ")" + back + ";")
                at = word.rfind(" ") + 1
                self.late.append((m, word[:at] + self.name(c.name) + "::" + word[at:] + "(" + self.params(m, False) + ")"
                                  + up, body))
            else:
                self.method_body(m, front + word + "(" + self.params(m) + ")" + back + up, body)
        if any(o.base == c.name for o in self.p.classes.values()) and not c.base:
            self.blank()
            self.line("virtual ~" + self.name(c.name) + "() = default;")
        self.deep -= 1
        self.line("};")


GO_WORDS = """break case chan const continue default defer else fallthrough for func go goto if import interface map package
range return select struct switch type var len cap make new append copy delete panic recover print println string int bool
error nil true false iota min max clear any rune byte float64 fmt math strings strconv sort bufio os slices maps
reflect unicode errors main init""".split()


class Go(Typed):
    lang, anything, integer32, end = "go", "any", False, ""
    reserved, tab = frozenset(GO_WORDS), "\t"
    ops = {
        "len": "len($0)", "str": "fmt.Sprint($0)", "str:int": "strconv.Itoa($0)", "toint": "~toInt($0)",
        "tofloat": "float64($0)", "tofloat:str": "~toFloat($0)", "abs": "~absInt($0)", "abs:float": "math.Abs($0)",
        "minl": "slices.Min($0)", "maxl": "slices.Max($0)", "suml": "~sum($0)", "reversed": "~reversed($0)",
        "reversed:str": "~reversedText($0)", "copy": "slices.Clone($0)", "copy:dict": "maps.Clone($0)",
        "copy:set": "maps.Clone($0)", "chr": "string(rune($0))", "round": "int(math.RoundToEven($0))",
        "floor": "int(math.Floor($0))", "ceil": "int(math.Ceil($0))", "floorf": "math.Floor($0)", "ceilf": "math.Ceil($0)",
        "roundhalfup": "int(math.Floor(@0 + 0.5))", "trunc": "int($0)", "pi": "math.Pi", "e": "math.E",
        "input": "~readLine($0)", "pop": "~popAt(&@0, len($0)-1)", "shift": "~popAt(&@0, 0)", "popat": "~popAt(&@0, $1)",
        "reverse": "slices.Reverse($0)", "upper": "strings.ToUpper($0)", "lower": "strings.ToLower($0)",
        "strip": "strings.TrimSpace($0)", "words": "strings.Fields($0)", "split": "strings.Split($0, $1)",
        "join": "strings.Join($1, $0)", "replace": "strings.ReplaceAll($0, $1, $2)",
        "startswith": "strings.HasPrefix($0, $1)", "endswith": "strings.HasSuffix($0, $1)",
        "find": "strings.Index($0, $1)", "indexof": "slices.Index($0, $1)", "count": "~countOf($0, $1)",
        "count:str": "strings.Count($0, $1)", "isdigit": "~isDigits($0)", "isalpha": "~isLetters($0)",
        "has": "slices.Contains($0, $1)", "has:str": "strings.Contains($0, $1)", "has:dict": "~hasKey($0, $1)",
        "has:set": "@0[$1]", "delkey": "delete($0, $1)", "setdel": "delete($0, $1)", "clear:dict": "clear($0)",
        "clear:set": "clear($0)", "repeat": "strings.Repeat($0, $1)", "keys": "~keysOf($0)", "values": "~valuesOf($0)",
        "concat": "slices.Concat($0, $1)", "powi": "~powInt($0, $1)"}
    helpers = {
        "floorDiv": """func floorDiv(a, b int) int {
\tq := a / b
\tif a%b != 0 && (a < 0) != (b < 0) {
\t\tq--
\t}
\treturn q
}""",
        "floorMod": """func floorMod(a, b int) int {
\treturn (a%b + b) % b
}""",
        "powInt": """func powInt(a, n int) int {
\tout := 1
\tfor ; n > 0; n-- {
\t\tout *= a
\t}
\treturn out
}""",
        "absInt": """func absInt(n int) int {
\tif n < 0 {
\t\treturn -n
\t}
\treturn n
}""",
        "toInt": """func toInt(text string) int {
\tn, err := strconv.Atoi(strings.TrimSpace(text))
\tif err != nil {
\t\tpanic(err)
\t}
\treturn n
}""",
        "toFloat": """func toFloat(text string) float64 {
\tn, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
\tif err != nil {
\t\tpanic(err)
\t}
\treturn n
}""",
        "sum": """func sum[T int | float64](items []T) T {
\tvar total T
\tfor _, x := range items {
\t\ttotal += x
\t}
\treturn total
}""",
        "reversed": """func reversed[T any](items []T) []T {
\tout := slices.Clone(items)
\tslices.Reverse(out)
\treturn out
}""",
        "reversedText": """func reversedText(text string) string {
\tletters := []rune(text)
\tslices.Reverse(letters)
\treturn string(letters)
}""",
        "sorted": """func sorted[T any](items []T, less func(a, b T) bool) []T {
\tout := slices.Clone(items)
\tsort.SliceStable(out, func(i, j int) bool { return less(out[i], out[j]) })
\treturn out
}""",
        "popAt": """func popAt[T any](items *[]T, i int) T {
\tvalue := (*items)[i]
\t*items = slices.Delete(*items, i, i+1)
\treturn value
}""",
        "countOf": """func countOf[T comparable](items []T, value T) int {
\tn := 0
\tfor _, x := range items {
\t\tif x == value {
\t\t\tn++
\t\t}
\t}
\treturn n
}""",
        "isDigits": """func isDigits(text string) bool {
\tfor _, c := range text {
\t\tif !unicode.IsDigit(c) {
\t\t\treturn false
\t\t}
\t}
\treturn text != ""
}""",
        "isLetters": """func isLetters(text string) bool {
\tfor _, c := range text {
\t\tif !unicode.IsLetter(c) {
\t\t\treturn false
\t\t}
\t}
\treturn text != ""
}""",
        "hasKey": """func hasKey[K comparable, V any](items map[K]V, key K) bool {
\t_, ok := items[key]
\treturn ok
}""",
        "getOr": """func getOr[K comparable, V any](items map[K]V, key K, other V) V {
\tif value, ok := items[key]; ok {
\t\treturn value
\t}
\treturn other
}""",
        "keysOf": """func keysOf[K comparable, V any](items map[K]V) []K {
\tout := []K{}
\tfor k := range items {
\t\tout = append(out, k)
\t}
\treturn out
}""",
        "valuesOf": """func valuesOf[K comparable, V any](items map[K]V) []V {
\tout := []V{}
\tfor _, v := range items {
\t\tout = append(out, v)
\t}
\treturn out
}""",
        "fill": """func fill[T any](value T, n int) []T {
\tout := make([]T, n)
\tfor i := range out {
\t\tout[i] = value
\t}
\treturn out
}""",
        "pick": """func pick[T any](test bool, a, b T) T {
\tif test {
\t\treturn a
\t}
\treturn b
}""",
        "show": """func show(value any) string {
\tv := reflect.ValueOf(value)
\tif v.Kind() != reflect.Slice {
\t\treturn fmt.Sprint(value)
\t}
\tout := []string{}
\tfor i := 0; i < v.Len(); i++ {
\t\tout = append(out, show(v.Index(i).Interface()))
\t}
\treturn "[" + strings.Join(out, ", ") + "]"
}""",
        "readLine": """var input = bufio.NewReader(os.Stdin)

func readLine(prompt string) string {
\tfmt.Print(prompt)
\tline, _ := input.ReadString('\\n')
\treturn strings.TrimRight(line, "\\r\\n")
}"""}
    PACKAGES = ("bufio", "fmt", "maps", "math", "os", "reflect", "slices", "sort", "strconv", "strings", "unicode")

    def type(self, t):
        if isinstance(t, tuple):
            if t[0] == "cls":
                return self.any_of(t[1]) if self.children_of(t[1]) else "*" + self.name(t[1])
            if t[0] == "list":
                return "[]" + self.type(t[1])
            return "map[" + self.type(t[1]) + "]" + (self.type(t[2]) if t[0] == "dict" else "bool")
        return {"int": "int", "long": "int", "float": "float64", "str": "string", "bool": "bool"}.get(t, "any")

    def x_none(self, n):
        return "nil", CLOSED

    def x_inv(self, n):
        return "^" + self.ex(n.a, 9), 8

    def widen(self, n, boxed):
        return "float64(" + self.ex(n) + ")"

    def to_float(self, n):
        return "float64(" + self.ex(n) + ")"

    def x_self(self, n):
        return "self", CLOSED

    def x_cond(self, n):
        return self.helper("pick") + "(" + self.ex(n.test) + ", " + self.co(n.a, n.t) + ", " + self.co(n.b, n.t) + ")", CLOSED

    def fit(self, a, b):
        """Go never mixes whole numbers and numbers with a point: -> both, made the same."""
        if a.t == "float" and is_whole(b.t) and b.kind != "num":
            return a, N("lib", op="tofloat", args=[b], t="float")
        if b.t == "float" and is_whole(a.t) and a.kind != "num":
            return N("lib", op="tofloat", args=[a], t="float"), b
        return a, b

    def compared(self, op, a, b, n):
        a, b = self.fit(a, b)
        return super().compared(op, a, b, n)

    def x_bin(self, n):
        if n.op == "/" and is_whole(n.a.t) and is_whole(n.b.t):
            return self.to_float(n.a) + " / " + self.to_float(n.b), 7
        if n.op in ("+", "-", "*", "/") and n.t != "str":
            a, b = self.fit(n.a, n.b)
            n = N("bin", op=n.op, a=a, b=b, t=n.t, line=n.line)
        return super().x_bin(n)

    def op_abs(self, n):
        return ("math.Abs(" + self.ex(n.args[0]) + ")", CLOSED) if n.args[0].t == "float" else None

    def op_min(self, n):
        a, b = self.fit(*n.args)
        return n.op + "(" + self.ex(a) + ", " + self.ex(b) + ")", CLOSED

    op_max = op_min

    def floats(self, n, word):
        return "math." + word + "(" + ", ".join(self.co(a, "float") for a in n.args) + ")", CLOSED

    def op_sqrt(self, n):
        return self.floats(n, "Sqrt")

    def op_powf(self, n):
        return self.floats(n, "Pow")

    def op_fmod(self, n):
        return self.floats(n, "Mod")

    def op_str(self, n):
        a = n.args[0]
        if is_a(a.t, "cls"):
            return self.ex(a, CLOSED) + ".String()", CLOSED
        if is_a(a.t, "list"):
            return self.helper("show") + "(" + self.ex(a) + ")", CLOSED
        return None

    def op_ord(self, n):
        c = self.letter(n.args[0]) or self.ex(n.args[0], CLOSED) + "[0]"
        return "int(" + c + ")", CLOSED

    def op_getor(self, n):
        t = n.args[0].t[2] if is_a(n.args[0].t, "dict") else None
        if is_num(n.args[2], 0) or n.args[2].kind == "empty" and n.args[2].type in ("int", "float", "str", "bool"):
            return self.ex(n.args[0], CLOSED) + "[" + self.ex(n.args[1]) + "]", CLOSED
        return self.helper("getOr") + "(" + self.ex(n.args[0]) + ", " + self.ex(n.args[1]) + ", " + self.co(n.args[2], t) + \
            ")", CLOSED

    def op_get(self, n):
        raise Cant("reading a dictionary key that may be missing without saying what to use instead", n.line)

    def op_fill(self, n):
        t = n.t[1]
        if n.args[0].kind == "empty" and t in ("int", "float", "str", "bool") or is_num(n.args[0], 0):
            return "make(" + self.sure(n.t, "this list", n.line) + ", " + self.ex(n.args[1]) + ")", CLOSED
        return self.helper("fill") + "[" + self.sure(t, "this list", n.line) + "](" + self.co(n.args[0], t) + ", " + \
            self.ex(n.args[1]) + ")", CLOSED

    def order(self, n):
        t = n.args[0].t[1] if isinstance(n.args[0].t, tuple) else None

        def side(word):
            if n.key is None:
                return word
            keep, self.names = self.names, dict(self.names, **{n.key.params[0]: word})
            out = self.ex(n.key.body, 6)
            self.names = keep
            return out
        return "func(a, b " + self.sure(t, "the list") + ") bool { return " + side("b" if n.down else "a") + " < " + \
            side("a" if n.down else "b") + " }"

    def op_sorted(self, n):
        if not is_a(n.args[0].t, "list"):
            raise Cant("a sorted list of a set or dictionary", n.line)
        return self.helper("sorted") + "(" + self.ex(n.args[0]) + ", " + self.order(n) + ")", CLOSED

    def x_fmt(self, n):
        out, values = [], []
        for p in n.parts:
            if p.kind == "str":
                out.append(self.quote(p.value)[1:-1].replace("%", "%%"))
                continue
            if p.kind == "fixed":
                out.append("%." + str(p.digits) + "f")
                values.append(self.co(p.a, "float"))
                continue
            p = p.args[0] if p.kind == "lib" and p.op == "str" and not isinstance(p.args[0].t, tuple) else p
            out.append("%v")
            values.append(self.op_str(N("lib", op="str", args=[p]))[0] if isinstance(p.t, tuple) and p.t[0] in (
                "cls", "list") else self.ex(p))
        if not values:
            return '"' + "".join(out).replace("%%", "%") + '"', CLOSED
        return 'fmt.Sprintf("' + "".join(out) + '", ' + ", ".join(values) + ")", CLOSED

    def x_fixed(self, n):
        return 'fmt.Sprintf("%.' + str(n.digits) + 'f", ' + self.co(n.a, "float") + ")", CLOSED

    def x_list(self, n):
        t = n.t[1] if is_a(n.t, "list") else None
        self.element(n)
        return self.type(n.t) + "{" + ", ".join(self.co(x, t) for x in n.items) + "}", CLOSED

    def x_set(self, n):
        self.element(n)
        return self.type(n.t) + "{" + ", ".join(self.ex(x) + ": true" for x in n.items) + "}", CLOSED

    def x_dict(self, n):
        self.element(n)
        return self.type(n.t) + "{" + ", ".join(self.ex(k) + ": " + self.co(v, n.t[2]) for k, v in n.pairs) + "}", CLOSED

    def x_index(self, n):
        self.index_note(n)
        if is_text(n.obj.t):
            return "string(" + self.letter(n) + ")", CLOSED
        return self.ex(n.obj, CLOSED) + "[" + self.ex(n.i) + "]", CLOSED

    def x_slice(self, n):
        o = self.ex(n.obj, CLOSED) + "[" + (self.ex(n.lo, 6) if n.lo is not None and not is_num(n.lo, 0) else "") + ":" + (
            self.ex(n.hi, 6) if n.hi is not None else "") + "]"
        return o if is_text(n.obj.t) else "slices.Clone(" + o + ")", CLOSED

    def quote(self, s):
        return super().quote(s)

    def x_method(self, n):
        return self.ex(n.obj, CLOSED) + "." + self.method_name(n.name) + "(" + self.called(n) + ")", CLOSED

    def x_new(self, n):
        return self.maker(n.type[1]) + "(" + self.called(n) + ")", CLOSED

    def maker(self, word):
        out = "New" + word[:1].upper() + word[1:]
        return out + "Object" if out in self.taken else out

    def method_name(self, word):
        return "String" if word == "__str__" else self.name(word)

    # statements
    def s_expr(self, s):
        v = s.value
        if v.kind == "lib":
            a = self.ex(v.args[0], CLOSED) if v.args else ""
            t = v.args[0].t if v.args else None
            if v.op in ("push", "extend", "insert", "removeval") and n_param(self.f, v.args[0]):
                self.note(s.line, "Go: a list made longer inside a function stays short in the caller; give it back with "
                                  "return", "append param")
            many = v.args and self.several(v.args[0])
            if many and v.op in ("removeval", "pop", "shift", "popat", "clear", "sort"):
                raise Cant("changing a list that belongs to one of several classes this way", s.line)
            put = self.ex(v.args[0].obj, CLOSED) + "." + self.reach("set", v.args[0].name) + "(" if many else a + " = "
            end = ")" if many else ""
            if v.op == "push":
                return self.line(put + "append(" + a + ", " + self.co(v.args[1], t[1] if is_a(t, "list") else None) + ")" + end)
            if v.op == "extend":
                return self.line(put + "append(" + a + ", " + self.ex(v.args[1], CLOSED) + "...)" + end)
            if v.op == "insert":
                return self.line(put + "slices.Insert(" + a + ", " + self.ex(v.args[1]) + ", " + self.co(
                    v.args[2], t[1] if is_a(t, "list") else None) + ")" + end)
            if v.op == "removeval":
                i = self.spare("at")
                self.line("if " + i + " := slices.Index(" + a + ", " + self.ex(v.args[1]) + "); " + i + " >= 0 {")
                self.line("\t" + a + " = slices.Delete(" + a + ", " + i + ", " + i + "+1)")
                return self.line("}")
            if v.op == "setadd":
                return self.line(a + "[" + self.ex(v.args[1]) + "] = true")
            if v.op == "clear" and is_a(t, "list"):
                return self.line(a + " = " + a + "[:0]")
            if v.op == "sort":
                if v.key is None and not v.down:
                    return self.line("slices.Sort(" + a + ")")
                return self.line("copy(" + a + ", " + self.op_sorted(v)[0] + ")")
        super().s_expr(s)

    def declared(self, t, word, value):
        if value is None or value == "nil" or not complete(t) or is_a(t, "cls") and self.children_of(t[1]):
            return "var " + self.name(word) + " " + self.sure(t, word) + (" = " + value if value not in (None, "nil") else "")
        return self.name(word) + " := " + value

    def s_decl(self, s):
        super().s_decl(s)
        self.use(s.name)

    def s_assign(self, s):
        super().s_assign(s)
        if getattr(s, "declare", False) and s.target.id not in self.p.globals:
            self.use(s.target.id)

    def use(self, word):
        """Go refuses a variable nobody reads."""
        body = self.f.body if self.f is not None else self.p.top
        written = 0
        for n in walk(body):
            if n.kind in ("assign",) and n.target.kind == "name" and n.target.id == word:
                written += 1
        seen = sum(1 for n in walk(body) if n.kind == "name" and n.id == word)
        if seen <= written:
            self.line("_ = " + self.name(word))

    def s_aug(self, s):
        if s.target.t == "float" and is_whole(s.value.t) and s.value.kind != "num" and s.op in ("+", "-", "*", "/"):
            s = N("aug", op=s.op, target=s.target, line=s.line, value=N("lib", op="tofloat", args=[s.value], t="float"))
        if self.several(s.target):
            return self.store(s.target, self.co(self.value_of(s), s.target.t), s)
        super().s_aug(s)

    def s_multi(self, s):
        self.line(", ".join(self.ex(t) for t in s.targets) + " = " + ", ".join(
            self.co(v, t.t) for v, t in zip(s.values, s.targets)))

    def test(self, n):
        return self.ex(n)

    def s_while(self, s):
        self.line("for {" if s.test.kind == "bool" and s.test.value else "for " + self.loop_test(s.test) + " {")
        self.block(s.body)
        self.line("}")

    def s_range(self, s):
        start, sign, stop, step = self.range_parts(s)
        v = self.name(s.var) if s.var != "_" else self.spare("n")
        self.line("for " + v + " := " + start + "; " + v + " " + sign + " " + stop + "; " + self.stepped(v, step) + " {")
        self.block(s.body)
        self.line("}")

    def s_each(self, s):
        v, it, used = self.name(s.var), self.ex(s.iter, CLOSED), mentions(s.body, s.var) and s.var != "_"
        if not used:
            head = "for range " + it
        elif is_a(s.iter.t, "dict") or is_a(s.iter.t, "set"):
            self.order_note(s)
            head = "for " + v + " := range " + it
        elif is_text(s.iter.t):
            letter = self.spare("letter")
            self.line("for _, " + letter + " := range " + it + " {")
            self.deep += 1
            self.line(v + " := string(" + letter + ")")
            self.deep -= 1
            self.block(s.body)
            return self.line("}")
        else:
            head = "for _, " + v + " := range " + it
        self.line(head + " {")
        self.block(s.body)
        self.line("}")

    def order_note(self, s):
        if self.source != "go":
            self.note(s.line, "Go goes through a map (and a set) in a random order, not in the order they were added",
                      "map order")

    def pair(self, s):
        a = self.name(s.var) if mentions(s.body, s.var) else "_"
        b = self.name(s.var2) if mentions(s.body, s.var2) else "_"
        return a, b

    def s_enum(self, s):
        a, b = self.pair(s)
        self.positive.add(s.var)
        if is_text(s.iter.t) and b != "_":
            letter = self.spare("letter")
            self.line("for " + a + ", " + letter + " := range " + self.ex(s.iter, CLOSED) + " {")
            self.deep += 1
            self.line(b + " := string(" + letter + ")")
            self.deep -= 1
        else:
            self.line("for " + a + (", " + b if b != "_" else "") + (" := " if (a, b) != ("_", "_") else " = ") + "range " +
                      self.ex(s.iter, CLOSED) + " {")
        self.block(s.body)
        self.line("}")

    def s_items(self, s):
        self.order_note(s)
        a, b = self.pair(s)
        self.line("for " + a + ", " + b + (" := " if (a, b) != ("_", "_") else " = ") + "range " +
                  self.ex(s.iter, CLOSED) + " {")
        self.block(s.body)
        self.line("}")

    def s_print(self, s):
        self.print_note(s)
        shown = [self.op_str(N("lib", op="str", args=[a]))[0] if is_a(a.t, "list") or is_a(a.t, "cls") else self.ex(a)
                 for a in s.args]
        if s.newline:
            return self.line("fmt.Println(" + ", ".join(shown) + ")")
        self.line("fmt.Print(" + ', " ", '.join(shown) + ")")

    def s_raise(self, s):
        self.line("panic(" + self.ex(s.value) + ")")

    def s_try(self, s):
        """Go has panic and recover: the part to try becomes a small function that catches what goes wrong in it."""
        inner = [n for part in (s.body, s.handler) for n in walk(part)]
        if any(n.kind == "ret" for n in inner) or any(has_break(part, kind) for part in (s.body, s.handler) for kind in (
                "brk", "cont")):
            raise Cant("try and catch with return, break or continue inside (Go hands errors back as values instead)",
                       s.line)
        self.line("func() {")
        self.deep += 1
        if s.final:
            self.line("defer func() {")
            self.block(s.final)
            self.line("}()")
        if s.caught:
            word = self.spare("problem")
            self.line("defer func() {")
            self.line("\tif " + word + " := recover(); " + word + " != nil {")
            self.deep += 1
            if s.name and mentions(s.handler, s.name):
                self.line("\t" + self.name(s.name) + " := fmt.Sprint(" + word + ")")
            self.block(s.handler)
            self.deep -= 1
            self.line("\t}")
            self.line("}()")
        self.stmts(s.body)
        self.deep -= 1
        self.line("}()")

    def params(self, f):
        out = []
        for q in f.params:
            out.append(self.name(q.name) + " " + self.sure(f.vars.get(q.name), q.name, f.line))
        return ", ".join(out)

    def back(self, f):
        t = self.ret_type(f)
        return "" if t == "void" else " " + t

    def whole(self, shared):
        for word, t, value in shared:
            if complete(t):
                self.line("var " + self.name(word) + " " + self.type(t) + " = " + self.co(value, t))
            else:
                self.line(self.declared(t, word, None))
        for s in self.p.order:
            self.blank()
            self.apart(s, self.klass if s.kind == "class" else self.alone)
        self.f, self.positive = None, set()
        self.blank()
        self.line("func main() {")
        self.block(self.p.top)
        self.line("}")
        for code in self.add_helpers():
            self.out += [""] + code.split("\n")
        code = self.code_only()
        packs = [p for p in self.PACKAGES if re.search(r"(?<![\w.])" + p + r"\.[A-Z]", code)]
        head = ["package main", ""]
        if packs:
            head += ['import "' + packs[0] + '"', ""] if len(packs) == 1 else \
                ["import ("] + ['\t"' + p + '"' for p in packs] + [")", ""]
        self.out = head + self.out
        return self.text()

    def opening(self, f):
        return "func " + self.name(f.name) + "(" + self.params(f) + ")" + self.back(f)

    def children_of(self, word):
        return [c.name for c in self.p.classes.values() if c.name != word and word in [k.name for k in
                                                                                       self.p.class_line(c.name)]]

    def field_types(self, c, words):
        for word in words:
            t = next((k.types[word] for k in self.p.class_line(c.name) if word in k.types), None)
            if t is not None:
                yield word, self.sure(t, word, c.line)

    def klass(self, c):
        read, put = self.reached(c)
        if self.children_of(c.name):
            self.line("type " + self.any_of(c.name) + " interface {")
            seen = set()
            for k in self.p.class_line(c.name):
                for m in k.methods:
                    if m.kind == "func" and not m.init and m.name not in seen:
                        seen.add(m.name)
                        ret = " string" if m.name == "__str__" else self.back(m)
                        self.line("\t" + self.method_name(m.name) + "(" + self.params(m) + ")" + ret)
            for word, t in self.field_types(c, read):
                self.line("\t" + self.reach("get", word) + "() " + t)
            for word, t in self.field_types(c, put):
                self.line("\t" + self.reach("set", word) + "(value " + t + ")")
            self.line("}")
            self.blank()
        if c.base:
            self.flatten(c)
        self.line("type " + self.name(c.name) + " struct {")
        for word, t in c.types.items():
            self.line("\t" + self.name(word) + " " + self.sure(t, word, c.line))
        self.line("}")
        make = next((m for m in c.methods if m.kind == "func" and m.init), None)
        self.blank()
        self.f = make
        self.line("func " + self.maker(c.name) + "(" + (self.params(make) if make else "") + ") *" + self.name(c.name) + " {")
        self.deep += 1
        self.line("self := &" + self.name(c.name) + "{}")
        self.deep -= 1
        if make:
            self.body_of(make)
        self.line("\treturn self")
        self.line("}")
        for m in c.methods:
            if m is make:
                continue
            self.blank()
            if m.kind == "bad":
                self.s_bad(m)
                continue
            self.before(m)
            self.f = m
            ret = " string" if m.name == "__str__" else self.back(m)
            self.line("func (self *" + self.name(c.name) + ") " + self.method_name(m.name) + "(" + self.params(m) + ")" + ret
                      + " {")
            self.body_of(m)
            self.finish(m)
            self.line("}")

        head = "func (self *" + self.name(c.name) + ") "
        for word, t in self.field_types(c, read):
            self.out += ["", head + self.reach("get", word) + "() " + t + " {", "\treturn self." + self.name(word), "}"]
        for word, t in self.field_types(c, put):
            self.out += ["", head + self.reach("set", word) + "(value " + t + ") {",
                         "\tself." + self.name(word) + " = value", "}"]

    def any_of(self, word):
        """The name for 'this class or any class made from it'."""
        return self.name("Any" + word[:1].upper() + word[1:])

    def flatten(self, c):
        """Go has no parent classes: give the child its own copy of what the parents have."""
        self.note(c.line, "Go has no parent classes: '" + c.name + "' gets its own copy of what '" + c.base + "' has",
                  "parents " + c.name)
        have, types = {m.name for m in c.methods if m.kind == "func"}, {}
        inherit(self.p, c)
        for k in self.p.class_line(c.name)[1:]:
            for m in k.methods:
                if m.kind != "func":
                    continue
                if m.init:
                    c.methods.append(self.as_own(m, "init" + k.name))
                    continue
                if m.name not in have:
                    have.add(m.name)
                    c.methods.append(self.as_own(m, m.name))
                elif any(n.kind == "supercall" and n.name == m.name for x in self.p.class_line(c.name) for n in
                         walk(x.methods)):
                    c.methods.append(self.as_own(m, self.up_name(k.name, m.name)))
            types.update(k.types)
        c.types = dict(types, **c.types)

    def as_own(self, m, word):
        out = m.copy()
        out.name, out.init, out.body, out.before = word, False, clone(m.body), []
        return out

    def up_name(self, cname, mname):
        return cname[:1].lower() + cname[1:] + self.method_name(mname)[:1].upper() + self.method_name(mname)[1:]

    def x_superinit(self, n):
        k = next(k for k in self.p.class_line(self.f.owner_class.base) if any(
            m.kind == "func" and m.init for m in k.methods))
        return "self.init" + k.name + "(" + self.called(n) + ")", CLOSED

    def x_supercall(self, n):
        k = next(k for k in self.p.class_line(self.f.owner_class.base) if any(
            m.kind == "func" and m.name == n.name for m in k.methods))
        return "self." + self.up_name(k.name, n.name) + "(" + self.called(n) + ")", CLOSED

    def x_attr(self, n):
        if is_a(n.obj.t, "cls") and n.obj.kind != "self" and self.children_of(n.obj.t[1]):
            return self.ex(n.obj, CLOSED) + "." + self.reach("get", n.name) + "()", CLOSED
        return super().x_attr(n)

    def several(self, n):
        """A field of something that can be one of several classes: Go only reaches it through a method."""
        return n.kind == "attr" and is_a(n.obj.t, "cls") and n.obj.kind != "self" and bool(self.children_of(n.obj.t[1]))

    def reach(self, how, word):
        out = how + word[:1].upper() + word[1:]
        while any(m.name == out for c in self.p.classes.values() for m in c.methods if m.kind == "func"):
            out += "_"
        return out

    def reached(self, c):
        """The fields of this class that are used that way anywhere: ({read}, {written})."""
        family = {k.name for k in self.p.class_line(c.name)}
        read, put = set(), set()
        for n in walk([self.p.top] + [f.body for f, _c in self.p.functions()]):
            if n.kind in ("assign", "aug") and self.several(n.target) and n.target.obj.t[1] in family:
                put.add(n.target.name)
            if n.kind == "lib" and n.op in ("push", "extend", "insert") and self.several(n.args[0]) and \
                    n.args[0].obj.t[1] in family:
                put.add(n.args[0].name)
            if n.kind == "attr" and self.several(n) and n.obj.t[1] in family:
                read.add(n.name)
        return sorted(read), sorted(put)

    def store(self, t, value, s):
        if self.several(t):
            return self.line(self.ex(t.obj, CLOSED) + "." + self.reach("set", t.name) + "(" + value + ")")
        return super().store(t, value, s)


WRITERS = {"java": Java, "csharp": CSharp, "cpp": Cpp, "go": Go}
