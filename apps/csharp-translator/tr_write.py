"""Writes the tree out again: what all languages share, and JavaScript, TypeScript and Python.

How tightly a piece of an expression holds together: 0 a ? b : c, 1 or, 2 and, 3 not (Python), 4 comparisons,
5 bit operations, 6 + and -, 7 * and /, 8 a sign in front, 9 **, 10 a name, call or bracket."""

import re

from tr_shape import mentions
from tr_tree import (Cant, N, cant, assigned, changed, is_a, is_num, is_number, is_text, is_whole, names_in, walk, whole)

CLOSED = 10
OPPOSITE = {"==": "!=", "!=": "==", "<": ">=", ">": "<=", "<=": ">", ">=": "<"}
HOLE = re.compile(r"([$@#])(\d)|~(\w+)")
WORDS_JS = """break case catch class const continue debugger default delete do else enum export extends false finally for
function if import in instanceof new null return super switch this throw true try typeof var void while with yield let
static await async _ console Math String Number Map Set Array Object JSON process undefined arguments eval""".split()


class Writer:
    """Base: C-style layout. A language overrides what it spells differently."""

    lang, comment, end, tab = "javascript", "// ", ";", "    "
    reserved, ops, helpers = frozenset(), {}, {}
    typed = False                      # the language needs a type for every variable

    def __init__(self, prog, source):
        self.p, self.source = prog, source
        self.out, self.deep, self.used, self.f = [], 0, [], None
        self.kept, self.names, self.safe, self.positive = 0, {}, {}, set()
        self.taken = set(prog.funcs) | set(prog.classes) | set(prog.vars)
        for c in prog.classes.values() if self.typed else ():      # a method hides a function with the same name
            self.taken |= {m.name for m in c.methods if m.kind == "func"}
        for f, _c in prog.functions():
            self.taken |= set(f.vars)

    # -- lines --
    def line(self, text="", tail=""):
        self.out.append(self.tab * self.deep + text + tail if text else "")

    def note(self, line, text, once=""):
        self.p.note(line, text, once or text)

    def blank(self):
        if self.out and self.out[-1] and not self.out[-1].endswith("{"):
            self.out.append("")

    def name(self, word):
        """A name that is not one of the language's own words."""
        if word in self.names:
            return self.names[word]
        if "#" in word:
            word = (self.f.display if self.f is not None else {}).get(word) or self.p.display.get(word) or word.split("#")[0]
        if word not in self.safe:
            new = word
            while new in self.reserved or new != word and new in self.taken:
                new += "_"
            self.safe[word] = new
        return self.safe[word]

    def helper(self, word):
        """A small function the translation needs; it is written above the program."""
        if word not in self.used:
            self.used.append(word)
        return word + "_" if word in self.taken else word

    # -- expressions --
    def ex(self, n, need=0):
        text, tight = getattr(self, "x_" + n.kind, self.x_other)(n)
        return "(" + text + ")" if tight < need else text

    def x_other(self, n):
        raise Cant("this expression (" + n.kind + ")", n.line)

    def fill(self, template, args):
        """'8|(int) @0' -> text: @0 an argument held together, $0 as it is, ~name a helper."""
        tight = CLOSED
        if template[1:2] == "|" and template[0].isdigit():
            tight, template = int(template[0]), template[2:]
        if len(re.findall(r"[$@]0", template)) > 1:
            args = [self.steady(args[0])] + list(args[1:])

        def one(m):
            if m.group(3):
                return self.helper(m.group(3))
            a = args[int(m.group(2))]
            return self.ex(a, CLOSED) if m.group(1) == "@" else self.ex(a)
        return HOLE.sub(one, template), tight

    def steady(self, n):
        """Something written more than once has to be a plain variable, or it would run (or be made) twice."""
        if n.kind in ("name", "self", "num", "str") or n.kind in ("attr", "index") and not any(
                x.kind in ("call", "method", "lib", "new", "list") for x in walk(n)):
            return n
        word = self.spare("held")
        self.hold(word, n, n.t)
        return N("name", id=word, t=n.t)

    def x_lib(self, n):
        own = getattr(self, "op_" + n.op, None)
        if own is not None:
            got = own(n)
            if got is not None:
                return got
        t = n.args[0].t if n.args else None
        kind = "str" if is_text(t) else t[0] if isinstance(t, tuple) else t
        template = self.ops.get(n.op + ":" + str(kind)) or self.ops.get(n.op)
        if template is None:
            raise Cant("no translation for '" + n.op + "' in this language", n.line)
        return self.fill(template, n.args)

    def x_num(self, n):
        return n.text, CLOSED

    def x_str(self, n):
        return self.quote(n.value), CLOSED

    def quote(self, s):
        out = []
        for ch in s:
            code = ord(ch)
            if ch in '\\"':
                out.append("\\" + ch)
            elif ch in "\n\t\r":
                out.append({"\n": "\\n", "\t": "\\t", "\r": "\\r"}[ch])
            elif code < 32 or code == 127:
                out.append("\\u" + self.hexa(code))
            else:
                out.append(ch)
        return '"' + "".join(out) + '"'

    def hexa(self, code):
        return format(code, "04x")

    def x_bool(self, n):
        return "true" if n.value else "false", CLOSED

    def x_none(self, n):
        return "null", CLOSED

    def x_name(self, n):
        return self.name(n.id), CLOSED

    def x_self(self, n):
        return "this", CLOSED

    def x_neg(self, n):
        return "-" + self.ex(n.a, 9), 8

    def x_inv(self, n):
        return "~" + self.ex(n.a, 9), 8

    def x_not(self, n):
        inner = n.a
        if inner.kind == "not" and inner.a.t == "bool":
            return self.ex(inner.a, 0), self.tight(inner.a)
        if inner.kind == "cmp" and (inner.op in ("==", "!=") or "float" not in (inner.a.t, inner.b.t) and
                                    None not in (inner.a.t, inner.b.t)):
            flip = N("cmp", op=OPPOSITE[inner.op], a=inner.a, b=inner.b, t="bool", line=inner.line)
            return self.x_cmp(flip)
        return self.negate(inner)

    def negate(self, inner):
        return "!" + self.ex(inner, 8), 8

    def tight(self, n):
        return getattr(self, "x_" + n.kind)(n)[1]

    def x_and(self, n):
        return self.ex(n.a, 2) + " && " + self.ex(n.b, 3), 2

    def x_or(self, n):
        return self.ex(n.a, 1) + " || " + self.ex(n.b, 2), 1

    def x_cond(self, n):
        return self.ex(n.test, 1) + " ? " + self.ex(n.a, 1) + " : " + self.ex(n.b, 0), 0

    def x_cmp(self, n):
        a, b = n.a, n.b
        if n.op in ("==", "!=") and (is_num(a, 0) or is_num(b, 0)):          # x % 2 == 0 is the same either way
            a, b = self.plain_rest(a), self.plain_rest(b)
        return self.compared(n.op, a, b, n)

    def plain_rest(self, n):
        if n.kind == "bin" and n.op in ("%", "rem") and is_whole(n.a.t) and is_whole(n.b.t):
            return N("bin", op="rest", a=n.a, b=n.b, t=n.t, line=n.line)
        return n

    def compared(self, op, a, b, n):
        return self.ex(a, 6) + " " + op + " " + self.ex(b, 6), 4

    def above_zero(self, n):
        """Is this whole number certainly not negative? Then every language divides it the same way."""
        if n.kind == "num":
            return True
        if n.kind == "name":
            return n.id in self.positive
        if n.kind == "lib":
            return n.op in ("len", "ord", "count", "abs")
        if n.kind == "bin":
            if n.op in ("+", "*", "//", "quo", "rem", "rest"):
                return self.above_zero(n.a) and self.above_zero(n.b)
            return n.op == "%" and self.above_zero(n.b) or n.op == ">>" and self.above_zero(n.a)
        return False

    def x_bin(self, n):
        op, a, b = n.op, n.a, n.b
        if op == "+" and n.t == "str":
            return self.joined(n)
        if op == "+" and is_a(n.t, "list"):
            return self.fill(self.ops["concat"], [a, b])
        if op in ("//", "%", "quo", "rem", "rest") and is_whole(a.t) and is_whole(b.t) or op == "rest":
            same = op == "rest" or self.above_zero(a) and self.above_zero(b)
            return self.divided(op, a, b, same)
        if op in ("//", "%", "quo", "rem"):
            return self.divided_float(op, a, b)
        if op == "/":
            return self.ex(a, 7) + " / " + self.ex(b, 8), 7
        if op == "**":
            return self.power(a, b)
        level = {"+": 6, "-": 6, "*": 7}.get(op, 5)
        if level == 5:
            return self.ex(a, 8) + " " + op + " " + self.ex(b, 8), 5
        return self.ex(a, level) + " " + op + " " + self.ex(b, level + 1), level

    def joined(self, n):
        return self.ex(n.a, 6) + " + " + self.ex(n.b, 7), 6

    def x_attr(self, n):
        return self.ex(n.obj, CLOSED) + "." + self.name(n.name), CLOSED

    def called(self, n):
        return ", ".join(self.ex(a) for a in n.args)

    def x_call(self, n):
        return self.name(n.name) + "(" + self.called(n) + ")", CLOSED

    def x_method(self, n):
        return self.ex(n.obj, CLOSED) + "." + self.name(n.name) + "(" + self.called(n) + ")", CLOSED

    def x_new(self, n):
        return "new " + self.name(n.type[1]) + "(" + self.called(n) + ")", CLOSED

    def x_index(self, n):
        return self.ex(n.obj, CLOSED) + "[" + self.ex(n.i) + "]", CLOSED

    def x_tuple(self, n):
        raise Cant("a group of values (a tuple)", n.line)

    def x_empty(self, n):
        t = n.type
        if t in ("int", "long"):
            return "0", CLOSED
        if t == "float":
            return "0.0", CLOSED
        if t == "bool":
            return self.x_bool(N("bool", value=False))
        if is_text(t):
            return self.quote(""), CLOSED
        if is_a(t, "list") or is_a(t, "set"):
            return getattr(self, "x_" + t[0])(N(t[0], items=[], t=t))
        if is_a(t, "dict"):
            return self.x_dict(N("dict", pairs=[], t=t))
        return self.x_none(n)

    # -- statements --
    def block(self, body):
        self.deep += 1
        self.stmts(body)
        self.deep -= 1

    def stmts(self, body):
        for s in body:
            mark, deep = len(self.out), self.deep
            try:
                getattr(self, "s_" + s.kind, self.s_other)(s)
            except (Cant, IndexError) as e:
                e = cant(e, s.line)
                del self.out[mark:]
                self.deep = deep
                bad = self.p.kept(s, e)
                self.s_bad(bad)

    def s_other(self, s):
        raise Cant("this statement (" + s.kind + ")", s.line)

    def apart(self, s, make):
        """One class or function of the program. What cannot be written stays as a comment; the rest goes on."""
        mark, deep, f = len(self.out), self.deep, self.f
        self.before(s)
        try:
            make(s)
        except (Cant, IndexError) as e:
            e = cant(e, s.line)
            del self.out[mark:]
            self.deep, self.f = deep, f
            self.s_bad(self.p.kept(s, e))

    def s_bad(self, s):
        self.kept += 1
        self.line(self.comment + "NOT TRANSLATED (" + s.why + "):")
        lines = list(s.lines)
        while lines and not lines[-1].strip():
            lines.pop()
        for text in lines:
            self.line((self.comment + "  " + text).rstrip())

    def s_comment(self, s):
        if not s.own and self.out and self.out[-1].strip() and not self.out[-1].endswith("{"):
            self.out[-1] += "  " + self.comment + s.text.split("\n")[0]
            return
        for text in s.text.split("\n"):
            self.line((self.comment + text).rstrip())

    def s_expr(self, s):
        self.line(self.ex(s.value) + self.end)

    def s_brk(self, s):
        self.line("break" + self.end)

    def s_cont(self, s):
        self.line("continue" + self.end)

    def s_ret(self, s):
        self.line(("return " + self.ex(s.value) if s.value is not None else "return") + self.end)

    def test(self, n):
        return "(" + self.ex(n) + ")"

    def s_if(self, s):
        word = "if "
        while True:
            self.line(word + self.test(s.test) + " {")
            self.block(s.body)
            real = [x for x in s.orelse if x.kind != "comment"]
            if len(s.orelse) == 1 and len(real) == 1 and real[0].kind == "if" and self.plain_test(real[0].test):
                word, s = "} else if ", real[0]
                continue
            break
        if s.orelse:
            self.line("} else {")
            self.block(s.orelse)
        self.line("}")

    def plain_test(self, test):
        """Can this test be written without a line of its own before it?"""
        mark = len(self.out)
        self.ex(test)
        plain = len(self.out) == mark
        del self.out[mark:]
        return plain

    def loop_test(self, test):
        if not self.plain_test(test):
            raise Cant("a loop test that needs a variable of its own", test.line)
        return self.ex(test)

    def s_while(self, s):
        self.line("while (" + self.loop_test(s.test) + ") {")
        self.block(s.body)
        self.line("}")

    def range_parts(self, s):
        """-> (start, the test sign, stop, step) with a stop that is worked out once, like Python's."""
        step = whole(s.step)
        moved = assigned(s.body) | changed(s.body)
        stop = s.stop
        if step is None:
            self.note(s.line, "this loop counts upwards: its step has to be above 0")
            if s.step.kind == "name" and s.step.id not in moved:
                step = self.ex(s.step)
            else:
                step = self.spare("step")
                self.hold(step, s.step)
        up = isinstance(step, str) or step > 0
        if names_in(stop) & moved or any(n.kind in ("call", "method", "attr", "index") for n in walk(stop)) and \
                not self.quiet(stop, s.body):
            word = self.spare("stop")
            self.hold(word, stop)
            stop = N("name", id=word, t="int")
        if self.above_zero(s.start) and up:
            self.positive.add(s.var)
        else:
            self.positive.discard(s.var)
        return self.ex(s.start), "<" if up else ">", self.ex(stop, 6), step

    def quiet(self, stop, body):
        """grid[0].length and self.size are the same every time round when the loop changes nothing they use."""
        if any(n.kind in ("call", "method") for n in walk(stop)):
            return False
        return not any(n.kind in ("call", "method", "new") or n.kind in ("assign", "aug") and n.target.kind == "attr"
                       for n in walk(body)) and "self" not in changed(body)

    def spare(self, stem):
        stem, n = stem.split("#")[0], 0
        while stem + (str(n) if n else "") in self.taken or stem + (str(n) if n else "") in self.reserved:
            n += 1
        self.taken.add(stem + (str(n) if n else ""))
        return stem + (str(n) if n else "")

    def stepped(self, var, step):
        if isinstance(step, str):
            return var + " += " + step
        if step in (1, -1):
            return var + ("++" if step > 0 else "--")
        return var + (" += " if step > 0 else " -= ") + str(abs(step))

    def s_try(self, s):
        self.line("try {")
        self.block(s.body)
        if s.caught:
            self.catch(s)
        if s.final:
            self.line("} finally {")
            self.block(s.final)
        self.line("}")

    def index_note(self, n):
        if self.source == "python" and n.i.kind == "bin" and n.i.op == "-" and not (
                n.i.a.kind == "lib" and n.i.a.op == "len") and self.lang != "python":
            self.note(n.line, "Python counts back from the end when a position is negative; here that is an error "
                              "(or nothing). Check positions such as [i - 1]", "negative index")

    # -- the whole program --
    def before(self, s):
        for c in s.before or []:
            c.own = True
            self.s_comment(c)

    def body_of(self, f, body=None):
        self.f = f
        self.positive = set()
        self.block(f.body if body is None else body)

    def text(self):
        out, last = [], ""
        for l in self.out:
            if l or last:
                out.append(l)
            last = l
        while out and not out[-1]:
            out.pop()
        return "\n".join(out) + "\n"

    def add_helpers(self):
        """Put the helpers that were used above the program (one helper may use another)."""
        done, i = [], 0
        while i < len(self.used):
            word = self.used[i]
            code = self.helpers[word]
            for other in self.helpers:
                if other != word and other + "(" in code or other != word and other + "<" in code:
                    if other not in self.used:
                        self.used.append(other)
            if word in self.taken:
                code = re.sub(r"\b" + word + r"\b", word + "_", code)
            done.append(code)
            i += 1
        return done


def counted_back(n):
    """[-3:] as it was written: these languages count back from the end themselves."""
    def end(x):
        return N("neg", a=N("num", text=str(x.back), t="int"), t="int") if x is not None and hasattr(x, "back") else x
    return N("slice", obj=n.obj, lo=end(n.lo), hi=end(n.hi), t=n.t, line=n.line)


# ---- JavaScript and TypeScript --------------------------------------------------------------------

class Script(Writer):
    reserved = frozenset(WORDS_JS)
    ops = {
        "len": "@0.length", "len:dict": "@0.size", "len:set": "@0.size", "str": "String($0)", "toint": "parseInt($0, 10)",
        "tofloat": "Number($0)", "abs": "Math.abs($0)", "min": "Math.min($0, $1)", "max": "Math.max($0, $1)",
        "minl": "Math.min(...@0)", "maxl": "Math.max(...@0)", "suml": "@0.reduce((a, b) => a + b, 0)",
        "reversed": "[...@0].reverse()", "reversed:str": "[...@0].reverse().join(\"\")", "copy": "[...@0]",
        "copy:dict": "new Map($0)", "copy:set": "new Set($0)", "ord": "@0.charCodeAt(0)",
        "chr": "String.fromCharCode($0)", "round": "~roundEven($0)", "floor": "Math.floor($0)", "ceil": "Math.ceil($0)",
        "floorf": "Math.floor($0)", "ceilf": "Math.ceil($0)", "roundhalfup": "Math.round($0)", "trunc": "Math.trunc($0)",
        "sqrt": "Math.sqrt($0)", "powf": "Math.pow($0, $1)", "fmod": "7|@0 % @1", "pi": "Math.PI", "e": "Math.E",
        "input": "prompt($0)", "push": "@0.push($1)", "pop": "@0.pop()", "shift": "@0.shift()",
        "popat": "@0.splice($1, 1)[0]", "insert": "@0.splice($1, 0, $2)", "removeval": "@0.splice(@0.indexOf($1), 1)",
        "reverse": "@0.reverse()", "extend": "@0.push(...@1)", "clear": "@0.length = 0", "clear:dict": "@0.clear()",
        "clear:set": "@0.clear()", "upper": "@0.toUpperCase()", "lower": "@0.toLowerCase()", "strip": "@0.trim()",
        "words": "~words($0)", "split": "@0.split($1)", "join": "@1.join($0)", "replace": "@0.replaceAll($1, $2)",
        "startswith": "@0.startsWith($1)", "endswith": "@0.endsWith($1)", "find": "@0.indexOf($1)",
        "indexof": "@0.indexOf($1)", "count": "@0.filter((x) => x === @1).length", "count:str": "@0.split($1).length - 1",
        "isdigit": "/^[0-9]+$/.test($0)", "isalpha": "/^\\p{L}+$/u.test($0)", "has": "@0.includes($1)",
        "has:dict": "@0.has($1)", "has:set": "@0.has($1)", "delkey": "@0.delete($1)", "setadd": "@0.add($1)",
        "setdel": "@0.delete($1)", "repeat": "@0.repeat($1)", "get": "@0.get($1)", "keys": "[...@0.keys()]",
        "values": "[...@0.values()]", "fill": "new Array($1).fill($0)", "concat": "[...@0, ...@1]"}
    helpers = {
        "roundEven": """function roundEven(x) {
    const near = Math.round(x);
    return Math.abs(x % 1) === 0.5 && near % 2 !== 0 ? near - 1 : near;
}""",
        "words": """function words(text) {
    return text.split(/\\s+/).filter((word) => word !== "");
}""",
        "toInt": """function toInt(text) {
    if (!/^\\s*[-+]?\\d+\\s*$/.test(text)) {
        throw new Error("not a whole number: " + text);
    }
    return parseInt(text, 10);
}""",
        "toFloat": """function toFloat(text) {
    if (text.trim() === "" || Number.isNaN(Number(text))) {
        throw new Error("not a number: " + text);
    }
    return Number(text);
}""",
        "mod": """function mod(a, b) {
    return ((a % b) + b) % b;
}""",
        "show": """function show(value) {
    if (value instanceof Map) {
        return "{" + [...value].map(([k, v]) => show(k) + ": " + show(v)).join(", ") + "}";
    }
    if (value instanceof Set || Array.isArray(value)) {
        const inside = [...value].map((x) => (typeof x === "string" ? "'" + x + "'" : show(x))).join(", ");
        return Array.isArray(value) ? "[" + inside + "]" : "{" + inside + "}";
    }
    return String(value);
}"""}

    def __init__(self, prog, source, lang):
        super().__init__(prog, source)
        self.lang, self.ts = lang, lang == "typescript"
        if self.ts:
            self.helpers = {k: self.with_types(v) for k, v in self.helpers.items()}

    def with_types(self, code):
        for a, b in (("(x) {", "(x: number): number {"), ("toInt(text) {", "toInt(text: string): number {"),
                     ("toFloat(text) {", "toFloat(text: string): number {"), ("(text) {", "(text: string): string[] {"),
                     ("(a, b) {", "(a: number, b: number): number {"), ("show(value) {", "show(value: any): string {")):
            code = code.replace(a, b, 1)
        return code

    def type(self, t):
        if t is None or t == "any":
            return "any"
        if isinstance(t, tuple):
            if t[0] == "cls":
                return self.name(t[1])
            inner = [self.type(x) for x in t[1:]]
            return inner[0] + "[]" if t[0] == "list" else {"dict": "Map", "set": "Set"}[t[0]] + "<" + ", ".join(inner) + ">"
        return {"int": "number", "long": "number", "float": "number", "str": "string", "bool": "boolean",
                "null": "null", "void": "void"}[t]

    def x_bin(self, n):
        """JavaScript works on 32 bits when it moves or mixes bits, so a big number needs plain arithmetic."""
        if n.op in ("<<", ">>") and (n.a.t == "long" or self.source == "python" or (whole(n.b) or 0) > 30):
            by = N("bin", op="**", a=N("num", text="2", t="int"), b=n.b, t="int")
            return self.ex(N("bin", op="*" if n.op == "<<" else "//", a=n.a, b=by, t="long"), 7), 7
        if n.op in ("&", "|", "^") and "long" in (n.a.t, n.b.t):
            self.note(n.line, "JavaScript keeps only the last 32 bits of a number here")
        return super().x_bin(n)

    def compared(self, op, a, b, n):
        op = {"==": "===", "!=": "!=="}.get(op, op)
        if a.kind == "none" or b.kind == "none":
            op = op[:2]
        return self.ex(a, 6) + " " + op + " " + self.ex(b, 6), 4

    def divided(self, op, a, b, same):
        if op in ("//", "quo"):
            word = "Math.floor(" if op == "//" or same else "Math.trunc("
            return word + self.ex(a, 7) + " / " + self.ex(b, 8) + ")", CLOSED
        if op == "%" and not same:
            return self.helper("mod") + "(" + self.ex(a) + ", " + self.ex(b) + ")", CLOSED
        return self.ex(a, 7) + " % " + self.ex(b, 8), 7

    def divided_float(self, op, a, b):
        return self.divided(op, a, b, False)

    def power(self, a, b):
        return self.ex(a, 10) + " ** " + self.ex(b, 9), 9

    def joined(self, n):
        a, b = self.bare_text(n.a, n.b), self.bare_text(n.b, n.a)
        return self.ex(a, 6) + " + " + self.ex(b, 7), 6

    def bare_text(self, n, other):
        """"a" + String(n) is "a" + n: JavaScript makes the text itself."""
        if n.kind == "lib" and n.op == "str" and other.kind == "str" and is_number(n.args[0].t):
            return n.args[0]
        return n

    def op_str(self, n):
        if isinstance(n.args[0].t, tuple) and n.args[0].t[0] != "cls":
            return self.helper("show") + "(" + self.ex(n.args[0]) + ")", CLOSED
        return None

    def op_toint(self, n):
        """Everywhere but in JavaScript, text that is not a number stops the program (or goes to catch)."""
        return None if self.source in ("javascript", "typescript") else (
            self.helper("toInt") + "(" + self.ex(n.args[0]) + ")", CLOSED)

    def op_getor(self, n):
        return "(" + self.ex(n.args[0], CLOSED) + ".get(" + self.ex(n.args[1]) + ") ?? " + self.ex(n.args[2], 5) + ")", \
            CLOSED

    def op_fill(self, n):
        if isinstance(n.args[0].t, tuple) or n.args[0].kind == "list":
            return "Array.from({ length: " + self.ex(n.args[1]) + " }, () => " + self.ex(n.args[0]) + ")", CLOSED
        return None

    def op_sorted(self, n, copy=True):
        a, key, down = n.args[0], n.key, n.down
        t = key.t if key else a.t[1] if is_a(a.t, "list") or is_a(a.t, "set") else None
        head = ("[..." + self.ex(a, CLOSED) + "]" if copy else self.ex(a, CLOSED)) + ".sort("
        if key is None:
            left, right = "a", "b"
        else:
            left, right = self.with_name(key, "a"), self.with_name(key, "b")
        if down:
            left, right = right, left
        if is_text(t):
            if key is None and not down:
                return head + ")", CLOSED
            return head + "(a, b) => (" + left + " < " + right + " ? -1 : " + left + " > " + right + " ? 1 : 0))", CLOSED
        return head + "(a, b) => " + left + " - " + right + ")", CLOSED

    def op_sort(self, n):
        return self.op_sorted(n, False)

    def with_name(self, f, word):
        self.names, keep = dict(self.names, **{f.params[0]: word}), self.names
        out = self.ex(f.body, 7)
        self.names = keep
        return out

    def x_fmt(self, n):
        out = []
        for p in n.parts:
            if p.kind == "str":
                out.append(self.quote(p.value)[1:-1].replace('\\"', '"').replace("`", "\\`").replace("${", "\\${"))
            else:
                p = p.args[0] if p.kind == "lib" and p.op == "str" and not isinstance(p.args[0].t, tuple) else p
                shown = isinstance(p.t, tuple) and p.t[0] != "cls"
                out.append("${" + (self.helper("show") + "(" + self.ex(p) + ")" if shown else self.ex(p)) + "}")
        return "`" + "".join(out) + "`", CLOSED

    def x_fixed(self, n):
        return self.ex(n.a, CLOSED if n.a.kind != "num" else 11) + ".toFixed(" + str(n.digits) + ")", CLOSED

    def x_list(self, n):
        return "[" + ", ".join(self.ex(x) for x in n.items) + "]", CLOSED

    def generic(self, word, t):
        return "new " + (self.type(t) if self.ts else word)

    def x_set(self, n):
        return self.generic("Set", n.t) + "(" + (self.x_list(n)[0] if n.items else "") + ")", CLOSED

    def x_dict(self, n):
        inside = ", ".join("[" + self.ex(k) + ", " + self.ex(v) + "]" for k, v in n.pairs)
        return self.generic("Map", n.t) + "(" + ("[" + inside + "]" if inside else "") + ")", CLOSED

    def x_comp(self, n):
        it = self.ex(n.iter, CLOSED)
        if is_text(n.iter.t):
            it = "[..." + it + "]"
        var = self.name(n.var)
        if n.test is not None:
            it += ".filter((" + var + ") => " + self.arrow_body(n.test) + ")"
        if n.e.kind == "name" and n.e.id == n.var:
            return it, CLOSED
        return it + ".map((" + var + ") => " + self.arrow_body(n.e) + ")", CLOSED

    def arrow_body(self, e):
        text = self.ex(e)
        return "(" + text + ")" if text.startswith("{") else text

    def x_index(self, n):
        self.index_note(n)
        if is_a(n.obj.t, "dict"):
            return self.ex(n.obj, CLOSED) + ".get(" + self.ex(n.i) + ")" + ("!" if self.ts else ""), CLOSED
        return super().x_index(n)

    def x_slice(self, n):
        n = counted_back(n)
        ends = [self.ex(n.lo) if n.lo is not None else "0"] + ([self.ex(n.hi)] if n.hi is not None else [])
        return self.ex(n.obj, CLOSED) + ".slice(" + ", ".join(ends if ends != ["0"] else []) + ")", CLOSED

    def x_superinit(self, n):
        return "super(" + self.called(n) + ")", CLOSED

    def x_supercall(self, n):
        return "super." + self.method_name(n.name) + "(" + self.called(n) + ")", CLOSED

    def method_name(self, word):
        return "toString" if word == "__str__" else self.name(word)

    # statements
    def s_decl(self, s):
        self.line("let " + self.name(s.name) + (": " + self.type(s.t) if self.ts else "") +
                  (" = " + self.ex(N("empty", type=s.t)) if self.ts and s.t not in (None, "any") and
                   not is_a(s.t, "cls") else "") + self.end)

    def s_assign(self, s):
        t = s.target
        if t.kind == "index" and is_a(t.obj.t, "dict"):
            return self.line(self.ex(t.obj, CLOSED) + ".set(" + self.ex(t.i) + ", " + self.ex(s.value) + ");")
        if not getattr(s, "declare", False):
            return self.line(self.ex(t) + " = " + self.ex(s.value) + ";")
        kind = self.types().get(t.id)
        bare = s.value.kind in ("list", "empty", "none") or kind is None
        hint = ": " + (self.type(kind) + (" | null" if s.value.kind == "none" or s.value.kind == "empty" and
                                          is_a(kind, "cls") else "")) if self.ts and bare else ""
        self.line(("const " if self.once(t.id) else "let ") + self.name(t.id) + hint + " = " + self.ex(s.value) + ";")

    def types(self):
        return self.f.vars if self.f is not None else self.p.vars

    def once(self, word):
        """Is it given a value only here? Then it is a const."""
        body = self.f.body if self.f is not None else self.p.top
        everywhere = body + ([g.body for g, _c in self.p.functions()] if word in self.p.globals else [])
        times = 0
        for n in walk(everywhere):
            if n.kind in ("assign", "aug") and n.target.kind == "name" and n.target.id == word:
                times += 1
            elif n.kind == "multi" and any(x.kind == "name" and x.id == word for x in n.targets):
                times += 2
        return times == 1

    def s_aug(self, s):
        t = s.target
        if t.kind == "index" and is_a(t.obj.t, "dict"):
            value = N("bin", op=s.op, a=t, b=s.value, t=t.t if t.t is not None else s.value.t, line=s.line)
            return self.line(self.ex(t.obj, CLOSED) + ".set(" + self.ex(t.i) + ", " + self.ex(value) + ");")
        if s.op in ("//", "quo", "%", "**", "<<", ">>"):
            value = N("bin", op=s.op, a=t, b=s.value, t=t.t, line=s.line)
            return self.line(self.ex(t) + " = " + self.ex(value) + ";")
        if is_num(s.value, 1) and s.op in ("+", "-") and not is_text(t.t):
            return self.line(self.ex(t) + s.op * 2 + ";")
        self.line(self.ex(t) + " " + {"rem": "%"}.get(s.op, s.op) + "= " + self.ex(s.value) + ";")

    def s_multi(self, s):
        self.line("[" + ", ".join(self.ex(t) for t in s.targets) + "] = [" + ", ".join(self.ex(v) for v in s.values)
                  + "];")

    def s_print(self, s):
        if self.source == "python" and any(x.t == "bool" for a in s.args for x in (a.parts if a.kind == "fmt" else [a])):
            self.note(s.line, "True and False print as true and false here", "print bool")
        if self.source in ("python", "java") and any(x.t == "float" for a in s.args for x in (
                a.parts if a.kind == "fmt" else [a])):
            self.note(s.line, "a number such as 3.0 prints as 3 here", "print float")
        shown = []
        for a in s.args:
            shown.append(self.helper("show") + "(" + self.ex(a) + ")" if isinstance(a.t, tuple) and a.t[0] != "cls"
                         else "String(" + self.ex(a) + ")" if is_a(a.t, "cls") else self.ex(a))
        if s.newline:
            return self.line("console.log(" + ", ".join(shown) + ");")
        one = shown[0] if len(shown) == 1 and is_text(s.args[0].t) else "String(" + shown[0] + ")" if len(shown) == 1 \
            else "[" + ", ".join(shown) + "].join(\" \")"
        self.line("process.stdout.write(" + one + ");")

    def s_raise(self, s):
        self.line("throw new Error(" + self.ex(s.value) + ");")

    def catch(self, s):
        if s.name and mentions(s.handler, s.name):
            word = self.spare("error")
            self.line("} catch (" + word + ") {")
            self.deep += 1
            self.line("const " + self.name(s.name) + " = " + ("(" + word + " as Error)" if self.ts else word) + ".message;")
            self.deep -= 1
        else:
            self.line("} catch {")
        self.block(s.handler)

    def hold(self, word, value, _t=None):
        self.line("const " + word + " = " + self.ex(value) + ";")

    def s_range(self, s):
        start, sign, stop, step = self.range_parts(s)
        v = self.name(s.var)
        self.line("for (let " + v + " = " + start + "; " + v + " " + sign + " " + stop + "; " + self.stepped(v, step) + ") {")
        self.block(s.body)
        self.line("}")

    def looped(self, word, body):
        return ("let " if word in assigned(body) else "const ") + self.name(word)

    def s_each(self, s):
        it = self.ex(s.iter, CLOSED) + (".keys()" if is_a(s.iter.t, "dict") else "")
        self.line("for (" + self.looped(s.var, s.body) + " of " + it + ") {")
        self.block(s.body)
        self.line("}")

    def s_enum(self, s):
        self.positive.add(s.var)
        it = self.ex(s.iter, CLOSED)
        it = "[..." + it + "]" if is_text(s.iter.t) else it
        self.line("for (const [" + self.name(s.var) + ", " + self.name(s.var2) + "] of " + it + ".entries()) {")
        self.block(s.body)
        self.line("}")

    def s_items(self, s):
        self.line("for (const [" + self.name(s.var) + ", " + self.name(s.var2) + "] of " + self.ex(s.iter, CLOSED) + ") {")
        self.block(s.body)
        self.line("}")

    # the program
    def params(self, f):
        out = []
        for q in f.params:
            text = self.name(q.name) + (": " + self.type(f.vars.get(q.name)) if self.ts else "")
            out.append(text + (" = " + self.ex(q.default) if q.default is not None else ""))
        return ", ".join(out)

    def program(self):
        for s in self.p.order:
            self.blank()
            self.before(s)
            if s.kind == "func":
                self.line("function " + self.name(s.name) + "(" + self.params(s) + ")" + self.back(s) + " {")
                self.body_of(s)
                self.line("}")
            else:
                self.klass(s)
        self.f, self.positive = None, set()
        self.blank()
        self.stmts(self.p.top)
        for code in reversed(self.add_helpers()):
            self.out[:0] = code.split("\n") + [""]
        return self.text()

    def back(self, f):
        return ": " + self.type(f.ret) if self.ts else ""

    def klass(self, c):
        self.line("class " + self.name(c.name) + (" extends " + self.name(c.base) if c.base else "") + " {")
        self.deep += 1
        if self.ts:
            for word, t in c.types.items():
                self.line(self.name(word) + ": " + self.type(t) + ";")
        for m in c.methods:
            self.blank()
            if m.kind == "bad":
                self.s_bad(m)
                continue
            self.before(m)
            word = "constructor" if m.init else self.method_name(m.name)
            self.line(word + "(" + self.params(m) + ")" + ("" if m.init else self.back(m)) + " {")
            if m.init and c.base and not any(n.kind == "superinit" for n in walk(m.body)):
                self.deep += 1
                self.line("super();")
                self.deep -= 1
            self.body_of(m)
            self.line("}")
        self.deep -= 1
        self.line("}")


# ---- Python ---------------------------------------------------------------------------------------

class Python(Writer):
    lang, comment, end = "python", "# ", ""
    reserved = frozenset("""False None True and as assert async await break class continue def del elif else except finally
for from global if import in is lambda nonlocal not or pass raise return try while with yield print len str int float list
dict set range sum min max sorted input abs round enumerate reversed any all ord chr bool type self math""".split())
    ops = {
        "len": "len($0)", "str": "str($0)", "toint": "int($0)", "tofloat": "float($0)", "abs": "abs($0)",
        "min": "min($0, $1)", "max": "max($0, $1)", "minl": "min($0)", "maxl": "max($0)", "suml": "sum($0)",
        "reversed": "@0[::-1]", "copy": "list($0)", "copy:dict": "dict($0)", "copy:set": "set($0)", "ord": "ord($0)",
        "chr": "chr($0)", "round": "round($0)", "floor": "math.floor($0)", "ceil": "math.ceil($0)",
        "floorf": "float(math.floor($0))", "ceilf": "float(math.ceil($0))", "roundhalfup": "math.floor(@0 + 0.5)",
        "trunc": "int($0)", "sqrt": "math.sqrt($0)", "powf": "math.pow($0, $1)", "fmod": "math.fmod($0, $1)",
        "pi": "math.pi", "e": "math.e", "input": "input($0)", "push": "@0.append($1)", "pop": "@0.pop()",
        "shift": "@0.pop(0)", "popat": "@0.pop($1)", "insert": "@0.insert($1, $2)", "removeval": "@0.remove($1)",
        "reverse": "@0.reverse()", "extend": "@0.extend($1)", "clear": "@0.clear()", "upper": "@0.upper()",
        "lower": "@0.lower()", "strip": "@0.strip()", "words": "@0.split()", "split": "@0.split($1)",
        "join": "@0.join($1)", "replace": "@0.replace($1, $2)", "startswith": "@0.startswith($1)",
        "endswith": "@0.endswith($1)", "find": "@0.find($1)", "indexof": "~index_of($0, $1)", "count": "@0.count($1)",
        "isdigit": "@0.isdigit()", "isalpha": "@0.isalpha()", "delkey": "@0.pop($1, None)", "setadd": "@0.add($1)",
        "setdel": "@0.discard($1)", "get": "@0.get($1)", "getor": "@0.get($1, $2)", "keys": "list($0)",
        "values": "list(@0.values())", "any": "any($0)", "all": "all($0)", "concat": "6|@0 + @1"}
    helpers = {
        "index_of": """def index_of(items, value):
    return items.index(value) if value in items else -1""",
        "trunc_div": """def trunc_div(a, b):
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q""",
        "trunc_mod": """def trunc_mod(a, b):
    return a - b * trunc_div(a, b)"""}

    def op_str(self, n):
        """str(True) is 'True'; everywhere else the text is 'true'."""
        return ("str(" + self.ex(n.args[0]) + ").lower()", CLOSED) if n.args[0].t == "bool" else None

    def co(self, n, t):
        """C# and the like turn 5 into 5.0 when the variable is a double; Python needs to be told."""
        if self.source in ("python", "javascript", "typescript") or t != "float" or not is_whole(n.t):
            return self.ex(n)
        if n.kind == "num":
            return n.text + ".0"
        if n.kind == "neg" and n.a.kind == "num":
            return "-" + n.a.text + ".0"
        return "float(" + self.ex(n) + ")"

    def x_bool(self, n):
        return "True" if n.value else "False", CLOSED

    def x_none(self, n):
        return "None", CLOSED

    def x_self(self, n):
        return "self", CLOSED

    def negate(self, inner):
        if inner.kind == "lib" and inner.op == "has":
            return self.ex(inner.args[1], 6) + " not in " + self.ex(inner.args[0], 6), 4
        return "not " + self.ex(inner, 3), 3

    def op_has(self, n):
        return self.ex(n.args[1], 6) + " in " + self.ex(n.args[0], 6), 4

    def op_repeat(self, n):
        return self.ex(n.args[0], 8) + " * " + self.ex(n.args[1], 8), 7

    def op_fill(self, n):
        v, count = n.args
        if v.kind == "lib" and v.op == "fill" or isinstance(v.t, tuple) and v.t[0] != "cls":
            return "[" + self.ex(v) + " for _ in range(" + self.ex(count) + ")]", CLOSED
        return "[" + self.ex(v) + "] * " + self.ex(count, 8), 7

    def op_sorted(self, n):
        return "sorted(" + self.ex(n.args[0]) + self.order(n, ", ") + ")", CLOSED

    def op_sort(self, n):
        return self.ex(n.args[0], CLOSED) + ".sort(" + self.order(n, "") + ")", CLOSED

    def order(self, n, sep):
        out = []
        if n.key is not None:
            out.append("key=lambda " + self.name(n.key.params[0]) + ": " + self.ex(n.key.body))
        if n.down:
            out.append("reverse=True")
        return sep + ", ".join(out) if out else ""

    def x_and(self, n):
        return self.ex(n.a, 2) + " and " + self.ex(n.b, 3), 2

    def x_or(self, n):
        return self.ex(n.a, 1) + " or " + self.ex(n.b, 2), 1

    def x_cond(self, n):
        return self.ex(n.a, 1) + " if " + self.ex(n.test, 1) + " else " + self.ex(n.b, 0), 0

    def compared(self, op, a, b, n):
        if b.kind == "none" and op in ("==", "!="):
            return self.ex(a, 6) + (" is None" if op == "==" else " is not None"), 4
        return super().compared(op, a, b, n)

    def divided(self, op, a, b, same):
        if op in ("quo", "rem") and not same:
            return self.helper("trunc_div" if op == "quo" else "trunc_mod") + "(" + self.ex(a) + ", " + self.ex(b) + ")", \
                CLOSED
        return self.ex(a, 7) + (" // " if op in ("//", "quo") else " % ") + self.ex(b, 8), 7

    def divided_float(self, op, a, b):
        if op == "quo":
            return "int(" + self.ex(a, 7) + " / " + self.ex(b, 8) + ")", CLOSED
        if op == "rem":
            return "math.fmod(" + self.ex(a) + ", " + self.ex(b) + ")", CLOSED
        return self.divided(op, a, b, True)

    def power(self, a, b):
        return self.ex(a, 10) + " ** " + self.ex(b, 8), 9

    def x_new(self, n):
        return self.name(n.type[1]) + "(" + self.passed(n, self.p.method(n.type[1], "__init__")) + ")", CLOSED

    def passed(self, n, f):
        return ", ".join(self.co(a, f.vars.get(q.name)) for a, q in zip(n.args, f.params)) if f is not None else ""

    def x_call(self, n):
        return self.name(n.name) + "(" + self.passed(n, self.p.funcs[n.name]) + ")", CLOSED

    def x_method(self, n):
        t = n.obj.t
        f = self.p.method(t[1], n.name) if is_a(t, "cls") else None
        if f is None:
            raise Cant("'." + n.name + "()' has no translation here", n.line)
        return self.ex(n.obj, CLOSED) + "." + self.name(n.name) + "(" + self.passed(n, f) + ")", CLOSED

    def x_superinit(self, n):
        f = self.p.method(self.f.owner_class.base, "__init__")
        return "super().__init__(" + self.passed(n, f) + ")", CLOSED

    def x_supercall(self, n):
        return "super()." + n.name + "(" + self.called(n) + ")", CLOSED

    def x_fmt(self, n):
        out = []
        for p in n.parts:
            if p.kind == "str":
                out.append(self.quote(p.value)[1:-1].replace("{", "{{").replace("}", "}}"))
                continue
            spec = ""
            if p.kind == "fixed":
                p, spec = p.a, ":." + str(p.digits) + "f"
            p = p.args[0] if p.kind == "lib" and p.op == "str" else p
            text = self.ex(p)
            if '"' in text or "\\" in text:
                if "'" in text or "\\" in text:                 # quotes inside quotes: join the pieces instead
                    return self.pieces(n)
                text = text.replace('"', "'")
            out.append("{" + (" " if text.startswith("{") else "") + text + spec + "}")
        return 'f"' + "".join(out) + '"', CLOSED

    def pieces(self, n):
        out = [self.ex(p, 7) if is_text(p.t) else "str(" + self.ex(p) + ")" for p in n.parts]
        return " + ".join(out), 6

    def x_fixed(self, n):
        return 'f"{' + self.ex(n.a).replace('"', "'") + ":." + str(n.digits) + 'f}"', CLOSED

    def x_list(self, n):
        t = n.t[1] if is_a(n.t, "list") else None
        return "[" + ", ".join(self.co(x, t) for x in n.items) + "]", CLOSED

    def x_set(self, n):
        return ("{" + ", ".join(self.ex(x) for x in n.items) + "}") if n.items else "set()", CLOSED

    def x_dict(self, n):
        t = n.t[2] if is_a(n.t, "dict") else None
        return "{" + ", ".join(self.ex(k) + ": " + self.co(v, t) for k, v in n.pairs) + "}", CLOSED

    def x_span(self, n):
        return self.ranged(n), CLOSED

    def ranged(self, s):
        step = whole(s.step)
        if step == 1:
            start = "" if is_num(s.start, 0) else self.ex(s.start) + ", "
            return "range(" + start + self.ex(s.stop) + ")"
        return "range(" + self.ex(s.start) + ", " + self.ex(s.stop) + ", " + self.ex(s.step) + ")"

    def x_comp(self, n):
        it = self.ex(n.iter, 1)
        if n.e.kind == "name" and n.e.id == n.var and n.test is None:
            return "list(" + it + ")", CLOSED
        return "[" + self.ex(n.e) + " for " + self.name(n.var) + " in " + it + \
            (" if " + self.ex(n.test, 1) if n.test is not None else "") + "]", CLOSED

    def x_slice(self, n):
        n = counted_back(n)
        return self.ex(n.obj, CLOSED) + "[" + (self.ex(n.lo) if n.lo is not None and not is_num(n.lo, 0) else "") + ":" + \
            (self.ex(n.hi) if n.hi is not None else "") + "]", CLOSED

    # statements
    def block(self, body):
        self.deep += 1
        mark = len(self.out)
        self.stmts(body)
        if not any(l.strip() and not l.strip().startswith("#") for l in self.out[mark:]):
            self.line("pass")
        self.deep -= 1

    def test(self, n):
        return self.ex(n)

    def s_assign(self, s):
        t = s.target
        kind = t.t if t.kind != "name" else (self.f.vars if self.f is not None and t.id in self.f.vars else
                                             self.p.vars).get(t.id)
        self.line(self.ex(t) + " = " + self.co(s.value, kind))

    def s_ret(self, s):
        if self.f is None:
            raise Cant("return outside a function", s.line)
        self.line("return" + (" " + self.co(s.value, self.f.ret) if s.value is not None else ""))

    def s_aug(self, s):
        t = s.target
        if s.op in ("quo", "rem"):
            value = N("bin", op=s.op, a=t, b=s.value, t=t.t, line=s.line)
            text = self.ex(value)
            for sign in ("//", "%"):
                if text == self.ex(t) + " " + sign + " " + self.ex(s.value):
                    return self.line(self.ex(t) + " " + sign + "= " + self.ex(s.value))
            return self.line(self.ex(t) + " = " + text)
        self.line(self.ex(t) + " " + s.op + "= " + self.ex(s.value))

    def s_multi(self, s):
        self.line(", ".join(self.ex(t) for t in s.targets) + " = " + ", ".join(self.ex(v) for v in s.values))

    def s_print(self, s):
        shown = [x.t for a in s.args for x in (a.parts if a.kind == "fmt" else [a])]
        if "bool" in shown:
            self.note(s.line, "true and false print as True and False here", "print bool")
        if "float" in shown and self.source != "java":
            self.note(s.line, "a number such as 3 prints as 3.0 here when it can have a fraction", "print float")
        self.line("print(" + ", ".join([self.ex(a) for a in s.args] + ([] if s.newline else ['end=""'])) + ")")

    def s_raise(self, s):
        self.line("raise " + (s.error or "Exception") + "(" + self.ex(s.value) + ")")

    def s_if(self, s):
        word = "if "
        while True:
            self.line(word + self.ex(s.test) + ":")
            self.block(s.body)
            if len(s.orelse) == 1 and s.orelse[0].kind == "if":
                word, s = "elif ", s.orelse[0]
                continue
            break
        if s.orelse:
            self.line("else:")
            self.block(s.orelse)

    def headed(self, text, body):
        self.line(text + ":")
        self.block(body)

    def s_while(self, s):
        self.headed("while " + self.ex(s.test), s.body)

    def s_range(self, s):
        if self.above_zero(s.start) and (whole(s.step) or 1) > 0:
            self.positive.add(s.var)
        self.headed("for " + self.name(s.var) + " in " + self.ranged(s), s.body)

    def s_each(self, s):
        self.headed("for " + self.name(s.var) + " in " + self.ex(s.iter), s.body)

    def s_enum(self, s):
        self.positive.add(s.var)
        self.headed("for " + self.name(s.var) + ", " + self.name(s.var2) + " in enumerate(" + self.ex(s.iter) + ")", s.body)

    def s_items(self, s):
        self.headed("for " + self.name(s.var) + ", " + self.name(s.var2) + " in " + self.ex(s.iter, CLOSED) + ".items()",
                    s.body)

    def s_try(self, s):
        self.headed("try", s.body)
        if s.caught:
            used = s.name and mentions(s.handler, s.name)
            word = self.spare("error") if used else ""
            self.line("except Exception" + (" as " + word if used else "") + ":")
            if used:
                self.deep += 1
                self.line(self.name(s.name) + " = str(" + word + ")")
                self.deep -= 1
            self.block(s.handler)
        if s.final:
            self.headed("finally", s.final)

    # the program
    def function(self, f, method=False):
        params = ["self"] if method else []
        for q in f.params:
            params.append(self.name(q.name) + ("=" + self.co(q.default, f.vars.get(q.name)) if q.default is not None
                                               else ""))
        self.line("def " + (f.name if f.name.startswith("__") else self.name(f.name)) + "(" + ", ".join(params) + "):")
        if f.sets:
            self.deep += 1
            self.line("global " + ", ".join(self.name(w) for w in sorted(f.sets)))
            self.deep -= 1
        self.body_of(f)

    def program(self):
        for s in self.p.order:
            if self.out:
                self.out += ["", ""]
            self.before(s)
            if s.kind == "func":
                self.function(s)
                continue
            self.line("class " + self.name(s.name) + ("(" + self.name(s.base) + ")" if s.base else "") + ":")
            self.deep += 1
            for i, m in enumerate(s.methods):
                if i:
                    self.out.append("")
                if m.kind == "bad":
                    self.s_bad(m)
                else:
                    self.before(m)
                    self.function(m, True)
            if not any(m.kind == "func" for m in s.methods):
                self.line("pass")
            self.deep -= 1
        if self.out:
            self.out += ["", ""]
        self.f, self.positive = None, set()
        self.stmts(self.p.top)
        for code in reversed(self.add_helpers()):
            self.out[:0] = code.split("\n") + ["", ""]
        if any("math." in re.sub(r'"(\\.|[^"\\])*"', "", l.split("# ")[0]) or "math." in l and l.count('f"')
               for l in self.out):
            self.out[:0] = ["import math", ""]
        return self.text()

    def text(self):
        while self.out and not self.out[-1]:
            self.out.pop()
        out = []
        for l in self.out:
            if l or len(out) < 2 or out[-1] or out[-2]:
                out.append(l)
        while out and not out[0]:
            out.pop(0)
        return "\n".join(out) + "\n"
