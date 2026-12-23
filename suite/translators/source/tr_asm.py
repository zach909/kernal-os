"""Writes x86-64 assembly for KOS: GNU as, Intel spelling, no C library, only ``syscall``.

How the result works, so that a person can read it:

* Every value is 8 bytes and is left in rax; a decimal number is worked out in xmm0. A value that has to wait is
  pushed. Variables of a function are at [rbp - n], what it was given at [rbp + n], and the comment at its top says
  which is which; variables of the whole program have a name (var_total).
* What a function is given is pushed in order, and the function takes it off the stack again (ret 16).
* The helper routines (rt_...) take rdi, rsi, rdx, rcx and give back rax, like every Linux library. Only the ones the
  program uses are written, below it.
* An object is the address of its class's table and then its fields. try is a frame of four values that rt_frame
  points at; an error jumps to the nearest one, and with none it is printed and the program stops with 1.
* Above every piece stands the line it came from."""

import re

from tr_runtime import PARTS
from tr_tree import Cant, N, assigned, cant, ends, is_a, is_number, is_text, is_whole, names_in, string, walk, whole
from tr_write import Writer, counted_back

STYLES = {"python": 0, "javascript": 1, "typescript": 1, "java": 2, "cpp": 3, "csharp": 4, "go": 5}
FLIP = {"==": "==", "!=": "!=", "<": ">", ">": "<", "<=": ">=", ">=": "<="}
OPPOSITE = {"==": "!=", "!=": "==", "<": ">=", ">": "<=", "<=": ">", ">=": "<"}
JUMP = {"==": "je", "!=": "jne", "<": "jl", ">": "jg", "<=": "jle", ">=": "jge"}
JUMP_REAL = {"<": "jb", ">": "ja", "<=": "jbe", ">=": "jae"}
SET = {"==": "sete", "!=": "setne", "<": "setl", ">": "setg", "<=": "setle", ">=": "setge"}
SUMS = {"+": "add", "-": "sub", "*": "imul", "&": "and", "|": "or", "^": "xor"}
REAL_SUMS = {"+": "addsd", "-": "subsd", "*": "mulsd", "/": "divsd"}
WAYS = ("rdi", "rsi", "rdx", "rcx")
MOST = 400_000                            # lines: a small program cannot be made to fill the memory
LAST = "0x7fffffffffffffff"               # "up to the end" for a slice

# shared operation -> (routine, what each value is, "" or "real": the answer is a decimal number)
# v as it is, i a whole number, f a decimal, s text, e one thing of the list or set or a key of the dictionary,
# d the description of such a thing, w a value of the dictionary; -1, 0, 1 a plain number
CALLS = {
    "len": ("rt_length", "v"), "ord": ("rt_ord", "s"), "chr": ("rt_chr", "i"),
    "round": ("rt_round", "f"), "roundhalfup": ("rt_round_up", "f"), "trunc": ("rt_whole", "f"),
    "floorf": ("rt_floor", "f"), "ceilf": ("rt_ceil", "f"), "sqrt": ("rt_sqrt", "f"), "powf": ("rt_pow", "ff"),
    "fmod": ("rt_fmod", "ff"), "input": ("rt_input", "s"),
    "push": ("rt_push", "ve"), "pop": ("rt_take_last", "v"), "shift": ("rt_take", "v0"), "popat": ("rt_take", "vi"),
    "insert": ("rt_insert", "vie"), "removeval": ("rt_remove", "ved"), "reverse": ("rt_list_turn", "v"),
    "minl": ("rt_best", "vd-"), "maxl": ("rt_best", "vd1"),
    "clear:list": ("rt_list_clear", "v"), "clear": ("rt_map_clear", "v"),
    "copy:list": ("rt_list_copy", "v"), "copy": ("rt_map_copy", "vd"), "reversed:str": ("rt_text_back", "s"),
    "upper": ("rt_upper", "s"), "lower": ("rt_lower", "s"), "strip": ("rt_strip", "s"), "words": ("rt_words", "s"),
    "split": ("rt_split", "ss"), "join": ("rt_join", "sv"), "replace": ("rt_replace", "sss"),
    "startswith": ("rt_starts", "ss"), "endswith": ("rt_ends", "ss"), "find": ("rt_find", "ss"),
    "indexof": ("rt_index_must", "ved"), "count:str": ("rt_text_count", "ss"), "count:list": ("rt_list_count", "ved"),
    "isdigit": ("rt_digits", "s"), "isalpha": ("rt_alphas", "s"), "repeat": ("rt_repeat", "si"),
    "has:str": ("rt_text_has", "ss"), "has:list": ("rt_list_has", "ved"), "has": ("rt_map_has", "ved"),
    "get": ("rt_at_or", "ved0"), "getor": ("rt_at_or", "vedw"), "keys": ("rt_keys", "vd"), "values": ("rt_values", "vd"),
    "delkey": ("rt_drop", "ved"), "setdel": ("rt_drop", "ved"), "setadd": ("rt_put", "ve0d"),
    "toint:str": ("rt_read_whole", "s"), "tofloat:str": ("rt_read_real", "s"), "concat": ("rt_list_add", "vv")}


def plain(text):
    """Text that can stand in a comment: it cannot end the line."""
    text = "".join(ch if ch.isprintable() else " " for ch in text.expandtabs(4)).rstrip()
    return "." + text if text[:1].isdigit() else text       # "# 12" would mean a line number to the assembler


class Asm(Writer):
    lang, comment, end, typed = "asm", "# ", "", True

    def __init__(self, prog, source):
        super().__init__(prog, source)
        self.small = source in ("java", "cpp", "csharp")           # int is 32 bits and wraps around
        self.strict = source in ("python", "javascript", "typescript")    # numbers there do not wrap: stop instead
        self.script = source in ("javascript", "typescript")
        self.texts, self.numbers, self.kinds, self.labels = {}, {}, {}, {}
        self.needs, self.count, self.places, self.room = [], 0, {}, 0
        self.around, self.loops, self.said, self.origin = [], [], 0, prog.text.split("\n")
        self.done, self.written = "", set()

    # -- lines and names --
    def op(self, *lines):
        if len(self.out) > MOST:
            raise Cant("this program gets too long in assembly")
        self.out += ["    " + l for l in lines]

    def at(self, label):
        self.out.append(label + ":")

    def label(self, word):
        self.count += 1
        return ".L" + word + "_" + str(self.count)

    def known(self, prefix, word):
        """The label of a function, class, method or variable: always the same one, never one of something else's."""
        key = (prefix, word)
        if key not in self.labels:
            safe = prefix + "_" + "".join(c if c.isascii() and (c.isalnum() or c == "_") else "_" for c in word)
            new, n = safe, 2
            while new in self.labels.values():
                new, n = safe + "_" + str(n), n + 1
            self.labels[key] = new
        return self.labels[key]

    def rt(self, word):
        if word not in self.needs:
            self.needs.append(word)
        return word

    def run(self, word):
        self.op("call " + self.rt(word))

    def text_at(self, value):
        """The label of a text that is written in the program."""
        return self.texts.setdefault(value, "text_" + str(len(self.texts) + 1))

    def number(self, text):
        """The label of a decimal number: its text, or (top, low) for a sum Go works out before it rounds."""
        if isinstance(text, tuple):
            return self.numbers.setdefault(text, "number_" + str(len(self.numbers) + 1))
        text = text.lower().rstrip("fdl.") or "0"
        return self.numbers.setdefault(text, "number_" + str(len(self.numbers) + 1))

    # -- types --
    def kind(self, t, line=0):
        """The description of a type, in the letters runtime.c explains."""
        if isinstance(t, tuple) and t[0] != "cls":
            return {"list": "L", "set": "S", "dict": "D"}[t[0]] + "".join(self.kind(x, line) for x in t[1:])
        if isinstance(t, tuple):
            return "o"
        got = {"int": "i", "long": "i", "float": "f", "bool": "b", "str": "s", "char": "s"}.get(t)
        if got is None:
            raise Cant("nothing in the program shows what kind of value this is" if t != "any" else
                       "a value that can be of different kinds", line)
        return got

    def kind_at(self, t, line=0):
        word = self.kind(t, line)
        return self.kinds.setdefault(word, "kind_" + word)

    def fits(self, n, t):
        """Can this value go where a ``t`` is expected, just as it is?"""
        if n.kind == "num" and n.t is None:
            n.t = "int" if n.text.isdigit() else "float"
        if n.t == t or n.kind in ("none", "empty") or t is None:
            return True
        return self.matches(n.t, t) or n.t == "null"

    def matches(self, a, b):
        """Is everything of type ``a`` also a ``b``? (A Dog is an Animal; an Animal need not be a Dog.)"""
        if isinstance(a, tuple) and isinstance(b, tuple) and a[0] == b[0]:
            if a[0] == "cls":
                return b[1] in [c.name for c in self.p.class_line(a[1])]
            return all(self.matches(x, y) for x, y in zip(a[1:], b[1:]))
        return a == b is not None or is_whole(a) and is_whole(b) or is_text(a) and is_text(b)

    def fit(self, n, t):
        """The expression in rax, made to fit a variable of this type."""
        if isinstance(t, tuple) and t[0] != "cls":
            self.push_down(n, t)
        if t in ("any", "null") or t is None and n.t in ("any", None):
            self.kind(t, n.line)
        if t == "float" and is_whole(n.t) and self.source == "python" and n.kind not in ("num", "neg"):
            self.note(n.line, "a value that is sometimes a whole number and sometimes a decimal one is always a decimal "
                      "one here, so 3 may print as 3.0", "3 as 3.0")
        if n.kind == "none":
            if is_number(t) or t == "bool":
                raise Cant("None (null) in a place that holds a " + ("true or false value" if t == "bool" else "number"),
                           n.line)
            return self.op("xor eax, eax")
        if n.kind == "cond":
            return self.choose(n, t)
        if t == "float":
            self.real(n)
            return self.op("movq rax, xmm0")
        if is_whole(t) and n.t == "float":
            self.call("rt_whole", [(n, "float")])
        elif is_whole(t) and n.t == "bool":
            self.ex(n)
        elif not self.fits(n, t):
            raise Cant("one kind of value in a place that holds another", n.line)
        else:
            self.ex(n)
        if t == "int" and self.small and n.t in ("long", "float") and n.kind != "num":
            self.op("cdqe")

    def push_down(self, n, t):
        """[] takes its type from where it goes."""
        if n.kind in ("list", "dict", "set", "empty") or n.kind == "lib" and n.op == "fill":
            n.t = t
            if n.kind == "empty":
                n.type = t
            inner = n.items if n.kind in ("list", "set") else [v for _k, v in n.pairs] if n.kind == "dict" else \
                n.args[:1] if n.kind == "lib" else []
            for x in inner:
                if isinstance(t[-1], tuple) and t[-1][0] != "cls":
                    self.push_down(x, t[-1])
        if n.kind == "cond":
            for x in (n.a, n.b):
                self.push_down(x, t)

    # -- where variables are --
    def temp(self):
        """A new place on the stack for something the program itself has no name for."""
        self.room += 1
        return "[rbp - " + str(8 * self.room) + "]"

    def place(self, word):
        if word in self.places:
            return self.places[word]
        if word in self.p.globals and (self.f is None or word in self.f.free):
            return "[rip + " + self.known("var", word) + "]"
        self.places[word] = self.temp()
        return self.places[word]

    def var_type(self, word):
        if self.f is not None and word in self.f.vars and word not in self.f.free:
            return self.f.vars[word]
        return self.p.vars.get(word)

    def simple(self, n, t=None):
        """What stands for this value inside an instruction (5, [rbp - 8]), or '' when it takes work."""
        if getattr(n, "shorter", False):
            return ""
        if n.kind == "num" and n.text.isdigit() and t != "float":
            return n.text if int(n.text) < 2 ** 31 else ""
        if n.kind == "neg" and n.a.kind == "num" and n.a.text.isdigit() and t != "float":
            return "-" + n.a.text if int(n.a.text) <= 2 ** 31 else ""
        if n.kind == "bool":
            return "1" if n.value else "0"
        if n.kind == "name" and (t != "float" or n.t == "float"):
            return "qword ptr " + self.place(n.id)
        if t == "float" and n.kind == "num":
            return "qword ptr [rip + " + self.number(n.text) + "]"
        return ""

    def held(self, n):
        """This value under a name of its own, so that it can be used twice but is worked out once."""
        if n.kind in ("name", "self", "num", "str", "bool"):
            return n
        spot = self.temp()
        self.fit(n, n.t)
        self.op("mov " + spot + ", rax")
        word = " held " + str(self.room)
        self.places[word] = spot
        return N("name", id=word, t=n.t, line=n.line)

    # -- calling the helper routines --
    def call(self, routine, args):
        """args: (node, type), or a text such as '0' or '=kind_s' (an address)."""
        waiting, last = [], None
        for i, a in enumerate(args):
            if isinstance(a, str) or self.quick(a[0], a[1]):
                continue
            if last is not None:
                self.op("push rax")
                waiting.append(last)
            self.fit(*a)
            last = i
        if last is not None:
            self.op("mov " + WAYS[last] + ", rax")
        for i in reversed(waiting):
            self.op("pop " + WAYS[i])
        for i, a in enumerate(args):
            if isinstance(a, str):
                self.op("lea " + WAYS[i] + ", [rip + " + a[1:] + "]" if a[0] == "=" else self.put_in(WAYS[i], a))
            elif self.quick(a[0], a[1]):
                self.load(WAYS[i], a[0], a[1])
        self.run(routine)

    def put_in(self, way, text):
        if text == "0":
            return "xor e" + way[1:] + ", e" + way[1:]
        return "mov " + (way if not text.isdigit() else "e" + way[1:]) + ", " + text

    def quick(self, n, t):
        """Can this be put in a register at the last moment, without touching any other?"""
        if n.kind == "str":
            return is_text(t) or t is None
        if getattr(n, "shorter", False) or n.kind in ("num", "neg", "bool", "self") and not self.as_it_is(n, t):
            return False
        if n.kind == "name":
            here = self.var_type(n.id) if n.id[0] != " " else n.t
            return not (t == "float" and n.t != "float" or is_whole(t) and n.t not in ("int", "bool") or
                        t == "int" and here == "long") and self.fits_quickly(n, t) and \
                not self.place(n.id).startswith("[rip")
        return n.kind == "self" or n.kind in ("num", "neg", "bool") and self.simple(n, t) != "" and \
            (t != "float" or n.kind == "num")

    def as_it_is(self, n, t):
        """Is a plain value written in the program one that a place for a ``t`` can hold?"""
        return self.fits(n, t) or is_whole(t) and n.t == "bool" or t == "float" and is_whole(n.t)

    def fits_quickly(self, n, t):
        return n.t == t or self.fits(n, t)

    def load(self, way, n, t):
        if n.kind == "str":
            self.op("lea " + way + ", [rip + " + self.text_at(n.value) + "]")
        elif n.kind == "self":
            self.op("mov " + way + ", " + self.me())
        else:
            self.op(self.put_in(way, self.simple(n, t).replace("qword ptr ", "")))

    # -- expressions: the value is left in rax --
    def ex(self, n, need=0):
        getattr(self, "x_" + n.kind, self.x_other)(n)
        if getattr(n, "shorter", False):                      # (int) of a long
            self.op("cdqe")

    def x_num(self, n):
        if n.t == "float" or not n.text.isdigit():
            return self.op("mov rax, [rip + " + self.number(n.text) + "]")
        if int(n.text) >= 2 ** 63:
            raise Cant("a whole number past 64 bits", n.line)
        self.op(self.put_in("rax", n.text) if int(n.text) < 2 ** 31 else "mov rax, " + n.text)

    def x_str(self, n):
        self.op("lea rax, [rip + " + self.text_at(n.value) + "]")

    def x_bool(self, n):
        self.op("mov eax, 1" if n.value else "xor eax, eax")

    def x_none(self, n):
        self.op("xor eax, eax")

    def x_name(self, n):
        self.op("mov rax, " + self.place(n.id))

    def x_self(self, n):
        self.op("mov rax, " + self.me())

    def me(self):
        """Where the object a method belongs to is."""
        if "self" not in self.places:
            raise Cant("this (self) outside a class")
        return self.places["self"]

    def x_empty(self, n):
        t = n.type
        if is_text(t):
            return self.x_str(N("str", value=""))
        if is_a(t, "list"):
            return self.call("rt_list", ["0"])
        if is_a(t, "dict") or is_a(t, "set"):
            return self.run("rt_map")
        self.op("xor eax, eax")                               # 0, 0.0, false and nothing are all zeros

    def x_neg(self, n):
        if n.t == "float":
            return self.from_real(n)
        self.ex(n.a)
        self.op("neg rax")
        self.wrapped(n)

    def x_inv(self, n):
        self.ex(n.a)
        self.op("not rax")
        if self.script:
            self.op("cdqe")

    def wrapped(self, n):
        """What the language does when a whole number gets too large."""
        if n.t == "int" and self.small:
            self.op("cdqe")
        elif self.strict:
            self.op("jo " + self.rt("rt_overflow"))

    def from_real(self, n):
        self.real(n)
        self.op("movq rax, xmm0")

    def real(self, n):
        """A decimal number, left in xmm0."""
        n_t = n.t
        if n.kind == "num":
            return self.op("movsd xmm0, [rip + " + self.number(n.text) + "]")
        if n.kind == "bin" and self.source == "go" and n_t == "float" and exact(n) is not None:
            return self.op("movsd xmm0, [rip + " + self.number(exact(n)) + "]")
        if n.kind == "neg":
            self.real(n.a)
            return self.op("movq rax, xmm0", "btc rax, 63", "movq xmm0, rax")
        if n.kind == "bin" and n.op in REAL_SUMS and n_t == "float" and not (
                n.op == "/" and self.source == "python" and not (n.b.kind == "num" and n.b.text.strip("0.e") != "")):
            self.pair(n.a, n.b)
            return self.op(REAL_SUMS[n.op] + " xmm0, " + self.second)
        if n.kind == "name" and n_t == "float":
            return self.op("movsd xmm0, " + self.place(n.id))
        if n.kind == "cond":
            self.choose(n, "float")
            return self.op("movq xmm0, rax")
        if is_whole(n_t) or n_t == "bool":
            self.ex(n)
            return self.op("cvtsi2sd xmm0, rax")
        if n_t != "float":
            raise Cant("a sum with a value of unknown type", n.line)
        self.ex(n)
        self.op("movq xmm0, rax")

    def pair(self, a, b):
        """Two decimal numbers: the first in xmm0, the second is ``self.second``."""
        spot = self.simple(b, "float")
        if spot:
            self.real(a)
        else:
            self.real(a)
            self.op("sub rsp, 8", "movsd [rsp], xmm0")
            self.real(b)
            self.op("movapd xmm1, xmm0", "movsd xmm0, [rsp]", "add rsp, 8")
        self.second = spot or "xmm1"

    def two(self, a, b):
        """Two whole numbers (or addresses): the first in rax, the second is what this gives back."""
        spot = self.simple(b)
        if spot:
            self.ex(a)
            return spot
        self.ex(a)
        self.op("push rax")
        self.ex(b)
        self.op("mov rcx, rax", "pop rax")
        return "rcx"

    def x_bin(self, n):
        op, a, b = n.op, n.a, n.b
        if op == "+" and n.t == "str":
            return self.call("rt_join2", [(a, "str"), (b, "str")])
        if op == "+" and is_a(n.t, "list"):
            return self.call("rt_list_add", [(a, n.t), (b, n.t)])
        for x in (a, b):
            if not is_number(x.t) and x.t != "bool":
                raise Cant("a sum with a value that is not a number (or of unknown type)", n.line)
        both = a.t != "float" and b.t != "float"
        if op == "**":
            if both and n.t != "float":
                self.call("rt_power", [(a, "int"), (b, "int")])
            else:
                self.call("rt_pow", [(a, "float"), (b, "float")])
            return
        if op == "/":
            if self.source == "python" and not (b.kind == "num" and b.text.strip("0.e") != ""):
                return self.call("rt_divide", [(a, "float"), (b, "float")])
            return self.from_real(N("bin", op=op, a=a, b=b, t="float", line=n.line))
        if op in ("//", "%", "quo", "rem", "rest"):
            return self.divided(n, op, a, b, both)
        if op in ("<<", ">>"):
            return self.shifted(n, op, a, b)
        if n.t == "float":
            return self.from_real(n)
        if not both:
            raise Cant("bits of a number that is not whole", n.line)
        self.op(SUMS[op] + " rax, " + self.two(a, b))
        if op in "+-*":
            self.wrapped(n)
        elif self.script:
            self.op("cdqe")

    def divided(self, n, op, a, b, both):
        if not both:
            if op in ("//", "quo"):
                self.call("rt_divide", [(a, "float"), (b, "float")])
                self.op("mov rdi, rax")
                return self.run("rt_floor" if op == "//" else "rt_cut")
            return self.call("rt_floormod_f" if op == "%" else "rt_fmod", [(a, "float"), (b, "float")])
        by = whole(b)
        if by is not None and 0 < by < 2 ** 31:                       # a plain number: divide right here
            self.ex(a)
            self.op("cqo", "mov ecx, " + str(by), "idiv rcx")
            if op == "//":
                self.op("sar rdx, 63", "add rax, rdx")                 # a rest below zero: one lower
            elif op == "%":
                self.op("mov rax, rdx", "sar rdx, 63", "and rdx, rcx", "add rax, rdx")
            elif op != "quo":
                self.op("mov rax, rdx")
            return
        self.call({"//": "rt_floordiv", "%": "rt_floormod", "quo": "rt_quo"}.get(op, "rt_rem"), [(a, a.t), (b, b.t)])
        if n.t == "int" and self.small:
            self.op("cdqe")

    def shifted(self, n, op, a, b):
        if "float" in (a.t, b.t):
            raise Cant("bits of a number that is not whole", n.line)
        if self.small and n.t == "int":
            by = self.two(a, b)
            if by != "rcx":
                self.op("mov rcx, " + by)
            return self.op(("shl" if op == "<<" else "sar") + " eax, cl", "cdqe")
        self.call("rt_left" if op == "<<" else "rt_right", [(a, a.t), (b, b.t)])

    # -- true and false --
    def x_cmp(self, n):
        self.yes_or_no(n)

    x_and = x_or = x_not = x_cmp

    def yes_or_no(self, n):
        if n.kind == "not":
            self.ex(n.a)
            return self.op("xor eax, 1")
        if n.kind == "cmp":
            how = self.compare(n)
            if how in SET:
                return self.op(SET[how] + " al", "movzx eax, al")
        else:
            how = ""
        no, over = self.label("no"), self.label("on")
        if how:
            self.jump(how, no, False)
        else:
            self.branch(n, no, False)
        self.op("mov eax, 1", "jmp " + over)
        self.at(no)
        self.op("xor eax, eax")
        self.at(over)

    def branch(self, n, label, want):
        """Go to the label when the test is ``want``; otherwise just go on."""
        if n.kind == "bool":
            if n.value == want:
                self.op("jmp " + label)
        elif n.kind == "not":
            self.branch(n.a, label, not want)
        elif n.kind in ("and", "or"):
            if (n.kind == "and") == want:                       # both have to be right: one wrong one skips
                skip = self.label("skip")
                self.branch(n.a, skip, not want)
                self.branch(n.b, label, want)
                self.at(skip)
            else:
                self.branch(n.a, label, want)
                self.branch(n.b, label, want)
        elif n.kind == "cmp":
            self.jump(self.compare(n), label, want)
        else:
            self.ex(n)
            self.op("test rax, rax", ("jnz " if want else "jz ") + label)

    def jump(self, how, label, want):
        if how in SET:
            return self.op(JUMP[how if want else OPPOSITE[how]] + " " + label)
        how = how[5:]                                           # decimal numbers: "not a number" is never equal or less
        if how in ("==", "!="):
            if (how == "==") != want:
                return self.op("jne " + label, "jp " + label)
            skip = self.label("skip")
            self.op("jp " + skip, "je " + label)
            return self.at(skip)
        self.op({True: JUMP_REAL[how], False: {"<": "jae", ">": "jbe", "<=": "ja", ">=": "jb"}[how]}[want] + " " + label)

    def compare(self, n):
        """Do the comparison. -> how the flags have to be read: '<', or 'real <' for decimal numbers"""
        op, a, b = n.op, n.a, n.b
        if a.kind == "none":
            op, a, b = FLIP[op], b, a
        if b.kind == "none":
            if a.kind == "lib" and a.op == "get":               # is there such a key?
                self.ex(N("lib", op="has", args=a.args, t="bool", line=a.line))
                self.op("test rax, rax")
            elif is_number(a.t) or a.t == "bool":
                self.op("cmp rsp, 0")                           # a number is never nothing
            else:
                self.ex(a)
                self.op("test rax, rax")
            return op
        if a.t == "float" or b.t == "float":
            for x in (a, b):
                if not is_number(x.t) and x.t != "bool":
                    raise Cant("comparing a number with something else", n.line)
            if op in ("<", "<="):                               # turned round, so that "not a number" says no
                op, a, b = FLIP[op], b, a
            self.pair(a, b)
            self.op("ucomisd xmm0, " + self.second)
            return "real " + op
        if (is_whole(a.t) or a.t == "bool") and (is_whole(b.t) or b.t == "bool"):
            spot = self.two(a, b)
            self.op("cmp rax, " + spot)
            return op
        if is_text(a.t) and is_text(b.t):
            if op in ("==", "!="):
                self.call("rt_text_same", [(a, "str"), (b, "str")])
                self.op("test rax, rax")
                return OPPOSITE[op]
            self.call("rt_text_order", [(a, "str"), (b, "str")])
            self.op("cmp rax, 0")
            return op
        if isinstance(a.t, tuple) and isinstance(b.t, tuple) and a.t[0] == b.t[0]:
            if a.t[0] == "cls" or self.script or self.source == "csharp":
                if op not in ("==", "!="):
                    raise Cant("which of two objects is larger", n.line)
                self.op("cmp rax, " + self.two(a, b))
                return op
            if not self.fits(b, a.t):
                raise Cant("comparing lists of different kinds", n.line)
            if op in ("==", "!="):
                self.call("rt_same", [(a, a.t), (b, a.t), "=" + self.kind_at(a.t, n.line)])
                self.op("test rax, rax")
                return OPPOSITE[op]
            if a.t[0] != "list":
                raise Cant("which of two of these is larger", n.line)
            self.call("rt_order", [(a, a.t), (b, a.t), "=" + self.kind_at(a.t, n.line)])
            self.op("cmp rax, 0")
            return op
        raise Cant("comparing two different kinds of values", n.line)

    def x_cond(self, n):
        self.choose(n, n.t)

    def choose(self, n, t):
        other, over = self.label("else"), self.label("on")
        self.branch(n.test, other, False)
        self.fit(n.a, t)
        self.op("jmp " + over)
        self.at(other)
        self.fit(n.b, t)
        self.at(over)

    # -- text, lists, dictionaries --
    def part(self, t):
        return t[1] if isinstance(t, tuple) and t[0] != "cls" else "str"

    def x_lib(self, n):
        own = getattr(self, "op_" + n.op, None)
        if own is not None:
            return own(n)
        t = n.args[0].t if n.args else None
        sort = "str" if is_text(t) else t[0] if isinstance(t, tuple) else ""
        way = CALLS.get(n.op + ":" + sort) or CALLS.get(n.op)
        if way is None:
            raise Cant("no translation for '" + n.op + "' in assembly", n.line)
        routine, args, values = way[0], [], list(n.args)
        if n.op == "len" and sort == "str" or n.op == "reversed":
            self.letters(n)
        if routine in ("rt_drop", "rt_index_must") and self.source == "python" and not (n.op == "setdel"):
            routine = {"rt_drop": "rt_drop_must"}.get(routine, routine)
        if n.op == "get" and not (isinstance(n.t, tuple) or n.t == "str"):
            self.note(n.line, "get of a key that is not there: a number cannot be None (undefined) here, so it stops with "
                      "an error", "get")
            return self.x_index(N("index", obj=n.args[0], i=n.args[1], t=n.t, line=n.line))
        for ch in way[1]:
            if ch == "d":
                args.append("=" + self.kind_at(self.part(t), n.line))
            elif ch in "01":
                args.append(ch)
            elif ch == "-":
                args.append("-1")
            else:
                x = values.pop(0)
                args.append((x, {"v": x.t, "i": "int", "f": "float", "s": "str", "e": self.part(t),
                                 "w": t[-1] if isinstance(t, tuple) else None}[ch]))
                if ch == "v" and not isinstance(x.t, tuple) and not is_text(x.t):
                    self.kind(x.t, n.line)
                    raise Cant("'" + n.op + "' of something that is not a list or text", n.line)
        self.call(routine, args)
        if self.small and n.t == "int" and n.op in ("round", "roundhalfup") and not getattr(n, "wide", False):
            self.op("movsxd rcx, eax", "cmp rcx, rax", "jne " + self.rt("rt_overflow"))

    def letters(self, n):
        if not n.t == "none" and any(ord(ch) > 127 for ch in self.p.text):
            self.note(n.line, "letters outside plain English (é, ☃) count as 2 to 4 places in len, slices and positions",
                      "bytes")

    def op_pi(self, n):
        self.x_num(N("num", text="3.141592653589793", t="float"))

    def op_e(self, n):
        self.x_num(N("num", text="2.718281828459045", t="float"))

    def op_str(self, n):
        self.shown(n.args[0], True)

    def shown(self, a, alone=False):
        """Any value as text."""
        if is_text(a.t) and a.kind != "none":
            return self.fit(a, "str")
        if a.kind == "none":
            return self.x_str(N("str", value={"python": "None", "go": "<nil>", "csharp": ""}.get(self.source, "null")))
        self.printable(a)
        if self.script and is_a(a.t, "list"):
            return self.call("rt_js_list", [(a, a.t), "=" + self.kind_at(a.t[1], a.line)])
        self.call("rt_show", [(a, a.t), "=" + self.kind_at(a.t, a.line)])

    def printable(self, a):
        """Printing an object says something different in every language unless its class says what."""
        t, deep = a.t, 0
        while isinstance(t, tuple) and t[0] != "cls":
            t, deep = t[-1], deep + 1
        if isinstance(t, tuple) and (deep and self.source == "python" or any(
                not self.home(c, "__str__") for c in self.made if t[1] in [k.name for k in self.p.class_line(c)])):
            raise Cant("printing an object" + (" inside a list" if deep else "") +
                       " that does not say how it looks as text", a.line)
        if deep and self.source in ("cpp", "csharp"):
            raise Cant("printing a whole list or dictionary", a.line)

    def op_toint(self, n):
        a = n.args[0]
        if is_text(a.t):
            self.call("rt_read_whole", [(a, "str")])
            if self.small and not getattr(n, "wide", False):
                self.op("movsxd rcx, eax", "cmp rcx, rax", "jne " + self.rt("rt_overflow"))
            return
        self.fit(a, "int")

    def op_tofloat(self, n):
        a = n.args[0]
        if is_text(a.t):
            return self.call("rt_read_real", [(a, "str")])
        self.fit(a, "float")

    def op_floor(self, n, routine="rt_floor"):
        if is_whole(n.args[0].t):
            return self.ex(n.args[0])
        self.call(routine, [(n.args[0], "float")])
        self.op("mov rdi, rax")
        self.run("rt_whole")

    def op_ceil(self, n):
        self.op_floor(n, "rt_ceil")

    def op_trunc(self, n):
        self.fit(n.args[0], "int")

    def op_abs(self, n):
        a = n.args[0]
        if n.t == "float":
            self.fit(a, "float")
            return self.op("btr rax, 63")
        self.fit(a, a.t)
        self.op("mov rcx, rax", "neg rax", "cmovs rax, rcx")
        if self.small and n.t == "int":
            self.op("cdqe")

    def op_min(self, n, word="l"):
        a, b = n.args
        if n.t == "float":
            self.pair(a, b)
            return self.op({"l": "minsd", "g": "maxsd"}[word] + " xmm0, " + self.second, "movq rax, xmm0")
        if not (is_whole(a.t) and is_whole(b.t)):
            raise Cant("the smaller or larger of two things that are not numbers", n.line)
        spot = self.two(a, b)
        if spot != "rcx":
            self.op("mov rcx, " + spot)
        self.op("cmp rcx, rax", "cmov" + word + " rax, rcx")

    def op_max(self, n):
        self.op_min(n, "g")

    def op_suml(self, n):
        a = n.args[0]
        t = self.part(a.t)
        if not is_a(a.t, "list") or not is_number(t):
            raise Cant("the sum of something that is not a list of numbers", n.line)
        self.call("rt_sum_real" if t == "float" else "rt_sum", [(a, a.t)])
        if self.small and t == "int":
            self.op("cdqe")

    def op_extend(self, n):
        a, b = n.args
        if is_a(b.t, "set") or is_a(b.t, "dict"):
            b = N("lib", op="keys", args=[b], t=("list", b.t[1]), line=n.line)
        self.call("rt_extend", [(a, a.t), (b, a.t)])

    def op_reversed(self, n):
        a = n.args[0]
        if is_text(a.t):
            self.letters(n)
            return self.call("rt_text_back", [(a, "str")])
        self.op_copied(n, a)
        self.op("push rax", "mov rdi, rax")
        self.run("rt_list_turn")
        self.op("pop rax")

    def op_copied(self, n, a):
        if not is_a(a.t, "list"):
            raise Cant("the order of something that is not a list", n.line)
        self.call("rt_list_copy", [(a, a.t)])

    def op_fill(self, n):
        self.call("rt_fill", [(n.args[0], self.part(n.t)), (n.args[1], "int")])

    def op_sorted(self, n):
        self.op_copied(n, n.args[0])
        self.sort(n, True)

    def op_sort(self, n):
        self.ex(n.args[0])
        self.sort(n, False)

    def sort(self, n, keep):
        """The list in rax, put in order; what it is ordered by is worked out first, once for each thing in it."""
        t = self.part(n.args[0].t)
        down = "1" if n.down else "0"
        if keep:
            self.op("push rax")
        if n.key is None:
            self.op("mov rdi, rax", "mov rsi, rax")
            self.ordered(t, n)
            kind = self.kind_at(t, n.line)
        else:
            self.ordered(n.key.t, n)
            kind = self.kind_at(n.key.t, n.line)
            items, keys, i = self.temp(), self.temp(), self.temp()
            word = n.key.params[0]
            old, self.places[word] = self.places.get(word), self.temp()
            top, out = self.label("keys"), self.label("sort")
            self.op("mov " + items + ", rax")
            self.call("rt_list", ["0"])
            self.op("mov " + keys + ", rax", "mov qword ptr " + i + ", 0")
            self.at(top)
            self.step_in(items, i, out)
            self.op("mov " + self.places[word] + ", rax")
            self.fit(n.key.body, n.key.t)
            self.op("mov rdi, " + keys, "mov rsi, rax")
            self.run("rt_push")
            self.op("jmp " + top)
            self.at(out)
            self.op("mov rdi, " + items, "mov rsi, " + keys)
            if old is None:
                del self.places[word]
            else:
                self.places[word] = old
        self.op("lea rdx, [rip + " + kind + "]", self.put_in("rcx", down))
        self.run("rt_sort")
        if keep:
            self.op("pop rax")

    def ordered(self, t, n):
        if is_a(t, "cls") or is_a(t, "dict") or is_a(t, "set"):
            raise Cant("putting objects in order without saying by what", n.line)

    def step_in(self, items, i, out):
        """rax = the next thing in the list, or go to ``out``."""
        self.op("mov rdx, " + items, "mov rcx, " + i, "test rdx, rdx", "jz " + self.rt("rt_nothing"),
                "cmp rcx, [rdx]", "jge " + out, "mov rdx, [rdx + 16]", "mov rax, [rdx + rcx*8]", "inc qword ptr " + i)

    def x_fmt(self, n):
        parts = [p for p in n.parts if not (p.kind == "str" and not p.value)]
        if not parts:
            return self.x_str(N("str", value=""))
        self.shown(parts[0])
        for p in parts[1:]:
            if p.kind == "str":
                self.op("mov rdi, rax", "lea rsi, [rip + " + self.text_at(p.value) + "]")
            else:
                self.op("push rax")
                self.shown(p)
                self.op("mov rsi, rax", "pop rdi")
            self.run("rt_join2")

    def x_fixed(self, n):
        self.call("rt_fixed", [(n.a, "float"), str(n.digits)])

    def x_list(self, n):
        t = self.part(n.t)
        self.call("rt_list", [str(len(n.items))])
        self.filled(n.items, "rt_push", lambda x: self.fit(x, t))

    def filled(self, items, routine, value):
        if not items:
            return
        self.op("push rax")
        for x in items:
            value(x)
            self.op("mov rsi, rax", "mov rdi, [rsp]")
            self.run(routine)
        self.op("pop rax")

    def x_set(self, n):
        self.call("rt_list", [str(len(n.items))])
        t = self.part(n.t)
        self.filled(n.items, "rt_push", lambda x: self.fit(x, t))
        self.op("mov rdi, rax", "lea rsi, [rip + " + self.kind_at(t, n.line) + "]")
        self.run("rt_set_of")

    def x_dict(self, n):
        self.run("rt_map")
        if not n.pairs:
            return
        kind = self.kind_at(n.t[1], n.line)
        self.op("push rax")
        for k, v in n.pairs:
            self.fit(k, n.t[1])
            self.op("push rax")
            self.fit(v, n.t[2])
            self.op("mov rdx, rax", "pop rsi", "mov rdi, [rsp]", "lea rcx, [rip + " + kind + "]")
            self.run("rt_put")
        self.op("pop rax")

    def x_index(self, n):
        o = n.obj
        if is_text(o.t):
            self.letters(n)
            return self.call("rt_letter", [(o, "str"), (n.i, "int")])
        if hasattr(n.i, "back") and self.source == "python":
            n.i = minus(n.i.back)
        if is_a(o.t, "dict"):
            return self.call("rt_at", [(o, o.t), (n.i, o.t[1]), "=" + self.kind_at(o.t[1], n.line)])
        if not is_a(o.t, "list"):
            raise Cant("a position in something that is not a list, text or dictionary", n.line)
        self.call("rt_item", [(o, o.t), (n.i, "int")])

    def x_slice(self, n):
        n = counted_back(n)
        args = [(n.obj, n.obj.t), (n.lo, "int") if n.lo is not None else "0", (n.hi, "int") if n.hi is not None else LAST]
        if is_text(n.obj.t):
            self.letters(n)
        elif not is_a(n.obj.t, "list"):
            raise Cant("a part of something that is not a list or text", n.line)
        self.call("rt_text_part" if is_text(n.obj.t) else "rt_list_part", args)

    # -- objects --
    def fields(self, cname):
        """The fields of a class in the order they lie in the object: its parent's first."""
        out = []
        for c in reversed(self.p.class_line(cname)):
            out += [w for w in c.types if w not in out]
        return out

    def slots(self, cname):
        """The methods in a class's table, in order; a parent's are at the same place in every child's."""
        out = []
        for c in reversed(self.p.class_line(cname)):
            out += [m.name for m in c.methods if m.kind == "func" and not m.init and m.name not in out
                    and m.name != "__str__"]
        return out

    def field(self, n):
        """Where in its object this field is; the object itself is left in rax."""
        t = n.obj.t
        if not is_a(t, "cls") or n.name not in self.fields(t[1]):
            raise Cant("'." + n.name + "' of something that is not known", n.line)
        self.ex(n.obj)
        if n.obj.kind != "self":
            self.op("test rax, rax", "jz " + self.rt("rt_nothing"))
        return "[rax + " + str(8 + 8 * self.fields(t[1]).index(n.name)) + "]"

    def x_attr(self, n):
        self.op("mov rax, " + self.field(n))

    def home(self, cname, mname):
        """The class whose method this is, looking up from ``cname``."""
        for c in self.p.class_line(cname):
            if any(m.kind == "func" and m.name == mname for m in c.methods):
                return c.name
        return ""

    def replaced(self, cname, mname):
        """Does a child of this class have its own version of the method?"""
        first = self.home(cname, mname)
        return any(self.home(c, mname) != first for c in self.p.classes
                   if cname in [k.name for k in self.p.class_line(c)])

    def given(self, f, args, n):
        args = list(args) + list(getattr(n, "missing", []))
        if len(args) != len(f.params):
            raise Cant("a call with a different number of values than '" + f.name + "' takes", n.line)
        for a, q in zip(args, f.params):
            t = f.vars.get(q.name)
            spot = self.simple(a, t) if self.quick(a, t) and a.kind != "self" else ""
            if spot and not (t == "float" and a.kind == "num"):
                self.op("push " + spot)
                continue
            self.fit(a, t if t is not None else a.t)
            self.op("push rax")
        return len(args)

    def x_call(self, n):
        f = self.p.funcs.get(n.name)
        if f is None:
            raise Cant("this call: '" + n.name + "' is not known", n.line)
        self.given(f, n.args, n)
        self.op("call " + self.known("fn", f.name))

    def label_of(self, cname, mname):
        return self.known("do", self.home(cname, mname) + "." + mname)

    def x_method(self, n):
        t = n.obj.t
        f = self.p.method(t[1], n.name) if is_a(t, "cls") else None
        if f is None:
            raise Cant("this call: what it is called on is not known", n.line)
        self.ex(n.obj)
        if n.obj.kind != "self":
            self.op("test rax, rax", "jz " + self.rt("rt_nothing"))
        self.op("push rax")
        count = self.given(f, n.args, n)
        if not self.replaced(t[1], n.name):
            return self.op("call " + self.label_of(t[1], n.name))
        self.op("mov rax, [rsp" + (" + " + str(8 * count) if count else "") + "]", "mov rax, [rax]",
                "call [rax + " + str(8 + 8 * self.slots(t[1]).index(n.name)) + "]    # " + plain(n.name) +
                ", whichever class it is")

    def x_new(self, n):
        cname = n.type[1]
        self.op("mov edi, " + str(8 + 8 * len(self.fields(cname))))
        self.run("rt_alloc")
        self.op("lea rcx, [rip + " + self.known("class", cname) + "]", "mov [rax], rcx")
        f = self.p.method(cname, "__init__")
        if f is None:
            return
        self.op("push rax", "push rax")
        self.given(f, n.args, n)
        self.op("call " + self.label_of(cname, "__init__"), "pop rax")

    def x_superinit(self, n, mname="__init__"):
        base = self.f.owner_class.base
        f = self.p.method(base, mname) if base else None
        if f is None:
            return
        self.op("push " + "qword ptr " + self.me())
        self.given(f, n.args, n)
        self.op("call " + self.label_of(base, mname))

    def x_supercall(self, n):
        self.x_superinit(n, n.name)

    # -- statements --
    def stmts(self, body):
        for s in body:
            mark, state = len(self.out), (list(self.around), list(self.loops))
            try:
                self.show_line(s)
                getattr(self, "s_" + s.kind, self.s_other)(s)
            except (Cant, IndexError) as e:
                e = cant(e, s.line)
                del self.out[mark:]
                self.around, self.loops = state
                self.s_bad(self.p.kept(s, e))

    def show_line(self, s):
        """The line of the program this comes from, above what it became."""
        if s.line and s.line != self.said and s.line <= len(self.origin) and s.kind not in ("comment", "bad"):
            self.said = s.line
            text = plain(self.origin[s.line - 1].strip())
            if text:
                self.out += ["", "    # " + text]

    def s_bad(self, s):
        self.kept += 1
        self.op("# NOT TRANSLATED (" + plain(s.why) + "):")
        lines = list(s.lines)
        while lines and not lines[-1].strip():
            lines.pop()
        for text in lines:
            self.op("#   " + plain(text).lstrip("."))

    def s_comment(self, s):
        for text in s.text.split("\n"):
            self.op("# " + plain(text))

    def s_decl(self, s):
        self.x_empty(N("empty", type=self.var_type(s.name)))
        self.op("mov " + self.place(s.name) + ", rax")

    def s_assign(self, s):
        t = s.target
        self.store(t, s.value, self.var_type(t.id) if t.kind == "name" else t.t)

    def store(self, t, value, kind):
        if t.kind == "name":
            self.kind(kind if kind is not None else value.t, t.line)
            spot = self.simple(value, kind)
            if spot and "ptr" not in spot and kind != "float" and self.as_it_is(value, kind):
                return self.op("mov qword ptr " + self.place(t.id) + ", " + spot)
            if kind == "float":
                if self.fits(value, "float") or is_number(value.t):
                    self.real(value)
                    return self.op("movsd " + self.place(t.id) + ", xmm0")
            self.fit(value, kind)
            self.op("mov " + self.place(t.id) + ", rax")
        elif t.kind == "attr":
            if t.obj.kind not in ("self", "name"):
                self.fit(value, kind)
                self.op("push rax")
                spot = self.field(t)
                return self.op("pop rcx", "mov " + spot + ", rcx")
            self.fit(value, kind)
            self.op("mov rcx, rax")
            self.op("mov " + self.field(t) + ", rcx")
        elif t.kind == "index" and is_a(t.obj.t, "dict"):
            self.call("rt_put", [(t.obj, t.obj.t), (t.i, t.obj.t[1]), (value, t.obj.t[2]),
                                 "=" + self.kind_at(t.obj.t[1], t.line)])
        elif t.kind == "index" and is_a(t.obj.t, "list"):
            if hasattr(t.i, "back") and self.source == "python":
                t.i = minus(t.i.back)
            self.call("rt_set_item", [(t.obj, t.obj.t), (t.i, "int"), (value, t.obj.t[1])])
        else:
            raise Cant("giving a value to this", t.line)

    def s_aug(self, s):
        t = s.target
        self.kind(t.t, s.line)
        if t.kind == "name" and is_whole(t.t) and s.op in SUMS and is_whole(s.value.t) and self.simple(s.value) and \
                "ptr" not in self.simple(s.value) and not (self.small and t.t == "int" or self.script and s.op in "&|^"):
            self.op(SUMS[s.op] + " qword ptr " + self.place(t.id) + ", " + self.simple(s.value)
                    if s.op != "*" else "imul rax, " + self.place(t.id) + ", " + self.simple(s.value))
            if s.op in "+-*":
                self.wrapped(t)
            if s.op == "*":
                self.op("mov " + self.place(t.id) + ", rax")
            return
        if t.kind == "attr":
            t = N("attr", obj=self.held(t.obj), name=t.name, t=t.t, line=t.line)
        elif t.kind == "index":
            t = N("index", obj=self.held(t.obj), i=self.held(t.i), t=t.t, line=t.line)
        kind = "float" if "float" in (t.t, s.value.t) or s.op == "/" else t.t
        self.store(t, N("bin", op=s.op, a=t, b=s.value, t=kind, line=s.line),
                   self.var_type(t.id) if t.kind == "name" else t.t)

    def s_multi(self, s):
        spots = []
        for v, t in zip(s.values, s.targets):
            self.fit(v, t.t if t.t is not None else v.t)
            spots.append(self.temp())
            self.op("mov " + spots[-1] + ", rax")
        for spot, t in zip(spots, s.targets):
            word = " held " + spot
            self.places[word] = spot
            self.store(t, N("name", id=word, t=t.t, line=s.line), t.t)

    def s_expr(self, s):
        self.ex(s.value)

    def s_print(self, s):
        """Everything is worked out before anything is printed (it may print something itself, or fail)."""
        parts = []
        for i, a in enumerate(s.args):
            parts += [string(" ")] if i else []
            parts += a.parts if a.kind == "fmt" else [a]
            a.whole = a.kind != "fmt"
        hard = [x for x in parts if any(n.kind not in ("name", "attr", "self", "num", "str", "bool", "neg", "none")
                                        for n in walk(x))]
        if hard and len(parts) > 1 and self.source != "cpp":             # cout << prints each piece before the next
            parts = [x if x.kind in ("num", "str", "bool", "none") else self.kept_text(x) for x in parts]
        waiting = ""                                                    # plain text, put together before it is printed
        for x in parts:
            if x.kind == "str":
                waiting += x.value
                continue
            if waiting:
                self.say(waiting)
            waiting = ""
            self.printed(x)
        waiting += "\n" if s.newline else ""
        if waiting:
            self.say(waiting)

    def kept_text(self, x):
        """This piece of what is printed, worked out and put aside. A list inside a text is text from then on; one
        that print gets itself is shown as it is when print starts."""
        whole_ = getattr(x, "whole", False)
        if is_number(x.t) or x.t == "bool" or is_text(x.t) or whole_:
            if whole_ and not (is_number(x.t) or x.t == "bool" or is_text(x.t)):
                self.printable(x)
            kept = self.held(x)
            kept.whole = whole_
            return kept
        self.shown(x)
        spot = self.temp()
        self.op("mov " + spot + ", rax")
        self.places[" held " + spot] = spot
        return N("name", id=" held " + spot, t="str", line=x.line)

    def look(self, x):
        """How print shows this value, as text."""
        if x.kind == "none" or not (self.script and getattr(x, "whole", False)):      # console.log shows [ ] around a list
            return self.shown(x)
        self.printable(x)
        self.call("rt_show", [(x, x.t), "=" + self.kind_at(x.t, x.line)])

    def printed(self, x):
        if is_text(x.t):
            return self.call("rt_print_text", [(x, "str")])
        if is_whole(x.t):
            return self.call("rt_print_whole", [(x, x.t)])
        if x.t in ("float", "bool"):
            return self.call("rt_print", [(x, x.t), "=" + self.kind_at(x.t, x.line)])
        self.look(x)
        self.op("mov rdi, rax")
        self.run("rt_print_text")

    def say(self, text):
        self.op("lea rdi, [rip + " + self.text_at(text) + "]")
        self.run("rt_print_text")

    def s_if(self, s):
        other, over = self.label("else"), self.label("endif")
        self.branch(s.test, other if s.orelse else over, False)
        self.stmts(s.body)
        if s.orelse:
            if not ends(s.body):
                self.op("jmp " + over)
            self.at(other)
            self.stmts(s.orelse)
        self.at(over)

    def loop(self, body, again, out):
        self.loops.append((again, out, len(self.around)))
        self.stmts(body)
        self.loops.pop()

    def s_while(self, s):
        top, out = self.label("while"), self.label("done")
        self.at(top)
        self.branch(s.test, out, False)
        self.loop(s.body, top, out)
        self.op("jmp " + top)
        self.at(out)

    def s_range(self, s):
        top, again, out = self.label("for"), self.label("next"), self.label("done")
        if "float" in (s.start.t, s.stop.t, s.step.t):
            raise Cant("a loop that counts in parts of a number", s.line)
        var = self.place(s.var)
        moved = s.var in assigned(s.body)                                # Python's own count does not follow the variable
        count = self.temp() if moved or var.startswith("[rip") else var
        step = whole(s.step)
        stop = self.simple(s.stop)
        fixed = stop and ("ptr" not in stop or not names_in(s.stop) & assigned(s.body) and "[rip" not in stop)
        self.fit(s.start, "int")
        if not fixed or step is None:
            self.op("push rax")
            self.fit(s.stop, "int")
            stop = self.temp()
            self.op("mov " + stop + ", rax")
            if step is None:
                self.fit(s.step, "int")
                by = self.temp()
                self.op("test rax, rax", "jz " + self.rt("rt_nostep"), "mov " + by + ", rax")
            self.op("pop rax")
        self.op("mov " + count + ", rax")
        self.at(top)
        self.op("mov rax, " + count)
        if step is None:
            down, go = self.label("down"), self.label("go")
            self.op("cmp qword ptr " + by + ", 0", "jl " + down, "cmp rax, " + stop, "jge " + out, "jmp " + go)
            self.at(down)
            self.op("cmp rax, " + stop, "jle " + out)
            self.at(go)
        else:
            self.op("cmp rax, " + stop, ("jge " if step > 0 else "jle ") + out)
        if count != var:
            self.op("mov " + var + ", rax")
        self.loop(s.body, again, out)
        self.at(again)
        if step is None:
            self.op("mov rax, " + by, "add " + count + ", rax")
        else:
            self.op("add qword ptr " + count + ", " + str(step))
        self.op("jno " + top)
        self.at(out)

    def s_each(self, s):
        t, i, items = s.iter.t, self.temp(), self.temp()
        top, out = self.label("each"), self.label("done")
        self.go_through(s.iter, items, i)
        self.at(top)
        self.next_of(t, items, i, out)
        self.op("mov " + self.place(s.var) + ", rax")
        self.loop(s.body, top, out)
        self.op("jmp " + top)
        self.at(out)

    def go_through(self, it, items, i):
        """What the loop goes through: a list, a text, or the names in a dictionary or set."""
        self.kind(it.t, it.line)
        if is_a(it.t, "dict") or is_a(it.t, "set"):
            self.call("rt_keys", [(it, it.t), "=" + self.kind_at(it.t[1], it.line)])
        elif is_a(it.t, "list") or is_text(it.t):
            self.ex(it)
        else:
            raise Cant("a loop over something that is not a list, text or dictionary", it.line)
        self.op("mov " + items + ", rax", "mov qword ptr " + i + ", 0")

    def next_of(self, t, items, i, out):
        if not is_text(t):
            return self.step_in(items, i, out)
        self.op("mov rdi, " + items, "test rdi, rdi", "jz " + self.rt("rt_nothing"), "mov rcx, " + i, "cmp rcx, [rdi]",
                "jge " + out, "lea rsi, " + i)
        self.run("rt_next")

    def s_enum(self, s):
        t, i, items, count = s.iter.t, self.temp(), self.temp(), self.temp()
        top, out = self.label("each"), self.label("done")
        self.go_through(s.iter, items, i)
        self.op("mov qword ptr " + count + ", 0")
        self.at(top)
        if self.source == "go":                                          # there it is the place, not the number of the letter
            self.op("mov rax, " + i, "mov " + count + ", rax")
        self.next_of(t, items, i, out)
        self.op("mov " + self.place(s.var2) + ", rax", "mov rax, " + count, "mov " + self.place(s.var) + ", rax",
                "inc qword ptr " + count)
        self.loop(s.body, top, out)
        self.op("jmp " + top)
        self.at(out)

    def s_items(self, s):
        it = self.held(s.iter)
        if not is_a(it.t, "dict"):
            raise Cant("a loop over the pairs of something that is not a dictionary", s.line)
        i, keys, values = self.temp(), self.temp(), self.temp()
        top, out = self.label("each"), self.label("done")
        kind = "=" + self.kind_at(it.t[1], s.line)
        self.call("rt_values", [(it, it.t), kind])
        self.op("mov " + values + ", rax")
        self.go_through(it, keys, i)
        self.at(top)
        self.step_in(keys, i, out)
        self.op("mov " + self.place(s.var) + ", rax", "mov rdx, " + values, "mov rdx, [rdx + 16]",
                "mov rax, [rdx + rcx*8]", "mov " + self.place(s.var2) + ", rax")
        self.loop(s.body, top, out)
        self.op("jmp " + top)
        self.at(out)

    # -- leaving --
    def leave(self, deep):
        """Before jumping out of try: take its frame away and do what finally says."""
        inside = self.around
        for i in range(len(inside) - 1, deep - 1, -1):
            what, value = inside[i]
            if what == "frame":
                self.op("mov rax, [rbp - " + str(value) + "]", "mov " + "[rip + " + self.rt("rt_frame") + "], rax")
            else:
                self.around = inside[:i]
                loops, self.loops = self.loops, [l for l in self.loops if l[2] <= i]
                self.stmts(value)
                self.loops = loops
        self.around = inside

    def s_brk(self, s, which=1):
        if not self.loops:
            raise Cant("break or continue outside a loop", s.line)
        self.leave(self.loops[-1][2])
        self.op("jmp " + self.loops[-1][which])

    def s_cont(self, s):
        self.s_brk(s, 0)

    def s_ret(self, s):
        if self.f is None:
            if s.value is not None:
                raise Cant("return outside a function", s.line)
        elif s.value is not None and self.f.ret not in ("void", None):
            self.fit(s.value, self.f.ret)
        elif s.value is not None:
            self.ex(s.value)
        elif self.f.ret not in ("void", None):
            self.x_empty(N("empty", type=self.f.ret if is_number(self.f.ret) or self.f.ret == "bool" else None))
        if self.around:
            spot = self.temp()
            self.op("mov " + spot + ", rax")
            self.leave(0)
            self.op("mov rax, " + spot)
        self.op("jmp " + self.done)

    def s_raise(self, s):
        self.shown(s.value)
        self.op("mov rdi, rax", "call " + self.rt("rt_raise"))

    def guard(self, caught):
        """An error from here on goes to ``caught``."""
        for _ in range(4):
            self.room += 1
        low = 8 * self.room
        self.op("mov rax, [rip + " + self.rt("rt_frame") + "]", "mov [rbp - " + str(low) + "], rax",
                "mov [rbp - " + str(low - 8) + "], rsp", "mov [rbp - " + str(low - 16) + "], rbp",
                "lea rax, [rip + " + caught + "]", "mov [rbp - " + str(low - 24) + "], rax",
                "lea rax, [rbp - " + str(low) + "]", "mov [rip + rt_frame], rax")
        self.around.append(("frame", low))

    def unguard(self):
        _what, low = self.around.pop()
        self.op("mov rax, [rbp - " + str(low) + "]", "mov [rip + rt_frame], rax")

    def s_try(self, s):
        out = self.label("tried")
        if s.final:
            self.around.append(("final", s.final))
            broken = self.label("finally")
            self.guard(broken)
        if s.caught:
            handler = self.label("catch")
            self.guard(handler)
            self.stmts(s.body)
            self.unguard()
            over = self.label("on")
            self.op("jmp " + over)
            self.at(handler)
            if s.name:
                self.op("mov rax, [rip + " + self.rt("rt_message") + "]", "mov " + self.place(s.name) + ", rax")
            self.stmts(s.handler)
            self.at(over)
        else:
            self.stmts(s.body)
        if s.final:
            self.unguard()
            self.around.pop()
            self.stmts(s.final)
            self.op("jmp " + out)
            self.at(broken)                                              # an error on its way out: finally, then on it goes
            spot = self.temp()
            self.op("mov rax, [rip + " + self.rt("rt_message") + "]", "mov " + spot + ", rax")
            self.stmts(s.final)
            self.op("mov rdi, " + spot, "call " + self.rt("rt_raise"))
            self.at(out)

    # -- the program --
    def frame(self, label, params, make, note):
        """One function: ``make`` writes the inside, and then it is known how much room it needs."""
        self.places, self.room, self.around, self.loops, self.said = {}, 0, [], [], 0
        self.done = self.label("return")
        for i, word in enumerate(params):
            self.places[word] = "[rbp + " + str(16 + 8 * (len(params) - 1 - i)) + "]"
        start = len(self.out)
        make()
        inside, self.out[start:] = self.out[start:], []
        names = [(p, w) for w, p in self.places.items() if w[0] != " " and p.startswith("[rbp")]
        self.at(label)
        if note:
            self.op("# " + plain(note))
        for p, w in names:
            self.op("# " + p + " " + plain(w.split("#")[0]))
        self.op("push rbp", "mov rbp, rsp")
        if label != "main":
            self.op("cmp rsp, [rip + rt_limit]", "jb " + self.rt("rt_deep"))
        if self.room > 6:
            zero = self.label("room")
            self.op("mov ecx, " + str(self.room))
            self.at(zero)
            self.op("push 0", "dec ecx", "jnz " + zero)
        else:
            self.op(*["push 0"] * self.room)
        self.out += inside
        self.at(self.done)
        self.op("leave", "ret" + (" " + str(8 * len(params)) if params else ""))
        self.out.append("")

    def function(self, f, c=None):
        """A function or method. One that cannot be written stops the program with the reason when it is called."""
        label = self.known("do", c.name + "." + f.name) if c is not None else self.known("fn", f.name)
        mark = len(self.out)
        for s in f.before or []:
            self.s_comment(s)
        names = (["self"] if c is not None else []) + [q.name for q in f.params]
        if label in self.written:
            return self.s_bad(self.p.kept(f, Cant("'" + f.name + "' is written twice", f.line)))
        self.written.add(label)
        try:
            self.f = f
            self.agrees(f, c)
            for q in f.params:
                self.kind(f.vars.get(q.name), f.line)
            self.frame(label, names, lambda: self.inside(f), f.name + "(" + ", ".join(names) + ")")
        except (Cant, IndexError) as e:
            e = cant(e, f.line)
            e.line = e.line or f.line
            del self.out[mark:]
            self.s_bad(self.p.kept(f, e))
            self.at(label)
            self.op("lea rdi, [rip + " + self.text_at("'" + f.name + "' was not translated: " + e.why) + "]",
                    "call " + self.rt("rt_raise"), "")
        self.f = None

    def agrees(self, f, c):
        """A method that replaces its parent's has to be called the same way."""
        up = self.p.method(c.base, f.name) if c is not None and c.base and not f.init else None
        if up is None:
            return
        same = len(up.params) == len(f.params) and all(
            self.matches(up.vars.get(p.name), f.vars.get(q.name))
            for q, p in zip(f.params, up.params))
        void = ("void", None, "null")
        if not same or f.ret not in void and up.ret not in void and not self.matches(f.ret, up.ret) or \
                (f.ret in void) != (up.ret in void) and (is_number(up.ret) or up.ret == "bool"):
            raise Cant("this method takes or gives back something else than the one it replaces", f.line)

    def inside(self, f):
        before = self.kept
        self.stmts(f.body)
        if not ends(f.body) or self.kept != before:                  # the return itself may be what was left out
            empty = is_number(f.ret) or f.ret == "bool" or f.ret is None or f.ret == "void" or self.source != "python"
            self.x_empty(N("empty", type=f.ret if empty and is_text(f.ret) else None))
            if self.source in ("python", "javascript") and (is_number(f.ret) or f.ret == "bool"):
                self.note(f.line, "'" + f.name + "' can end without giving a value back; here it then gives 0")

    def main(self):
        self.f = None
        self.stmts(self.p.top)
        self.op("xor eax, eax")

    def table(self, c):
        """A class: how its objects look as text, and its methods."""
        label = self.known("class", c.name)
        has = self.home(c.name, "__str__")
        out = ["    .balign 8", label + ":    # " + plain(c.name), "    .quad " + (label + "_text" if has else "0")]
        if has:
            self.at(label + "_text")
            self.op("push rdi", "call " + self.label_of(c.name, "__str__"), "ret", "")
        return out + ["    .quad " + self.label_of(c.name, m) for m in self.slots(c.name)]

    def program(self):
        self.sizes()
        self.made = {n.type[1] for n in walk([self.p.top] + [f.body for f, _c in self.p.functions()])
                     if n.kind == "new" and is_a(n.type, "cls")}
        self.out += ["_start:", "    xor ebp, ebp", "    .weak _DYNAMIC", "    .hidden _DYNAMIC", "    lea rdi, [rip + _DYNAMIC]",
                     "    call " + self.rt("rt_start"), "    call main", "    xor edi, edi", "    call " + self.rt("rt_exit"), ""]
        self.frame("main", [], self.main, "")
        tables = []
        for one in self.p.order:
            if one.kind == "func":
                self.function(one)
                continue
            for s in one.before or []:
                self.s_comment(s)
            for m in one.methods:
                if m.kind == "func":
                    self.function(m, one)
                elif m.kind == "comment":
                    self.s_comment(m)
                elif m.kind == "bad":
                    self.s_bad(m)
        for c in self.p.classes.values():
            tables += self.table(c)
        self.rt("rt_limit")
        return self.whole(tables)

    def sizes(self):
        self.p.notes = [n for n in self.p.notes if not re.match(
            r"\S+ (keeps its keys in order|of a larger number keeps its last 32)", n[1])]                 # so they do here
        code = [self.p.top] + [f.body for f, _c in self.p.functions()]
        if self.strict and any(n.kind in ("bin", "aug") and n.op in ("*", "**", "<<") for n in walk(code)):
            self.note(0, "a whole number that grows past 64 bits (9 quintillion) stops the program with an error")
        if any(n.kind == "print" and any(is_a(a.t, "list") for a in n.args) for n in walk(code)) and self.script:
            self.note(0, "a printed list stays on one line; Node breaks a long one into several")

    def whole(self, tables):
        out = ["# A program for x86-64 Linux and KOS, translated. It needs nothing but the kernel. To build it:",
               "#   as --64 program.s -o program.o",
               "#   ld -pie --no-dynamic-linker -z noexecstack -o program program.o", "",
               "    .intel_syntax noprefix", "    .text", "    .globl _start", ""] + self.out
        rest = {".text": [], ".rodata": [], ".data": [], ".bss": []}
        done, waiting = set(), list(self.needs)
        while waiting:
            word = waiting.pop(0)
            if word in done or word == "rt_style":
                continue
            done.add(word)
            place, needs, text = PARTS[word]
            rest[place].append(text.rstrip("\n"))
            waiting += needs
        style = STYLES[self.source]
        out += ["# ---- the helper routines this program uses ----", ""] + rest[".text"] + ["", "# ---- what never changes ----", "",
                "    .section .rodata", "    .balign 8", "rt_style:", "    .quad " + str(style)]
        for text, label in self.numbers.items():
            out += [label + ":", "    .quad " + hex(double(text)) + "    # " + (text if isinstance(text, str) else "a sum of plain numbers")]
        for word, label in self.kinds.items():
            out += [label + ":", '    .asciz "' + word + '"']
        letters = [(label, value.encode("utf-8", "replace")) for value, label in self.texts.items()]
        for label, data in letters:
            out += [label + "_letters:"] + ['    .ascii "' + quoted(data[i:i + 60]) + '"' for i in range(0, len(data), 60)]
        out += [l for text in rest[".rodata"] for l in text.split("\n")] + ["", "    .data", "    .balign 8"]
        for label, data in letters:
            out += [label + ":", "    .quad " + str(len(data)) + ", " + label + "_letters"]
        out += tables + rest[".data"] + ["", "    .bss", "    .balign 8"]
        for word in sorted(self.p.globals):
            out += [self.known("var", word) + ":", "    .zero 8"]
        out += rest[".bss"] + ["", '    .section .note.GNU-stack, "", @progbits', ""]
        return re.sub(r"\n{3,}", "\n\n", "\n".join(out))


def minus(n):
    return N("neg", a=N("num", text=str(n), t="int"), t="int")


def quoted(data):
    return "".join(chr(b) if 32 <= b < 127 and b not in (34, 92) else "\\" + format(b, "03o") for b in data)


def double(text):
    """The 64 bits of a decimal number, rounded the way every language does it (as and its .double do not always)."""
    sign = 0
    if isinstance(text, tuple):
        top, low = text
        top, sign = abs(top), (top < 0) << 63
    else:
        m, e = decimal(text)
        if e > 400 and m:
            return 0x7ff << 52
        top, low = (m * 10 ** e, 1) if e >= 0 else (m, 10 ** -e) if e >= -1200 else (0, 1)
    if not top:
        return 0
    two = max(top.bit_length() - low.bit_length() - 53, -1074)              # top // low >> two has 53 or 54 bits
    while True:
        a, b = (top, low << two) if two >= 0 else (top << -two, low)
        q, rest = divmod(a, b)
        if q < 2 ** 53:
            break
        two += 1
    if 2 * rest > b or 2 * rest == b and q & 1:
        q += 1
    if q >= 2 ** 53:
        q, two = q // 2, two + 1
    if q < 2 ** 52:                                                         # too small for a full 53 bits
        return sign | q
    return sign | min((two + 1075 << 52) + q - 2 ** 52, 0x7ff << 52)


def decimal(text):
    """1.25e3 -> (125, 1): the number is 125 * 10 ** 1"""
    digits, _e, power = text.partition("e")
    before, _dot, after = digits.partition(".")
    return int(before + after or "0"), int(power or "0") - len(after)


def exact(n):
    """The exact value of a sum of plain numbers as (top, low), or None. Go rounds such a sum only once, at its end."""
    if n.kind == "num":
        m, e = decimal(n.text.lower())
        return None if abs(e) > 400 else (m * 10 ** e, 1) if e >= 0 else (m, 10 ** -e)
    if n.kind == "neg":
        a = exact(n.a)
        return None if a is None else (-a[0], a[1])
    a, b = (exact(n.a), exact(n.b)) if n.kind == "bin" and n.op in ("+", "-", "*", "/") else (None, None)
    if a is None or b is None or max(x.bit_length() for x in a + b) > 9000 or n.op == "/" and not b[0]:
        return None
    if n.op in "+-":
        return a[0] * b[1] + (b[0] if n.op == "+" else -b[0]) * a[1], a[1] * b[1]
    top, low = (a[0] * b[0], a[1] * b[1]) if n.op == "*" else (a[0] * b[1], a[1] * b[0])
    return (-top, -low) if low < 0 else (top, low)


# what the table of shared operations must not lose sight of: every routine it names exists
def missing():
    return sorted({way[0] for way in CALLS.values()} - set(PARTS) | {w for p in PARTS.values() for w in p[1] if w not in PARTS})
