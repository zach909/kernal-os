"""A build of kos-core for tests only, in which touching memory next to a buffer or a table is a crash.

Assembly has no compiler that checks bounds, as Rust has. So here every buffer (.bss) and every table (.rodata) gets
pages of its own with an unreadable page on each side, and so does the memory it asks the kernel for. In the build
"after" each ends right where the unreadable page starts, so one byte too far crashes; in the build "before" each
starts right after one, so one byte too early crashes. The code is the same but for the few places that wipe several
buffers in one go (``WIPES``), and the filters let ``mprotect`` through. Not covered: the stack, and a table read
within its bounds but at the wrong place.

    python3 tests/guardbuild.py after|before OUT        builds OUT, with OUT.o removed
"""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

NATIVE = Path(__file__).resolve().parent.parent / "store" / "core" / "native"
TOGETHER = (("this_event", "this_end"),)                # wiped in one go on purpose, one struct in effect
WIPE = "    lea     rdi, [rip + {0}]\n    mov     ecx, offset {1}\n"
WIPES = (("check.s", "secrets", "secrets_end - secrets", "    xor     eax, eax\n    rep stosb\n", "secrets", "secrets_end"),
         ("keys.s", "keyblock", "keyblock_end - keyblock", "    xor     eax, eax\n    rep stosb\n", "keyblock", "keyblock_end"),
         ("keys.s", "secrets", "request - secrets", "    xor     eax, eax\n    rep stosb\n", "secrets", "request"),
         ("keys.s", "message - MSG_HEAD", "secrets_end - message + MSG_HEAD", "    rep stosb\n", "salt_msg", "secrets_end"))
LABEL = re.compile(r"(?:TEXT\s+)?([A-Za-z_]\w*)(?::|\s+\")")

START = """
.text
# Close the page on both sides of every object, before anything else.
guard_all:
    lea     rbx, [rip + guard_table]
1:  movsxd  rdi, dword ptr [rbx]
    test    rdi, rdi
    jz      9f
    lea     rax, [rip + guard_table]
    add     rdi, rax
    mov     esi, 4096
    xor     edx, edx
    mov     eax, SYS_mprotect
    syscall
    test    rax, rax
    js      9f
    add     rbx, 4
    jmp     1b
9:  test    rdi, rdi
    jnz     guard_failed
    xor     ebx, ebx
    ret
guard_failed:
    ud2

# mmap as asked for, between two pages that nobody can touch.
guard_mmap:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rsi                                # its length
    lea     r13, [rsi + 4095]
    and     r13, -4096                              # in whole pages
    mov     r14, r10
    mov     r15, r8
    xor     edi, edi
    lea     rsi, [r13 + 8192]
    mov     edx, PROT_READ | PROT_WRITE
    mov     r10d, MAP_PRIVATE | MAP_ANONYMOUS
    mov     r8, -1
    xor     r9d, r9d
    mov     eax, SYS_mmap
    syscall
    cmp     rax, -4095
    jae     9f
    lea     rbx, [rax + 4096]
    mov     rdi, rax
    mov     esi, 4096
    xor     edx, edx
    mov     eax, SYS_mprotect
    syscall
    test    rax, rax
    jnz     guard_failed
    lea     rdi, [rbx + r13]
    mov     esi, 4096
    mov     eax, SYS_mprotect
    syscall
    test    rax, rax
    jnz     guard_failed
    mov     rax, rbx
    cmp     r15d, -1
    jne     1f
    .if     GUARD_AFTER
    add     rax, r13                                # it ends at the page, but for less than 16 bytes
    sub     rax, r12
    and     rax, -16
    .endif
    jmp     9f
1:  mov     rdi, rbx
    mov     rsi, r12
    mov     edx, PROT_READ | PROT_WRITE
    lea     r10, [r14 + 0x10]                       # MAP_FIXED
    mov     r8, r15
    xor     r9d, r9d
    mov     eax, SYS_mmap
    syscall
9:  pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
"""


class Builder:
    def __init__(self, side: str):
        self.after = side == "after"
        self.names, self.sizes = [], {}                 # guards; labels of .bss with (what, the size as an expression)
        self.order = []                                 # objects of .bss as they come

    def guard(self) -> str:
        name = f"guard_{len(self.names)}"
        self.names.append(name)
        return f".balign 4096\n{name}: .skip 4096\n"

    def object(self, body: str, size: str) -> str:
        if self.after:
            return f"{self.guard()}.skip (4096 - (({size}) & 4095)) & 4095\n{body}\n{self.guard()}"
        return f"{self.guard()}{body}\n{self.guard()}"

    def bss(self, lines: list) -> str:
        objects, labels, sizes, merging, other, macro = [], [], [], None, "", False
        for line in lines:
            code = line.split("#")[0].strip()
            if macro or re.match(r"\.(macro|equ)\b", code):
                macro = (macro or code.startswith(".macro")) and code != ".endm"
                other += line + "\n"
                continue
            m = re.fullmatch(r"(?:(\w+):)?\s*(?:\.skip\s+(.+))?", code)
            if not code or code.startswith(".balign"):
                continue
            assert m, line
            if m[1]:
                labels.append((m[1], " + ".join(f"({s})" for s in sizes) or "0"))
                merging = next((last for first, last in TOGETHER if first == m[1]), merging)
                if merging == m[1]:
                    objects.append((labels, sizes))
                    labels, sizes, merging = [], [], None
            if m[2]:
                sizes.append(m[2])
                if labels and not merging:
                    objects.append((labels, sizes))
                    labels, sizes = [], []
        out = other
        for names, sizes in objects:
            total = " + ".join(f"({s})" for s in sizes)
            body = "".join(f".equ {n}, guard_at_{names[0][0]} + {at}\n" for n, at in names)
            out += self.object(f"guard_at_{names[0][0]}: .skip {total}\n{body}", total)
            self.order.append(([n for n, _ in names], total))
        for name, _ in labels:                          # an end, with nothing after it
            out += f"{name}:\n"
        return out

    def rodata(self, lines: list, sizes: dict) -> str:
        out, name, body, inside = "", None, "", 0
        for line in lines:
            m = LABEL.match(line) if not inside else None
            inside += bool(re.match(r"\s*\.(macro|rept|irp|if)", line)) - bool(re.match(r"\s*\.end[mri]", line))
            if m and sizes.get(m[1], (0, 0))[1] and not m[1].endswith("_end") and (not name or sizes[m[1]][0] != sizes[name][0]):
                if name:
                    out += self.object(body.rstrip("\n"), str(sizes[name][1]))
                name, body = m[1], ""
            if name:
                body += line + "\n"
            else:
                out += line + "\n"
        return out + (self.object(body.rstrip("\n"), str(sizes[name][1])) if name else "")

    def source(self, name: str, text: str, sizes: dict) -> str:
        out, part, lines = "", "text", []

        def flush():
            nonlocal lines
            done = self.bss(lines) if part == "bss" else self.rodata(lines, sizes) if part == "rodata" else "\n".join(lines) + "\n"
            lines = []
            return done
        for line in text.split("\n"):
            m = re.match(r"\s*\.(text|popsection|(?:push)?section\s+\.(\w+))", line)
            if m:
                out += flush() + line + "\n"
                part = m[2] or "text"
            else:
                lines.append(line)
        return out + flush()

    def wipes(self, first: str, end: str) -> str:
        """Code that clears every object from ``first`` up to ``end``."""
        out, on = "    push    rdi\n    push    rcx\n    xor     eax, eax\n", False
        for names, total in self.order:
            on = (on or first in names) and end not in names
            if on:
                out += f"    lea     rdi, [rip + guard_at_{names[0]}]\n    mov     ecx, {total}\n    rep stosb\n"
        return out + "    pop     rcx\n    pop     rdi\n"


def swap(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise SystemExit(f"tests/guardbuild.py no longer fits the source: {old!r}")
    return text.replace(old, new)


def table_sizes(folder: Path) -> dict:
    """Where each table is and how long, from an ordinary build."""
    subprocess.run(["as", "--64", "-o", "plain.o", "kos-core.s"], cwd=folder, check=True)
    head = subprocess.run(["objdump", "-h", "plain.o"], cwd=folder, check=True, capture_output=True, text=True).stdout
    end = next(int(l.split()[2], 16) for l in head.splitlines() if l.split()[1:2] == [".rodata"])
    listed = subprocess.run(["objdump", "-t", "plain.o"], cwd=folder, check=True, capture_output=True, text=True).stdout
    at = {l.split()[-1]: int(l.split()[0], 16) for l in listed.splitlines() if " .rodata\t" in l and not l.endswith(" .rodata")}
    places = sorted(set(at.values()) | {end})
    return {n: (a, places[places.index(a) + 1] - a if a < end else 0) for n, a in at.items()}


def build(side: str, out: Path, *changes: tuple) -> None:
    """``changes``: (file, old, new), to plant a mistake."""
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        sources = {p.name: p.read_text() for p in NATIVE.iterdir() if p.suffix in (".s", ".inc")}
        for name, old, new in changes:
            sources[name] = swap(sources[name], old, new)
        for name, text in sources.items():
            folder.joinpath(name).write_text(text)
        sizes = table_sizes(folder)
        b = Builder(side)
        order = ["kos-core.s", *re.findall(r'^\.include "(\w+\.s)"', sources["kos-core.s"], re.M)]
        order += [n for n in sources if n.endswith(".s") and n not in order]
        made = {name: b.source(name, sources[name], sizes) for name in order}
        for name, at, length, rest, first, end in WIPES:
            made[name] = swap(made[name], WIPE.format(at, length) + rest, b.wipes(first, end))
        # The memory from the kernel, and the filter that has to let mprotect through for it
        for name in ("scrypt.s", "draw.s"):
            made[name] = swap(made[name], "    mov     eax, SYS_mmap\n    syscall\n", "    call    guard_mmap\n")
        made["scrypt.s"] = swap(made["scrypt.s"], "    mov     eax, SYS_munmap\n", "    and     rdi, -4096\n    mov     eax, SYS_munmap\n")
        made["keys.s"] = swap(swap(made["keys.s"], ".equ KEYS_CALLS, 8", ".equ KEYS_CALLS, 9"), "nr, SYS_read, SYS_close", "nr, SYS_mprotect, SYS_read, SYS_close")
        # The kernel does not crash at a closed page, it answers EFAULT. That is a crash here too.
        made = {name: re.sub(r"^    syscall$", "    syscall\n    cmp     rax, -14\n    je      guard_failed", text, flags=re.M) for name, text in made.items()}
        main = swap(made["kos-core.s"], "_start:\n    cld\n", "_start:\n    cld\n    call    guard_all\n")
        table = ".section .rodata\n.balign 4\nguard_table:\n" + "".join(f"    .long {n} - guard_table\n" for n in b.names) + "    .long 0\n.text\n"
        made["kos-core.s"] = main + START + table
        inc = sources["linux.inc"] + f"\n.equ GUARD_AFTER, {int(b.after)}\n" + ("" if "SYS_mprotect," in sources["linux.inc"] else ".equ SYS_mprotect, 10\n")
        folder.joinpath("linux.inc").write_text(inc)
        for name, text in made.items():
            folder.joinpath(name).write_text(text)
        subprocess.run(["as", "--64", "--no-warn", "-o", "guarded.o", "kos-core.s"], cwd=folder, check=True)
        subprocess.run(["ld", "-m", "elf_x86_64", "-pie", "--no-dynamic-linker", "-z", "noexecstack", "-z", "separate-code",
                        "--build-id=none", "-o", str(out.resolve()), "guarded.o"], cwd=folder, check=True)


if __name__ == "__main__":
    build(sys.argv[1], Path(sys.argv[2]))
