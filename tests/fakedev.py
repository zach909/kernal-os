"""Runs ``kos-core`` with stand-ins for real devices, which a test machine does not have.

    python3 fakedev.py CONFIG PROGRAM [ARG...]

It traces the program (ptrace) and changes only two things: the path of an ``open`` and the answer of an
``ioctl``. Every system call still reaches the kernel as the program made it, so its seccomp filter is the real
one. CONFIG is a JSON file: ``open`` maps a path, or a folder ending in "/", to the stand-in, or to an errno;
``ioctl`` maps a path, or "tty" for a descriptor the program was given, to {request: hex bytes of the answer, or
an errno, 0 for yes}. While the file ``hold`` exists, the program stops where it is about to read a device, or to
read ``hold_size`` bytes. With ``real_ioctl`` every ``ioctl`` gets the answer of the kernel. What was asked goes to the file ``log``, one JSON list a line."""

import ctypes
import json
import os
import signal
import sys
import time

SETREGS, GETREGS, SYSCALL, TRACEME, SETOPTIONS = 13, 12, 24, 0, 0x4200
SYSGOOD, EXITKILL = 1, 0x100000
RAX, RDX, RSI, RDI, ORIG_RAX, RSP = 10, 12, 13, 14, 15, 19
READ, OPEN, IOCTL = 0, 2, 16
ENOENT, ENOTTY = 2, 25
Regs = ctypes.c_ulonglong * 27
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long


def ptrace(what, pid, data=0):
    if libc.ptrace(what, pid, None, data) < 0:
        raise OSError(ctypes.get_errno(), "ptrace")


def main():
    with open(sys.argv[1]) as f:
        config = json.load(f)
    log = open(config["log"], "a", buffering=1)
    pid = os.fork()
    if pid == 0:
        ptrace(TRACEME, 0)
        os.execv(sys.argv[2], ["kos-core", *sys.argv[3:]])
    os.waitpid(pid, 0)
    for fd in (0, 1):
        os.close(fd)                                  # only the program holds the pipes, as without us
    ptrace(SETOPTIONS, pid, SYSGOOD | EXITKILL)
    mem = open(f"/proc/{pid}/mem", "r+b", buffering=0)       # before it makes itself undumpable
    log.write(json.dumps(["pid", pid]) + "\n")
    names, entering, answer, name, give = {}, True, None, None, 0
    regs = Regs()
    while True:
        ptrace(SYSCALL, pid, give)
        give = 0
        _, status = os.waitpid(pid, 0)
        if os.WIFEXITED(status):
            os._exit(os.WEXITSTATUS(status))
        if os.WIFSIGNALED(status):
            log.write(json.dumps(["killed", os.WTERMSIG(status)]) + "\n")
            os._exit(125)
        if os.WSTOPSIG(status) != signal.SIGTRAP | 0x80:
            give = os.WSTOPSIG(status)
            continue
        ptrace(GETREGS, pid, ctypes.addressof(regs))
        nr = regs[ORIG_RAX]
        if entering and nr == OPEN:
            mem.seek(regs[RDI])
            name = mem.read(64).split(b"\0")[0].decode()
            answer = config["open"].get(name)
            folder = name[:name.rindex("/") + 1]
            if answer is None and folder in config["open"]:
                answer = config["open"][folder] + name[len(folder):]
            log.write(json.dumps(["open", name, regs[RSI]]) + "\n")
            path = answer if isinstance(answer, str) else "/nowhere"
            mem.seek(regs[RSP] - 4096)
            mem.write(path.encode() + b"\0")
            regs[RDI] = regs[RSP] - 4096
            ptrace(SETREGS, pid, ctypes.addressof(regs))
        elif nr == OPEN:
            if not isinstance(answer, str):
                regs[RAX] = 2 ** 64 - (answer or ENOENT)
                ptrace(SETREGS, pid, ctypes.addressof(regs))
            elif regs[RAX] < 2 ** 32:
                names[regs[RAX]] = name
        elif not entering and nr == IOCTL and not config.get("real_ioctl"):
            what, where = hex(regs[RSI]), names.get(regs[RDI], "tty")
            answer = config["ioctl"].get(where, {}).get(what, ENOTTY)
            value = regs[RDX]
            if value > 4096:
                mem.seek(value)
                value = mem.read(8).hex()
            row = ["ioctl", where, what, value]
            if where == "tty":
                row.append(os.readlink(f"/proc/{pid}/fd/{regs[RDI]}"))       # which one is it really?
            log.write(json.dumps(row) + "\n")
            if isinstance(answer, str):
                mem.seek(regs[RDX])
                mem.write(bytes.fromhex(answer))
                answer = 0
            regs[RAX] = (2 ** 64 - answer) % 2 ** 64
            ptrace(SETREGS, pid, ctypes.addressof(regs))
        elif entering and nr == READ and (regs[RDI] in names or regs[RDX] == config.get("hold_size")) and os.path.exists(config.get("hold", "")):
            log.write(json.dumps(["held", names.get(regs[RDI])]) + "\n")
            while os.path.exists(config["hold"]):
                time.sleep(0.01)
        entering = not entering


if __name__ == "__main__":
    main()
