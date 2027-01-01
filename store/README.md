# store/

Everything KOS ships lives here, split by level.

```
store/
  apps/      top-level apps: one folder per app (manifest.json + its own code). Python, sandboxed,
             proof-checked at install and every launch (rule 1). Moved here from the old top-level apps/.
  core/      bottom-level system pieces, built to native binaries. One folder per piece.
    boot/    kos-boot (C, libc only): verifies every file under kos/ and bin/ and the pinned interpreter against a
             sealed manifest, then starts that very interpreter (fexecve).
```

Only the **system** is a binary. User apps (calendar, notes, ...) stay ordinary apps; the OS refuses compiled code
as an app on purpose (a binary cannot be proof-checked).

## Build and use the boot binary

```
make -C store/core/boot                       # build/kos-boot (-Wall -Wextra -Werror -pedantic, PIE, RELRO; no OpenSSL)
make -C store/core/boot seal OUT=/path/img PYTHON=/abs/python3   # CORE.sha256 for the core + interpreter pin
kos-boot --root DIR --manifest CORE.sha256 --python /abs/python3 -- ARGS...
kos-boot --root DIR --manifest CORE.sha256 --check          # verify only; says why it would refuse
```

It refuses with one message (`kos-boot: refusing to start`, exit 1) for every cause: a changed or missing file, a file
not in the manifest, a link or special file, a bad manifest, an interpreter that is not the pinned one, or a core
file, folder, root, manifest or interpreter owned by someone else or writable by group or others. It starts the core as `python -I -B bin/kos ARGS`
with an allow-listed environment (`PYTHON*`, `LD_*` and the like are dropped). Tests: `tests/test_core_boot.py`.

### Boot animation

On a terminal, `kos-boot` draws the KOS mark while it checks (`store/core/boot/splash.c`, libc only, write-only):
the mark fills in left to right as each file's hash matches the seal, then a cyan band sweeps it while the proof
checker runs over the core on the device, and the screen is cleared just before the core starts. A refusal clears
the animation first, so the output is still only `kos-boot: refusing to start`. It is off with `--check`,
`--no-splash`, `TERM=dumb`, a console smaller than 40x14, or when stderr is not a terminal, and it turns itself off
if a write to the console fails. It reads nothing and decides nothing, so it cannot change what boots.

![KOS boot animation](../docs/images/boot-animation.gif)

(In the preview the hash part is slowed down so you can see it; on an SSD it takes a fraction of a second.
The proof part is shown at real speed.)

## `core/native`: kos-core, the compiled part of the core

`kos-core` is x86-64 assembly, about 12,000 lines with its comments and 2,900 lines of tables, with no C library, no dynamic linker and no heap.
Every app starts through it: Python writes the facts (paths, limits, the image's SHA-256) into a sealed memory file,
and `kos-core` checks every byte of that file, hashes the app image again, applies the whole sandbox to itself in a
fixed order and becomes the app. The facts have no way to ask for a weaker sandbox, and one failed step means nothing
starts. It replaces Python code that ran between `fork` and `exec`.

It also answers the two yes-or-no questions the OS rests on: is this the password, and is this app the one that was
sealed (`kos-core seal`, `kos/corecheck.py`)? It makes the seals as well (`kos-core seal make`). A crash, a missing program or a broken request is an error and never a yes. The hash, HMAC and scrypt are written out here from FIPS 180-4, RFC 2104 and
RFC 7914 and tested against the published vectors and hashlib. No encryption cipher is written here.

The password and the master key stay inside it. `kos-core keys` (`kos/corekeys.py`) reads the password from the
terminal itself, while `kos-core ask` shows the question and hides what is typed. It runs scrypt, mixes in the chip secret, checks the
verifier and keeps the master key in memory that is locked out of swap, and gives out only keys derived under a label,
which is all the rest of KOS needs. No request returns the password or the master key. Before the first request it
gives up every system call except reading, answering on its sockets, waiting, closing and private memory for scrypt.
Every grant, admin session and administrator slot has its own hold on it; closing one wipes that copy, and the program
ends with the last. `tests/test_corekeys.py` searches the memory of both programs for the password and the key.

What an administrator may do without typing the password again is decided there as well. `kos-core admin`
(`admin.s`, started by `kos/coreadmin.py`) is an admin session, or one app run as administrator. It has the only hold on
that session's master key and is asked for every grant. It checks which process asks (user, terminal session, user
namespace), looks the action up in its own table (`actions.s`, written by `mkactions.py` from the groups in
`kos/elevate.py`), writes the line in the log, and only then says yes: no log, no grant. `kos-core audit` writes every
other line of the authorization log, with the hash of the line before and the anchor, and `kos-core throttle` counts
wrong passwords and works out the wait. `tests/test_coreadmin.py` compares all three with the Python versions: every
action in every situation, damaged requests, and the log read back by the checker in `kos/auth.py`.

And it reads what apps send. `kos-core messages` runs as one helper per app connection (`kos/corewire.py`). Before its
first byte it enters strict seccomp, so whatever a hostile message did to it, it could only read, write and exit. It
parses the JSON, checks it, and writes a new message; Python never parses the app's bytes. It is stricter than
Python's json on purpose: UTF-8 only, no key twice, at most 64 keys, 16 levels and 18 digits. `tests/test_corewire.py`
compares it with the Python checker on 24,000 random and damaged messages. What an app asks for (`request`, `vault`,
`service`) is checked there too, field by field, in `asks.s`. The table of services, `services.s`, is written by
`mkservices.py` from `kos/servicespec.py`; the same test fails when it is out of date.

And it draws the screen in graphical mode. `kos-core draw` is one helper per session (`kos/coredraw.py`), also in strict
seccomp. What an app draws lands in a picture only that process has. The picture for the screen is made new each time:
the app's drawing, the bend around the mouse pointer, the status line, and last the pointer or the password box, so an
app cannot cover it (`pointer.s` has the pointer and the bend). On a real screen (`kos-core screen`) the helper opens
`/dev/fb0` itself, and Python never has the picture; elsewhere Python reads it through a read-only mapping. `tests/test_coredraw.py` compares it with `kos/display.py` pixel for pixel, for every
character there is.

It takes the real keyboard and mouse, too. `kos-core devices` (`devices.s`, `kos/coreinput.py`) finds the keyboards,
opens them, takes them so that nothing else can read them, and gives Python events, never raw records. The mice get a
second helper, started only when the owner allows the mouse. After opening them it can only read, write, wait, end and
set a keyboard's repeat. `tests/test_coredevices.py` runs it with stand-ins for the devices. `input.s` knows the 12 layouts, accents, Caps Lock, chords and what a password prompt must read, and the keys are wiped
after each answer. Ctrl-Q comes out as the interrupt in every layout. The tables in `layouts.s` are written by
`mklayouts.py` from `kos/keylayout.py`. `tests/test_coreinput.py` compares it with `kos/devices.py` for every key,
layout and modifier. Bytes from a terminal (keys, escape sequences, mouse reports, UTF-8) are compared with `kos/term.py` in the same way.

A terminal is taken by `kos-core tty` (`tty.s`, `kos/term.py`): it makes it raw, reads it, and gives it back whatever
ends the session, also when KOS is killed. After that it can only read, write, wait, end and set the terminal.
`tests/test_coretty.py` runs it on pseudo-terminals, against the Python version.

A password typed inside an app's screen stays in the program that reads the keys (`secret.s`): Python hears only how many
characters there are, for the stars, and the password goes through a pipe to `kos-core keys`. `tests/test_coresecret.py`.

Outside an app's screen `kos-core ask` (`ask.s`, `live.s`, `kos/prompt.py`) asks: one helper for each line of the
line shell, each yes or no, and each thing typed hidden. It writes the question, with "?" for every character a terminal
could obey, reads the line, and gives the terminal back, also when KOS is killed. For the assistant that reads along it
says what is typed as it is typed and shows the guess dimmed behind the line. Like `tty.s` it can afterwards only read,
write, wait, end and set the terminal. In the background of a shell it is stopped before it takes anything.
`tests/test_coreask.py` runs it on pseudo-terminals, against the Python version.

And it writes what KOS shows on a terminal. `kos-core terminal` is one helper per session shown on one
(`kos/coreterm.py`), in strict seccomp: the text page, the plain transcript, a graphical app's picture in half blocks,
the commands of the `cmd` mode, and the password box. In `chars` mode (`chars.s`) it keeps the grid too, and draws the app's shapes on it. Controls, marks that turn text around and half surrogate pairs come out as `?`, so the only escape
sequences are its own. The table in `printable.s` is written by `mkprintable.py`. `tests/test_coreterm.py` compares it
with `kos/termtext.py` and `kos/textdraw.py` byte for byte, for every character there is.

```
make -C store/core/native        # needs only make, as and ld; writes kos/corebin/kos-core
kos doctor                       # "sandbox launcher      : compiled (kos-core)"
```

`image/mkimage.sh` builds it and adds `kos/corebin/required`, which makes a missing `kos-core` refuse apps instead of
falling back to Python. `make -C store/core/boot seal` builds it first, so the manifest covers it.

`tests/test_corelaunch.py` starts the same probe program from both launchers and compares what it can see and do,
reads the seccomp table out of the binary and compares it with the Python one, and feeds the launcher cut, damaged
and random specs. **Limits:** assembly has no memory safety, so those tests and its small size are what stand behind
it, not the language; it runs on Intel and AMD 64-bit only (other machines, and the Debian package, which ships no
binaries, use the Python sandbox); it has not been run on the KOS kernel, only on a stock one.

## What is not done (said plainly)

- **Much of the core is still Python, by choice.** The sandbox launch, the typed password and the master key, making and checking seals, the reading of
  app messages, everything an app's screen shows (up to the copy to `/dev/fb0`), and opening and reading the real screen, keyboard and mouse are compiled (`store/core/native`, above). Deciding whether an app may have what a `request`, `vault` or `service` message asks for, and doing it, the
  proof gate, and what a command typed in the line shell means are still Python run by the interpreter; `kos-boot` only checks them and starts them. Recovery keys, pairing codes and the passphrase of a move-out bundle still go through Python: moving them needs a cipher written by hand, which the rules forbid. The owner chose on 2026-12-31 to stop here. Python also still holds the derived keys it asks for while it uses them, and a Python that was taken over could ask for any of them. Python also still decides *which* paths, limits and image an app gets.
- **Assembly is not Rust.** Nothing proves that `kos-core` stays inside its buffers. A build for tests in which leaving one is a
  crash (`tests/guardbuild.py`) runs the other tests and gets broken requests (`tests/fuzzcore.py`); that found no such mistake, which is
  not a proof. The stack is not covered.
- **Enforcement is not an app.** The password overlay, sandbox, device reading and command validation are
  still OS code. Making them apps is against README rules 2 and 6 (an app could cover or fake the overlay); it was
  asked for and needs the owner to change those rules first, so nothing here does it.
- **About 150 apps are launchers, not folders.** The productivity suite and the packs keep their code in the shared
  `kos/office/` package, which is not "app code in its own folder". Only the 16 OS apps in `store/apps/` are
  self-contained.
- **The seal is only as good as where the manifest lives.** It must sit in the signed pre-boot image, not beside the
  files. A file can still change between `kos-boot` hashing it and Python opening it (no fd passing yet), and the
  interpreter's standard library and shared libraries are not hashed (the interpreter binary itself is).
- **Not tested** on real hardware or in the signed UEFI image; only with temporary directories on this machine.
