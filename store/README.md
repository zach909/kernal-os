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

## What is not done (said plainly)

- **The core is still Python.** `kos/` (auth, seals, sandbox launch, protocol, devices, display) is about 21,000
  lines of Python run by the interpreter; `kos-boot` only checks it and starts it. Rewriting it in C or Rust is not
  started: it is many pieces, each needing the same tests the Python version has, and a kernel-facing piece cannot
  be checked without hardware.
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
