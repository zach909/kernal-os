# Proof before run: how KOS runs only code whose proof checks, and how small the trusted core can get

Status: design, plus the first hardening step (built in the same change; see "Done in this change").
Written 2026-12-12 for the owner's request: "the OS only runs code whose proof checks" and "make the
trusted core very secure".

## The short answer first

A proof cannot make an operating system unhackable. A proof shows that code meets a *specification*,
on a *model* of the hardware, assuming the *checker, compiler, firmware and bootloader* are right, and
assuming the people holding the keys are honest. Every one of those is a place real attacks happen:
a wrong or missing line in the spec, Rowhammer and speculative execution under the model, a bug in the
checker, a stolen signing key, a phished password. seL4, the best-proved kernel there is, says exactly
this about itself.

What a proof *can* do is make one small part of the system boringly reliable, so that everything else
can be treated as hostile and fenced in. So the plan is:

1. **Keep the trusted core tiny**: the code that, if it is wrong, nothing else can save you. Everything
   outside it is assumed hostile and contained.
2. **Check before every run**: nothing executes unless the OS re-derived its proof (or its pinned hash,
   for the few native binaries) from the exact bytes it is about to run, at that moment.
3. **Run exactly what was checked**: no gap between "checked" and "started" (sealed memory files, the
   descriptor that was hashed is the one executed).
4. **Assume the check will be beaten anyway**: a second layer inside the process (the runtime guard)
   and a third outside it (sandbox + KOS kernel module) each stop what the one before missed.
5. **Prove the parts that are maths** (parsers, counters, sizes, the record layer) and **test-to-break
   the parts that are not**, and say which is which. Never call a rule check a formal proof.

My opinion, plainly: putting formal proofs on *apps* is the wrong place to spend effort. Apps are many,
change often, and are contained by the sandbox. Put the real proofs on the few hundred lines everything
depends on (the core monitor below) and keep apps on a strict, simple, fast checker plus containment.

## The trust chain, link by link

```
 firmware / Secure Boot (UEFI keys)            trusted, not KOS's code; not proved
   -> signed pre-boot image                    kernel + initramfs + CORE.sha256 (+ interpreter pin)
     -> KOS kernel (Linux + security/kos LSM)  confines apps: network, devices, ptrace; 96 QEMU checks
       -> kos-boot (C, libc only)              hashes core + interpreter, refuses on any difference
         -> Python core (kos/)                 password, seals, proof gate, protocol, sandbox launch
           -> proof gate (kos/proof.py)        recomputes every app's proof at install and every launch
             -> sealed memfd (kos/loader.py)   the checked bytes, frozen by the kernel, are what runs
               -> runtime guard (_BOOTSTRAP)   audit hook, installed before any app code is imported
                 -> sandbox                    Landlock + seccomp + namespaces + no_new_privs + LSM
                   -> the app                  hostile by assumption
```

The **trusted computing base (TCB)** is everything above "the app" that runs with more power than the
app. Today that is far too big: the Linux kernel (millions of lines, not KOS's), the Python interpreter
and its standard library, the `cryptography` package, and about 21,000 lines of `kos/`. The roadmap is
about shrinking it.

## What "proof" means in KOS, honestly, per kind of code

| Kind of code | What must check before it runs | Where it is checked | What it proves | What it does not |
|---|---|---|---|---|
| App (Python `.kapp`) | `proof.json` that the OS re-derives from the zip's own bytes (verifier 2) | install, every launch, `kos zip run` | none of the forbidden constructs; it compiles; bound to the exact bytes | that the app is correct, safe or honest. The sandbox still contains it |
| App native binary | nothing can check it | refused outright | - | - |
| System native binary (`kos-boot`, future monitor) | SHA-256 pinned in the signed image | pre-boot image signature, then `kos-boot` | it is the binary that was built and signed | that the binary is bug-free (that is what the core-monitor proofs are for) |
| The Python core | SHA-256 of every file under `kos/` and `bin/` in `CORE.sha256` | `kos-boot` | exactly the reviewed files | the stdlib and site-packages it imports (gap, P1 below) |
| The interpreter | SHA-256 pinned as `@interpreter` | `kos-boot`, which then starts that very descriptor | exactly the binary that was sealed | its shared libraries (gap) |
| Maths-shaped claims | Z3 (`kos/proofs.py`) | test suite (`tests/test_proofs.py`) with negative controls | the model's property (no nonce reuse, no replay, sizes fit) | that the code matches the model; that is tested, not proved |

### The rules a proof checker must follow (all apply to `kos/proof.py` today)

* **The proof is never trusted, it is recomputed.** `proof.json` only names what was checked; a change
  shows up as a mismatch. There is no "signed by a trusted developer, skip the check".
* **Bound to the exact bytes and to the checker's version.** `VERIFIER` is in every proof; raising it
  makes every old proof invalid, so a stricter checker cannot be dodged by an old proof.
* **Small, deterministic, no network, no clock, no randomness.** Same bytes, same answer, everywhere.
* **Refuse what it cannot see.** Compiled code, `.pyc`, native runtimes: refused, not "trusted".
* **One way in.** `proof.require` is the only door; there is no flag that skips it. `pack(prove=False)`
  exists only to build apps the OS must refuse, in tests.
* **Allow-lists beat deny-lists.** Verifier 2 moved dunder attributes to an allow-list; the next step
  (P2) moves imports and builtins to allow-lists too.

## The whole OS passes a proof, and the device proves it itself (2026-12-15)

The owner asked that every part of the OS pass a proof, then: "no trusted anything for proof". So
nothing runs because it was checked *somewhere else*. Every check that lets code run happens on the
device, at the moment it is about to run:

* **Apps**: the app proof (`kos/proof.py`) at install and at every launch, on the device, from the
  app's own bytes. Unchanged.
* **The core**: `kos-boot` first checks every hash against the sealed manifest, then **runs the proof
  checker on the device over the exact core it is about to start** (`kos/coreproof.py check --core`,
  started through the pinned interpreter's hashed descriptor), and refuses to start a core that fails,
  however it was sealed. A seal is not a proof. About 1.5 seconds per boot.
* **The rules for the core** (`kos/coreproof.py`): it compiles; never `os.system`, `os.popen`, `shell=`,
  `pickle`, `marshal`, `shelve` or `__import__` of a built name; `eval`/`exec`/`compile` and the power
  modules (`subprocess`, `ctypes`, `importlib`, ...) only in the 24 files listed in `CAPABILITIES`,
  each with its reason; no new decimal beyond `kos/nodecimal_baseline.json` (moved into the core so
  the device can check it). The core cannot meet the app rules, because it is what starts programs and
  builds the sandbox, so its rules are weaker. That is said, not hidden.
* **GitHub** runs the whole-tree check (all 576 apps and 179 OS files) on every push and pull request
  (`.github/workflows/proof.yml`) as an **early warning only**. It seals nothing and attests nothing,
  and no device accepts anything because of it. (A first version attested a seal on GitHub and let the
  core pass because of that; it was removed the same day at the owner's word.)

### What still has to be trusted, plainly

"Nothing trusted" cannot be literally true for any computer, and pretending it is would be the most
dangerous claim in this document. A proof has to be checked by *something*, and that something has to
run on *something*. The aim is to make that something as small, as checked and as replaceable as
possible. What KOS must trust today, smallest first:

| What | Why it cannot be checked away | How it is kept small or watched |
|---|---|---|
| The CPU, its microcode and memory | every check runs on it; a lying CPU can make any check say yes | nothing in software fixes this. Mitigations only: microcode updates, ECC memory against Rowhammer, memory encryption (AMD SEV-SNP, Intel TDX) against other software and some physical attacks, which moves trust to the CPU vendor rather than removing it |
| Firmware and the boot chain | it runs before KOS exists | Secure Boot with the owner's own keys (`image/mkimage.sh --sb-key`), firmware updates only through `kos/fwflash.py` with a signature check; TPM measured boot is designed but not built |
| Devices (disks, USB, network cards, GPUs) | they can read and write memory directly (DMA) | IOMMU on and enforced (`kernel/kos.config`), every device treated as hostile input; not yet checked by a test |
| The kernel (Linux) | it is what enforces everything below the core | see the next section: the plan is for the kernel to hold no permissions of its own |
| `kos-boot`, the interpreter, and the proof checker | something has to check the first proof | the checker checks the core including itself, but a wrong checker can approve itself, so it must be reviewed and is pinned by hash. The plan (P3/P4) moves it into the small Rust monitor with proofs of its own |

## Permissions live with the app, file and command; the kernel holds none (2026-12-15, design)

The owner's words: don't trust the hardware, don't trust the kernel; each app carries, per file and
per command, the permissions for that program; the kernel itself has no permissions.

That is a **capability** system (the seL4, Capsicum and Fuchsia model): no part of the system,
including the kernel, has *ambient* authority, meaning power it holds just by being what it is.
Authority exists only as an unforgeable token (a capability) for one object and one right, and code
can use only the tokens it was handed.

**What it means for KOS, concretely:**

1. **Each app ships a `permissions.json` in its folder**, part of what the app proof covers: for each
   command or function of the app, the exact objects and rights it may use, e.g.
   `{"save": [{"space": "notes", "rights": ["write"]}], "open": [{"file": "picked", "rights": ["read"]}]}`.
   No wildcards. This replaces today's one flat `permissions` list in `manifest.json`.
2. **The proof checks the code against it.** The app proof refuses any `request`/`service` call
   whose name is not written out, and any call not listed under the command it is reached from.
   (Static: reachability is approximated by the function the call is in.)
3. **The app process starts with nothing**: no files, no network, no devices (Landlock deny-all,
   empty namespaces, seccomp), which KOS already mostly does.
4. **For each command, the monitor hands over only the capabilities that command lists, as file
   descriptors** (an open file, a socket the firewall allowed), and takes them back when the command
   ends. A descriptor is a kernel-enforced capability: the app can use it and nothing else.
5. **The kernel holds no policy.** The KOS security module stops deciding anything from its own
   rule tables: it only refuses everything that is not one of the descriptors the monitor passed.
   Policy lives in the app's permission file, checked by the proof and by the owner's password.

### Permissions are encryption levels (owner's rule, 2026-12-16; first part built)

The owner added: **permissions are encryption levels; an app may act on a file only if the file's
level is the same as or lower than the app's.** This is the classic "clearance" model (Bell-LaPadula).
Built in `kos/capability.py`, with two changes the rule needs to actually keep secrets, both said to
the owner:

1. **Read at or below, write only at the app's own level.** "Same or lower" for writing would let a
   level-3 app copy a level-3 secret into a level-1 file for any level-1 app to read. So writing down
   is refused, and so is writing up (the owner's rule). Lowering a file's level will be the owner's
   act, with the password, never an app's (not built).
2. **The level and the per-command list must both allow it.** Levels alone would let every level-3 app
   touch every level-3 file, the opposite of "each app gets only what it needs".

**Enforced by keys, not by trusting the kernel.** One AES-256-GCM key and one Ed25519 signing key per
level, derived from the device's data key. An app at level `L` gets a `LevelRing`: the keys to open
and verify levels 0 to `L`, and the signing key for level `L` only. A file above it is ciphertext; a
file it tries to write below its level fails every reader's signature check, even if the kernel or the
OS lets the bytes through. (Encryption keys are symmetric, so the signature is what stops writing down.)

**Proved:** `levels_never_flow_down` (Z3, `kos/proofs.py`): for any read then write by one app,
data only moves to the same or a higher level, and anyone who may read the result may read the source.
Two negative controls (allow writing down; allow reading one level up) are shown NOT provable.
`levels_match_the_code` checks the model against `capability.level_allows` on every level pair.

**Per-app file:** `permissions.json` beside the code: `{"format": 1, "level": 3, "commands": {"save":
[{"kind": "space", "name": "notes", "rights": ["read", "write"], "level": 3}]}}`. One object per entry,
no wildcards, whole numbers only. The app proof refuses an invalid file (an entry above the app, a
write below it, a wildcard) and binds its bytes into `proof.json`, so changing it breaks the proof.

**Wired into shared folders (2026-12-19).** A storage request now names the app command it belongs to
(`vault.command` in the protocol; `with app.command("save"):` in the SDK). For an app that ships
`permissions.json`, every shared-folder read and write is checked by the OS against the folder's level
AND that command's list, on top of the old manifest-plus-grant check; no command named means refused.
A folder takes its owner's level when the owner first creates it (recorded on the owner's entry in the
permission store; a damaged value counts as level 7). So a level-1 app is refused a level-3 folder even
if the owner of the device granted it read, and a level-4 app may read a level-1 folder but never write
it. Apps with no `permissions.json` keep the old rules. Found and fixed on the way: every name the
protocol checked with a `^...$` pattern (space, vault key, app, instance, colour) also accepted a
trailing newline, because Python's `$` matches before one; they now use a full match.

**Sealed with the level keys (2026-12-23).** When an app with levels starts, the OS opens the data key
inside the same password grant that runs the app, derives that app's `LevelRing`, and wipes the data key;
`kos attach` to such an app asks for the password once more (action `app.storage`) for the same reason.
Every item in a shared folder, and its summary, is then encrypted and signed with the folder level's
keys and bound to its folder and key name. A lower ring cannot open it, a lower level cannot forge it,
it cannot be moved to another name or folder, and a flipped byte, a cut file, another device's key or
a planted clear file all give the one error `refused`. Items already in a folder stay readable: a folder
stays in clear until its owner opens it with a ring at the folder's level, which seals every item once
(a seal cut short just runs again; binary junk stops it and nothing is marked sealed). From then on,
nothing reads it in clear, and an app with no levels is refused it.

**Still not built:** private app data and the cookie/password stores are not under levels; files and
folders outside spaces, and services, carry no level; a folder whose owner has no levels, or whose owner
moved to another level, is never sealed; the "sealed" mark lives in the permission store, which is not
itself signed, so someone who can rewrite that file could unmark a folder and slip in a clear item,
which the owner would then seal as its own (the items already there stay sealed); no app ships a `permissions.json` yet and none is
required; lowering a folder's level is not built. A command name is the app's own claim: an app can
name any command it lists, so "per command" limits what a *correct* app does by mistake and what an
attacker gets from one confused command, not what a fully hostile app can reach (it can name its widest
command).

**The honest limit:** on Linux, the kernel always has every permission in practice: it is millions of
lines of code running with full hardware access, and a bug in it is game over, whatever the policy
says. "The kernel has no permissions" is only fully true with a kernel built that way: **seL4** is a
formally verified capability microkernel in which the kernel holds no policy and all authority is
capabilities. The long road (P5, not started): seL4 at the bottom, the Rust monitor as its first
process, and Linux demoted to a guest VM that runs drivers and is trusted with nothing (devices behind
the IOMMU). Steps 1 to 4 above work on Linux today and do not need that change.

## Claims: a proof must hold for the whole app, not one example (verifier 3, 2026-12-15)

The owner asked that a proof which is only true for one case, but not for the app, must not let the
app run. The rule proof above is already general (it reads every line of the code), so the new part is
about what an app proves about its own *behaviour*: `claims.json` (`kos/claims.py`).

A claim is "for every value of these variables in these domains, this expression is true". It is
checked at pack, install and every launch, at **every point of its domain**, inside the app's own
sandboxed process (`kos/probe.py`, started by `loader.probe` exactly like the app: sealed memfd, the
runtime guard, Landlock). A domain too big to visit is refused; it is never sampled, because a sample
is not a proof. Then the claim is refused if it is narrow in any of these ways, each with a test:

| Narrowing trick | Example | Why refused |
|---|---|---|
| no variable, or an unused one | `square(3) == 9` | one case |
| a fixed example | `square(3) == 9 and n == n` | the function never sees a variable |
| one-point domain | `n` in `[5, 5]` | one case |
| an implication that fires once | `n != 3 or square(n) == 9` | called at 1 of 1001 points (needs at least half) |
| inputs collapsed | `clamp(n % 10)` over 1000 values | 10 different inputs (needs at least half the largest domain) |
| a domain that hides the bug | `square(n) == n*n` for `n` in `[8, 100]` (bug at 7) | false just outside the range: lo-1, hi+1, far values, 2^31, 2^63 |
| a claim nothing can break | a wrong `add` would pass too | each function must be broken by a wrong version (always 0, its first argument, raises, None, ...) |
| a liar value | `add` returns an object whose `==` is always True | only plain values (exact type) may come back |

A real condition belongs in the claim (`b == 0 or div(a, b) * b + a % b == a`), not in the domain.
Because the app's code runs in the checker's process, the checker defends itself: it reads the job
and a random number before any app code runs, calls private copies of its own functions and of the
builtins (the app can reach the module and patch it; what it patches is not what runs), and its
answer is one line with that number on a descriptor where anything else written refuses the app.
Hanging, exiting or blocking the timer fails closed.

What this is not: a theorem prover. It proves the claim over the declared finite domain (by
exhaustion) plus the widened points; it does not prove it for every integer, and it cannot catch a
function written to notice it is being checked.

## Hunting for holes, fixing them, and the zero-day report

`kos prove scan` (`kos/vulnscan.py`) reports every finding with a severity from 1 to 10: impact
(1-6) + reach (seen running 3, triggered by a real input 2, only in the code 1), +1 when a defence
the OS relies on was beaten, -1 when a later layer still stopped it. It runs the proof rules, static
rules for known kinds of hole, the claims, and fuzzing of every top-level function in the sandbox.
`kos prove fix` (`kos/prooffix.py`) keeps a fix, mechanical or from the AI, only if it compiles,
adds no rule break, keeps every claim true and the finding is gone when checked again.
`kos prove write` (`kos/proofwriter.py`) drafts claims from templates or the AI and keeps only what
the claims checker accepts. Nothing the generator or the AI writes is trusted.

**An app that tries to break a proof is a virus** (owner's rule, 2026-12-23). Three things count as
trying: the runtime guard catching it, writing on the claims checker's own line to fake an answer, and
holding a statement shaped like a bypass already caught. The verdict is immediate: the app is listed in
`viruses.json` by name and by the SHA-256 of its exact bytes, a copy goes to the quarantine folder the
scanner uses, the installed copy is moved there too, and every later install, update, run or zip run
fails with the same `VirusFoundError` the scanner raises. An app that only fails its proof (a decimal,
a banned module, a false claim) is refused as a bug, not called a virus. A hang while being checked is
not counted as trying, because an ordinary bug can hang too.

**Breaches at run time** (`kos/breach.py`): if the runtime guard has to refuse something, the proof
was wrong about that app. The guard writes one line on a pipe only the OS reads; the OS kills the
app's process group, quarantines the app, learns the statement's shape (names blanked, so a renamed
copy matches) and refuses any app holding it before it runs, scores it, and queues the report.
Sending to GitHub (`kos/zeroreport.py`) needs the password every time (rule 3): severity 7 and up
goes to a private security advisory with a public issue that leaves the details out, because the
repository is public and the hole is not fixed yet.

Honest limit on "zero-days": this finds unknown bugs of known kinds and catches bypasses of the
proof when they happen. No checker can promise there are none.

## Verify-before-exec, end to end (what happens when you open an app)

1. `kos run NAME` -> `Authority.authorize("app.run", NAME)` asks for the password in the OS's prompt.
2. `AppStore.load_verified` reads the `.kapp`, checks the HMAC seal (password-derived key) **before**
   the zip parser sees it, so a tampered file never reaches the parser.
3. `proof.require(app)` re-derives the proof from those bytes. Any rule broken, any mismatch: refused.
4. `loader.plan` copies the same bytes into a `memfd` and seals it (no write, grow, shrink, re-seal).
   It fails closed if the kernel did not actually seal it.
5. The interpreter starts isolated (`-I -S -B`), runs `_BOOTSTRAP`, which installs the runtime guard
   **before** it imports a single line of the app, and computes the hashes of the app's own files.
6. The sandbox applies (Landlock, seccomp, namespaces, KOS LSM). The app talks only through the
   command protocol on one socket; every message is validated as hostile.

### The runtime guard (new in this change)

A static check cannot see code that is assembled at run time (`getattr(f, "__glo" + "bals__")`). So
every app process installs a PEP 578 audit hook first. Once installed it cannot be removed, and a
second hook cannot be added. It refuses, whenever the caller is app code (its own files, or code it
made at run time):

* compiling any text that is not one of the app's own proven files, byte for byte (it hashes the
  source the compiler is handed and compares with the proven files in the sealed zip);
* running code objects directly (`exec`), unmarshalling code, making code or function objects by hand;
* reading frames and code objects (`__code__`, `gi_frame`, `tb_frame`, `sys._getframe`), tracing;
* importing the modules the proof gate bans (ctypes, pickle, marshal, subprocess, importlib, ...);

and, whoever asks, starting another program (`os.system`, `exec*`, `posix_spawn`, `fork`, subprocess),
any `ctypes` call, and adding another audit hook. The standard library and the OS's own `kos` package
may still compile what they generate (dataclasses, namedtuple), and an app may import its own modules
and the standard library. `tests/test_runtime_guard.py` runs 17 attacks in real isolated interpreters,
each written to get past the static check, plus a negative control that shows the same attack works
without the hook.

**Honest limit:** PEP 578 itself says an audit hook is not a sandbox. A determined app that reaches the
import machinery through a run-time `getattr` can still run bytecode it built, inside the sandbox.
What it still cannot do is start a program, call native code or add a hook. The sandbox is the
boundary; the proof and the guard make it much harder to get to the boundary at all.

## The trusted core: what changed now, and the plan to make it small

### Done in this change

| Hardening | Before | Now | Test |
|---|---|---|---|
| Proof checker holes | 15 of 16 tried bypasses got through verifier 1 (aliases, `__builtins__`, `(1).__truediv__(2)`, `sys.modules['builtins'].eval`, `os.system`, `types.FunctionType`, frames, ...) | verifier 2 refuses 29 known ways past it; every old proof is invalid | `tests/test_proof.py` `TestVerifier2Holes` (with "looks close but is fine" controls) |
| Code made at run time | nothing stopped it once past the static check | runtime guard in every app process | `tests/test_runtime_guard.py` |
| Third-party code in `kos-boot` | linked OpenSSL's libcrypto for SHA-256 | links only the C library; SHA-256 written from FIPS 180-4 | NIST vectors (incl. 1,000,000 x "a") and every length 0..1,100 against hashlib, through the real binary; `readelf` shows only `libc` |
| The interpreter | not hashed; `execve` by path | pinned by SHA-256 in the manifest (mandatory), started with `fexecve` on the hashed descriptor, `argv[0]` absolute | refused: no pin, two pins, a one-byte-different copy |
| Who may change the core | anyone with write access to a core file between seal and boot | root, manifest, every core folder and file, and the interpreter must be owned by root or the booting user and not group/world-writable | refused for each of 4 targets x 2 bits |
| The suite's exact-number engine | called `x.__truediv__(y)` | calls `x.div(y)` (same function), so the dunder allow-list holds for all 264 generated apps | regenerated with `python3 suite/split.py write`; all 576 app folders pass verifier 2 |

### Still open in the core, by risk (my ranking)

1. **The privileged autonomy grant puts the seal key on disk.** `kos autonomy grant-privileged` captures
   the real seal-derivation key in a grant file. Until it expires, that file is close to a bearer copy
   of install-and-run authority. It needs the admin password to mint, and that is good, but it is the
   biggest standing hole in the TCB. Fix: bind it to a TPM policy or drop the tier. Owner's call (the owner chose
   to keep autonomy tokens on 2026-12-09); flagged, not changed here.
2. **The core imports unhashed code**: the standard library and `cryptography` from site-packages.
   `kos-boot` hashes `kos/` and the interpreter, not what the interpreter loads. Fix: P1.
3. **Hash-then-open gap for core files.** `kos-boot` hashes a file, Python opens it later by path. The
   owner and permission checks narrow this to "root or the booting user changed it", but do not close
   it. Fix: P1.
4. **The core is 21,000 lines of Python.** Too large to review, impossible to prove. Fix: P3.
5. **The runtime guard trusts all of `kos/`, including `kos/office/`.** The ~150 suite apps that still
   run code from the shared `kos/office/` package inside the app process are treated as OS code by
   the guard, so `kos/office/extras.py`'s script runner can `exec` a script there (it is listed in
   `CAPABILITIES`, and the sandbox still contains it). Fix: finish moving those apps into their own
   folders, then trust only `kos/sdk.py` and what it imports.
6. **A typed code line runs without `proof.require`.** `kos/coderun.py` builds a one-shot app from a line
   the owner typed and ran with the password, so anything the proof refuses still runs
   there. It does get the runtime guard and the sandbox (the line is now imported as a module of the
   app, not `exec`'d, so the guard can tell it is the app's own sealed code). Putting it through the
   proof gate too would be stricter and would change what a line may contain: owner's call.
7. **The pipeline is still plain text** (command channel, broker socket, cell vsock). `kos/silent.py` is
   built and tested but not wired, because wiring the broker makes `attach` ask for the password. Owner's
   call; listed in the README gaps table already.

### Roadmap

**P1 - One sealed core image (closes 2 and 3).** Build the core, the parts of the standard library it
uses, and `cryptography` into one zip at image-build time. `kos-boot` reads it once into a sealed
memfd, hashes *that*, and starts Python with `-I -S` importing only from `/proc/self/fd/N`, exactly as
apps already run. Then nothing the core imports is read from disk after the check. Cost: a build step
and a pinned list of stdlib modules. No new dependency.

**P2 - Kernel-enforced exec allow-list.** Extend the KOS LSM (`kernel/patches/0001-kos-lsm.patch`):
`bprm_check_security` and `mmap_file`/`file_mprotect` (for `PROT_EXEC`) refuse any file whose hash is
not in an allow-list loaded once from the signed image (the same idea as Linux IPE and IMA appraisal).
Set `vm.memfd_noexec=2` for confined apps so a sealed memfd can be *read* by the interpreter but never
executed as a program. Then even a fully compromised Python core cannot start an unlisted binary.
Tested in the existing QEMU harness (`kernel/test/run.sh`). Also: move the proof checker's import list
and builtins to allow-lists (verifier 3).

**P3 - A small native core monitor.** Move the enforcement that must never be wrong out of Python into
one small native program (target: under 3,000 lines): the password check and key derivation, the seal
check, the proof gate's hash binding, the memfd sealing and the sandbox launch, and command-message
validation. Python keeps everything else and becomes untrusted. The monitor uses the language's standard
library only, no packages. **Language: Rust with only `std`, no crates** (the owner's choice, 2026-12-15):
memory safety by construction; the Rust toolchain is needed at build time only, and the built monitor
is pinned by hash in the signed image like `kos-boot`.

**Changed 2026-12-20: the owner asked for x86 assembly instead of Rust.** Built so far, in
`store/core/native` (`kos-core`): the sandbox launch, and the check that the sealed image that runs is
the approved one, the password check with its key derivation, the seal check, the parsing of app
messages, the drawing of pixels with the password box on top, and the meaning of keys and mouse. Still Python: the proof gate and what `request`, `vault` and `service` messages mean. On 2026-12-23 the owner chose to move everything to assembly, apps
included. The proof gate still refuses compiled apps until the first one is ready and something replaces it. What assembly costs, plainly: no memory safety, so every input it reads
is checked in full before use and tested with damaged and random input. All but one are small fixed binary
formats; the exception, JSON from apps, is parsed in a process that can only read, write and exit;
and it is Intel/AMD only. What it buys: no compiler and no runtime library to trust, only the assembler.

**P4 - Proofs on the monitor.** The monitor is small enough for real proofs: its message parser and
state machine modelled and proved in Z3 (as `kos/proofs.py` does for the record layer today), with
differential tests that run the model and the binary on the same random inputs. Full seL4-style
refinement down to the machine code is years of specialist work and is **not** promised.

**P5 - Capabilities all the way down.** Per-app, per-command `permissions.json` checked by the proof,
capabilities handed over as descriptors per command, the KOS security module reduced to "refuse what
was not handed over" (steps 1 to 4 in "Permissions live with the app"). Then, as a separate and much
larger decision: seL4 as the kernel, Linux as an untrusted driver VM.

## The assistant: acting on its own without a blanket "just do it" mode

The owner asked for the assistant to be more convenient by doing routine things by itself. The design
keeps every KOS rule (the password, no app-to-app APIs, one exact action per grant) and adds tiers.

| Tier | What | How it is allowed | Undo |
|---|---|---|---|
| 0 Look | read files it was given, search, plan, draft text in its own space | always, no prompt (agentrun `free` tools) | nothing to undo |
| 1 Routine, reversible | open files, create drafts, rename and move inside a granted folder, organise, tag | **automatic under a narrow grant**: one action kind, one folder or app, an expiry (default 1 hour, at most 1 day), a use count, revocable any time (`kos autonomy revoke`). Minted once with the password. A normal autonomy grant, which can never derive key material | every action written to the AI journal first, with its before-bytes; undo reverses it |
| 2 Destructive or outward | delete, overwrite without a kept version, anything over the network, send anything outside the machine, change a permission or the firewall | **asks every time** in the OS's own prompt, with the password | deletes go to a trash space first; network sends cannot be undone, which is why they are tier 2 |
| 3 Never automatic | install, update or run an app, admin actions, keys and passwords, payments | the owner does it; no grant can cover it | - |

Rules that keep this from becoming "just do it":

* **No wildcard grants.** A grant names one action and one target, as every KOS grant does. "Everything
  for an hour" is refused by the grant format, not by good intentions.
* **Tier is decided by the OS, not the assistant.** Each tool declares its tier in `agentrun.Tool`
  (`free` / `write` / `every` / `asks_itself` already exist); a tool with no tier is tier 2. The model's
  text can never lower a tier.
* **One undo log, not two.** The "Add system search and AI audit view" work builds `kos/aijournal.py`
  (on top of #87): every agent run and tool call journalled with the permission that allowed it, the
  before-bytes sealed (`crypto` purpose `ai-before`), undo only when the file is still what the agent
  left, whole runs undone newest first, the store sealed and hash-chained with its head in the audit
  log. The tiers here plug into that journal's `permission` field (tier name plus the grant id) rather
  than adding a second log.
* **A grant ends early** when the assistant hits a refusal, when the owner locks the screen, or after
  N refused attempts (the `failed-requests` guard).

This is design only in this change: the agent tool harness is in an open pull request (#87), and the
tiers should land on top of it rather than collide with it.

## What I did not do, and why

* No new dependency. `kos-boot` lost one (OpenSSL).
* No rewrite of the core in another language: that is P3 and needs the owner's choice of language.
* No change to the privileged autonomy tier: the owner decided to keep it; the risk is written above.
* Not tested on real hardware or in the signed UEFI image; only in temporary folders on a Linux
  container with Python 3.13.
