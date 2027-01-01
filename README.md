# kernal-os (KOS) - a layer an app first operating system modification first/ security

**KOS** (also searched as *kernal os* / *kernel os*) is an open-source,
security-first operating system built on its own patched Linux kernel (`kernel/`), written in Python.
It has no background services, no cached logins and no autostart: every
action needs your password. Apps are sealed zip files run in a Landlock +
namespace sandbox, and it adds a built-in malware scanner, parallel
micro-VM kernels, and a command line that understands nine human languages.

**Keywords:** secure Linux OS, hardened Linux distribution, password-protected
operating system, Landlock sandbox, LUKS2 encrypted boot, KVM micro-VM,
sandboxed apps, malware scanner, multilingual command shell, Python OS.

## Rules

These five rules govern every change to KOS. A change that breaks one is wrong.
These rules govern every change to KOS. A change that breaks one is wrong.

1. **Everything needs verification.**
   - In the OS: every action goes through `Authority.authorize(action, target)`
     and needs the password typed for *that* action. A new command or feature
     must add its action to `ACTIONS` in `kos/auth.py` and call `authorize`
     before it does anything. **One password per admin command:** a short
     admin command that needs several actions (`kos write`, `backup restore`,
     `settle`, `skills --out`) asks once, inside `Authority.once()`, and every
     later action of that same command reuses that typing. Each action still
     gets its own grant and its own audit line (`granted-once`); the key is
     wiped when the command ends, an admin-slot password is never reused for an
     owner-only action, and a long-running session (an app asking the OS) never
     opens `once`. **The admin session is the one exception to "every time":**
     `kos admin on` (or logging in with the admin password) asks once, then
     everyday commands in that terminal run without asking until it ends; see
     "Admin session" below for what still asks. A new action must be put in one
     group of `kos/elevate.py`, or it always needs the password. A second kind of verification (a `requires`
     dependency, a security scan, a signed seal) adds to the password; it never
     replaces it.
   - In the work: nothing is called done until it has been run and checked.
     Tests pass, or the failure is reported as it is.
   - **Nothing runs unproven.** Every app carries `proof.json`. At install and at
     every launch the OS recomputes the proof from the app's own bytes (`kos/proof.py`);
     no proof, a proof that does not match, code that breaks a rule, code that does not
     compile, or a compiled binary (which cannot be checked) means the app does not
     install and does not run. System apps are apps, so the rule covers them too.
   - **Apps may use any numbers; the protocol carries whole ones.** Inside its own code an
     app may use floats, `/`, `Decimal`, `Fraction`, `math`, `statistics` and the clocks, as
     normal software does. What it sends to the OS is whole: the command protocol refuses any
     number with a point or exponent, and NaN/Infinity, and `kos.sdk` says which value it was
     before it is sent. (Until 2026-12-23 decimals were banned inside apps too. That stopped
     normal software and protected nothing: the sandbox and the protocol check hold the line.)
2. **Everything is an app.** Features ship as sandboxed `.kapp`s that talk to
   the OS only through the command protocol (`request` for system functions,
   `service` for the OS's own information and actions - `kos/servicespec.py` is
   the whole list - each with the manifest permission it needs and the password
   typed in the OS's own prompt). What is not an app is the kernel: the patched
   Linux in `kernel/` that enforces what apps may connect to, open and trace, and
   a small core: the sandbox launch, the password and seal checks, the reading of app messages and the
   drawing of pixels, compiled (`store/core/native`, x86-64 assembly), and in Python the rest of the protocol, input
   and the text screens,
   still to be moved down into it - see the gaps table for what is
   done and what is not. The taskbar, the App Library and the OS's own apps
   (audit log, firewall, files, ...) are the model.
3. **Every connection is blocked by default.** Any connection between anything
   (app to internet, app to app, app to cell, the OS to the internet, inbound
   listeners, any protocol, any port) is denied until a firewall rule allows it.
   - Websites are blocked too. A site installed as an app follows the same
     rules as any other app.
   - The firewall is an app. It holds no power of its own: it asks the OS, and
     every change needs the password. Enforcement stays in the OS, so the
     firewall app being broken or hostile leaves the default at deny.
   - A rule names one app, one host, one port and one protocol. No wildcards
     unless typed out.
   - Using a privilege asks at the moment of use, after the password that ran
     the app, in the OS's own prompt. Grants last until the app exits unless
     you explicitly make one permanent (which costs a password).
   - Every connection is encrypted and verifiable. Plain-text connections
     (`http://`, FTP, anything unencrypted) are refused, never silently
     upgraded. The peer's certificate and host name must verify, with no
     "continue anyway" and no switch to turn it off. A redirect may not move
     from encrypted to plain.
   - The browser tells you on every page that websites can see your IP address.
   - Every allowed and every blocked attempt goes in the audit log.

4. **The whole pipeline is encrypted.** What you see, what you click, the
   commands between the app and the OS, and the OS's calls down to the kernel
   and hardware: screen <- `frame`/`screen` <- app <- `key`/`pointer`/`button`
   <- OS <- kernel <- hardware. Apps never touch the kernel or hardware; only
   the OS does. Every channel between separate parties is encrypted and
   authenticated. `kos/crypt.py` is the channel (X25519 + HKDF-SHA256 +
   ChaCha20-Poly1305 from the vetted `cryptography` library, keyed by the
   password); where it is and is not used is in the gaps table below.

5. **Fractions or decimals, whichever one is accurate.** A number that is not
   whole is held exactly, as a `Fraction` (`kos/exact.py`), and may be written
   either way when both are accurate: `7/2` and `3.5`, `1/8` and `0.125` (any
   value whose decimal ends). When only one is accurate, that one is used:
   `1/3` is written `1/3`, never `0.333`, and a value a binary float cannot
   hold (`0.1`) is `Fraction(1, 10)` or `frac("0.1")`, never the literal `0.1`.
   A decimal is never rounded. `float()` and `/` between numbers are still
   breaches in KOS code (they lose accuracy without saying so): use `//` or
   `Fraction(a, b)`. `exact.show_best` writes a number for a person the
   accurate way (`3.5`, `1/3`). The one place a float may be received is the
   code that reads hardware or a library, which converts it at once with
   `from_hardware` (exact, loses nothing). `kos/rulecheck.py` finds breaches (a
   decimal literal passes only if the float holds exactly what is written:
   `0.5` passes, `0.1` does not) and `tests/test_fractions_rule.py` fails if
   one is added. *This is the OS-code rule. It does not bind apps (rule 1).*

6. **Proofs for everything that can be proved.** Where a rule can be stated as
   maths it is proved with the Z3 solver (`kos/proofs.py`, run with
   `python3 -m kos.proofs`), with negative controls showing each proof can
   fail. Where it cannot (a password prompt, a sandbox, a library), it is
   covered by tests that try to break it, and the gaps table says which is
   which. A proof is about a model; the tests check the model against the code.

8. **Data is encrypted where it sleeps, and a broken defence yields only an
   error.** Encryption is a physical-level measure that must still hold when the
   device is off, when it is stolen, and when every software defence above it
   (the OS, the sandbox, even the kernel) has been broken. Assume they can be.
   - **At rest, all of it.** Everything KOS keeps - disk, vault, shared folders,
     cookies, passwords, the AI key, audit log, backups, sync folders, swap,
     hibernation images and crash dumps - is ciphertext whenever the device is
     off, locked, or the key is not present. Authenticated encryption only
     (ChaCha20-Poly1305 or AES-256-GCM from the vetted `cryptography` library),
     never a cipher of your own, never "decrypt, then check".
   - **The key never sits beside the data.** It exists only as (a) a memory-hard
     derivation (scrypt or Argon2id) from the password, and/or (b) a secret held
     by hardware (TPM or secure element) that releases it only to an unchanged
     boot chain. It is never written to disk in clear, never handed to an app,
     held in memory only while unlocked (the master key in `kos-core keys`, derived
     keys in `kos/secret.py` `SecretBytes`, locked pages), and zeroed on lock and shutdown.
   - **A break gives an error, not data.** A virus, a thief or a hostile process
     with full privilege but without the key reads random-looking bytes. A wrong
     key, tampered or foreign data, a changed boot chain or missing hardware
     gives one uniform error: same text, no partial plaintext, no hint which
     check failed, written to the audit log (the way `kos/silent.py` answers a
     bad peer). No "continue anyway", no fallback to plain, no recovery path
     that skips the key.
   - **Quantum-resistant.** Symmetric keys are 256 bits (a quantum computer
     halves that to 128 bits of security, still out of reach). Anything wrapped,
     exchanged or sent uses the X25519 + ML-KEM-768 hybrid, both mandatory
     (`kos/silent.py`). No RSA-only or elliptic-curve-only key wrapping, no
     128-bit keys, no key derived from a short secret without the memory-hard
     function.
   - **What it cannot do** (so nobody claims it can): data that is unlocked and
     in use is readable by whatever runs with the key's rights; a stolen
     password is a stolen key; a weak password is brute-forced offline. The gaps
     table says what is and is not covered.

9. **A file is the bytes the drive returns, and KOS checks what it can see.** An SSD or
   NVMe drive senses the charge in its cells, corrects errors and levels wear inside
   closed firmware, and hands the OS finished bytes; there is no standard command that
   returns charge levels. So KOS makes no claim about cells. It holds itself to what
   the OS can do: a read the drive reports as failed is an error, never an empty or
   part-read file; code that reads a user's files goes through `kos/fileread.py`
   (regular files only, links never followed); and data KOS has to trust is checked by
   KOS itself with a hash or a seal (`kos/crypto.py`, rule 8), because a drive can
   return wrong bytes without saying so.

5. **Everything is separate.** One app, one job. Every function is its own app,
   and anything that has a different screen is a different app: not a tab, a
   mode or a page inside another app. This covers the whole system, not only
   what is drawn: mouse, keyboard, display (screen), desktop background,
   taskbar parts, settings, status views, each tool. A function with no screen
   is still its own program (`kos pack`: one `.kapp` per program).
   - **The `apps/` folder is where the OS's functions live: one folder per function,
     each folder one app** (`store/apps/mouse`, `store/apps/keyboard`, `store/apps/display`,
     `store/apps/wallpaper`, `store/apps/taskbar`, ...). An app's code is in its own folder and
     nowhere else: no app code in a shared folder, no logic shared between apps by
     importing it. The one thing an app imports from the OS is `kos.sdk`, the
     protocol client. `tests/test_apps_folder.py` fails on any other `kos` import.
   - Before adding a screen, mode or setting to an app, make a new app.
   - Separate apps do not call each other. They share through permissions and a
     shared folder (`owns:`/`uses:`, `kos grant`), never an app-to-app command.
   - What stays in the OS is enforcement only: the password and its overlay,
     the sandbox, reading the real devices, command validation, drawing to the
     framebuffer. An app for the mouse, the keyboard, the screen or the
     background is a front-end that *asks* the OS (`request`); it never opens a
     device, and the OS decides. The trusted overlay is never an app, because
     an app could cover or fake it.
   - A built-in that is not enforcement and is not yet an app is a gap. List it
     in the table below; do not add to it.

5. **Every layer guards itself.** The pipeline has six layers, in this order,
   and each one has its own security check that does not rely on its
   neighbour having done its job (`kos/guard.py`):

   | layer | what it is | its guard (`guard.LAYER.CHECK` in `kos audit`) |
   |---|---|---|
   | graphics | pixels (`display.py`) | `frame-budget`: an app that draws faster than any real app does ends |
   | text | plain characters only (`textsurface.py`, `run text NAME`) | `page-budget`: a transcript flood ends the app; plus `KOS\|`/`app\|` on every line (below) |
   | button clicker | clicks and keys (`devices.py`, `session.py`) | `event-shape`: only a well-formed key / click / scroll goes on, coordinates clamped, movement beyond a budget dropped |
   | app commands | `protocol.py` | `message-budget`, `prompt-budget` (6 password requests a minute), `failed-requests` (5 and every request is answered no) |
   | kernel | `sandbox.py` | `attest-process`: the app's process is looked at in `/proc`: not root, `no_new_privs` on, no capabilities, seccomp on, its own user and (unless allowed) network namespace |
   | hardware | the OS only | `no-device-handles`: an app holding `/dev/*`, `/sys/*` or KVM is killed |

   A guard that finds a hostile or unconfined app ends the session (exit 125);
   one that finds a bad event or a pointless request answers only that.

**The text layer** sits between the graphical layer and the button clicker.
`tui.py` is "non-graphical but kind of graphical": it takes over the screen and
paints. `run text NAME` is the layer under it: the OS prints a plain
transcript on the ordinary screen, no colours, no cursor movement, no alternate
screen, no mouse, so it works on a serial console, with a screen reader or into
a file. Every line the OS prints starts `KOS| ` and every line from the app starts
`app| ` (also each wrapped piece), and anything unprintable in app text becomes `?`,
so an app cannot write a line that looks like the OS - a fake password prompt
included. The password prompt is printed once by the OS and nothing typed
for it is echoed. Any app that has a `tui` mode runs as text with no repack: it
speaks `screen` and is told `tui`.

**Drawing with characters** (`run chars NAME`, `kos/textdraw.py`) is the other
text way to show an app: a *graphical* app's own `frame` ops are drawn on a grid
of character cells (shades for fills, box and line characters, text as text), full
screen, with the mouse working. It needs no framebuffer and no colour, so a
graphical app or the whole desktop (`kos boot desktop --chars`) works over SSH or
a serial console. The app is told `graphical` and does not know: every graphical
app runs in `chars` with no repack, and a manifest cannot declare it. A click is
told to the app at the pixel in the centre of its cell, and a rectangle fills a
cell exactly when that centre is inside it, so what is drawn is what a click hits.
Every cell holds one character the OS vetted (no escape sequence can come from an
app); the title bar, status bar, pointer and password overlay are the OS's and are
drawn last; work per frame is bounded and dropped ops are counted. An app in a
`chars` (or `text`) session that opens another app gets it shown the same way.

**System apps work as text and graphically.** An app that is one of the OS's own
(taskbar, App Library) or holds `system` or a `service:GROUP` permission must list
both `tui` and `graphical` in its manifest, or the manifest is refused
(`kapp.SYSTEM_MODES`). That makes every system app usable in all four views:
`tui`, `text`, `graphical`, `chars`. A system app that only has text pages says
`App(pages=True)`: when the OS opens it graphically the SDK draws each page as a
frame with a Back / Up / Down / OK button row, a click on a button is its key, and
any other click is the cell a `tui` app would be told.

5. **No APIs between apps.** Apps never get a direct way to call each other
   (no app-to-app endpoints, sockets or message types). Two apps that need to
   work together do it one of two ways, and the OS is in the middle of both:
   - **A shared folder** ("space"): the owner app declares `owns:NAME`, a
     partner declares `uses:NAME`, and the user lets it in with
     `kos grant APP space:NAME`. The permission store alone decides who may
     read or write.
   - **Commands**: the app sends a command through the protocol (`request` for
     system functions) and the OS checks, permissions and logs it.
   If neither can do the job (for example live data between two machines), that
   is a gap to report in the table below, never a reason to add an API.

Agent skills for AI agents working on this repo live in `.claude/skills/`:
`kos-rules` (these rules as a checklist) and one per layer of the pipeline -
`kos-graphics`, `kos-text`, `kos-input`, `kos-command-protocol`, `kos-kernel`,
`kos-hardware`.

### Where the code does not meet the rules yet

Honest list, so nobody assumes these are covered:

| Rule | Gap |
|---|---|
| Proof gate | The "proof" is a **static check against a fixed rule set plus a successful compile, bound to the exact bytes**. Verifier 2 (2026-12-12) closed 29 known ways past verifier 1 (import aliases, `__builtins__`, dunder attributes outside an allow-list, `sys.modules`, `os.system`/`exec*`/`spawn*`, `types.FunctionType`, frames, format fields that read attributes; the ones that only made a decimal are allowed again since 2026-12-23), and every app process now starts a **runtime guard** (an audit hook in `kos/loader.py` `_BOOTSTRAP`, installed before any app code) that refuses compiling anything but the app's own proven files, starting programs, `ctypes` and frame access as they happen (`tests/test_runtime_guard.py`). An audit hook is not a sandbox. The plan to go further is `docs/PROOF_BEFORE_RUN.md`. **The whole OS is proved, on the device**: apps at install and every launch, and the core by `kos-boot`, which runs the proof checker (`kos/coreproof.py check --core`) over the exact core it is about to start, at every boot, and refuses a core that fails however it was sealed. The core rules: no shell, no pickle/marshal, `eval`/`subprocess`/`ctypes`/`importlib` only in the files listed with a reason, no new decimal. GitHub runs the whole-tree check on every push as an early warning only; nothing is trusted because of it. Still trusted, and said so in `docs/PROOF_BEFORE_RUN.md`: the checker itself, the interpreter, `kos-boot`, the kernel, firmware and the CPU. The core rules are weaker than the app rules, and `image/mkimage.sh` does not use `kos-boot` yet. Still not seen statically: `getattr`/`setattr` with a name built at run time. It is not a formal proof that an app is secure or correct, and the sandbox is still what contains it. It cannot see: code reached by string tricks the banned names do not cover, or what an app imports from the `kos` package (OS code, not in the app's zip, not covered by its proof). Compiled binaries are refused outright, so `kos convert` output (a `.deb` binary) can no longer be installed, and an app installed before this change has no `proof.json` and must be re-packed. The OS's own code is **not** decimal-free: 1,106 uses remain in 64 files (clocks, throttle delays, the office packs). `tests/test_proof.py` holds that to a ratchet (`kos/nodecimal_baseline.json`): it may fall, never rise. OS-side modules are not proof-checked at all; they are what the proof gate is built from. |
| Per-command permissions and encryption levels | `kos/capability.py`: an app's `permissions.json` lists, per command, each object (space, file, folder, service, no wildcards) with its rights and level 0-7. Rule: read at or below the app's level, write only at its own level (no writing down), and the level AND the list must both allow. One key and one signing key per level, so an app at level L can open 0..L and write only L, enforced by encryption and signatures rather than by the kernel. Z3-proved that data never flows down, with two negative controls; the app proof refuses an invalid file and binds it into `proof.json`. **Wired for shared folders:** a storage request names its command (`vault.command`), a folder takes its owner's level when created, and the OS checks level AND list on every read and write for apps that ship the file. **Sealed by the keys:** every item and summary in such a folder is encrypted and signed at the folder's level and bound to its name, from a ring the OS builds from the password-typed data key at launch (`kos attach` asks the password again); old items stay readable and are sealed when the owner next opens the folder. **Not yet:** private data, files, folders and services have no level, no app ships the file, lowering a level is not built, the sealed mark sits in the unsigned permission store, and an app names its own command, so a hostile app can always name its widest one. |
| Claims, zero-day hunting and breaches (`kos prove`, `kos/claims.py`, `kos/probe.py`, `kos/vulnscan.py`, `kos/breach.py`, `kos/prooffix.py`, `kos/proofwriter.py`, `kos/zeroreport.py`) | An app may ship `claims.json`: properties of its functions "for every input of this domain". Verifier 3 binds the file into `proof.json` and checks every claim at pack, install and every launch, **point by point over the whole domain, inside the app's own sandbox**; a claim that fails, or that is only true for a few cases (no variable, a fixed example, one point, a domain that hides a failure just outside it, a function called at under half the points or on few different inputs, a claim no wrong version of the function can break, a function that returns an object of its own), means **the app does not run**. The checker cannot be argued with from inside the app: its result is one line stamped with a random number sent before any app code ran, it calls private copies of itself and of the builtins, and anything else on its line refuses the app (`tests/test_prove.py`, 13 attacks with controls). `kos prove scan` finds unknown bugs of known kinds (static rules for traversal, tar extraction, SQL from text, secrets in code, weak hashes and randomness, ReDoS, endless loops, memory sized by input; fuzzing of every top-level function in the sandbox) with a written 1-10 severity; `kos prove fix` keeps a fix (mechanical, or from the AI with `--ai`) only if it compiles, adds no rule break, keeps every claim true and removes the finding; `kos prove write` drafts claims (templates, or the AI) and keeps only what the checker accepts. **An app that tries to break a proof is declared a virus at once** (a runtime-guard refusal, writing on the checker's line to fake its answer, or holding the shape of a bypass already caught): it is listed by name and by the SHA-256 of its bytes, its installed copy is moved to the quarantine folder, and every later install, update or run of it fails with the scanner's `VirusFoundError`; a false claim or a broken rule is an ordinary bug, refused but not called a virus. **At run time** a runtime-guard refusal is a proof breach: the app is killed at once, declared a virus (`kos prove release` only if it was a mistake), the statement's shape is learned so any app holding it is refused before it runs, and a report is queued; `kos prove report --send` files it on GitHub (severity 7+ as a private advisory with a public issue that leaves the details out), with the password each time. **Not covered:** a claim is proved only over its declared finite domain (plus the widened points), not for all integers, and not for inputs the app really meets; a function written to notice it is being checked can pass; the 1-10 score is a fixed formula, not CVSS; static rules give false alarms and miss things, and fuzzing finds crashes, hangs and guard refusals, not logic bugs; a breach is only what the runtime guard sees (an audit hook, not a sandbox); nothing is sent to GitHub without the password, so a breach is reported when the owner next sends the queue, not instantly; the incident, quarantine, learned-signature and report files are plain JSON (0600) under the OS's state, **not encrypted at rest** (rule 8); the GitHub sending was tested against a fake server only; claims are optional, so an app with none runs on the rule proof alone. |
| Core in compiled code (`store/core/native`, `kos/corelaunch.py`) | The sandbox launch is x86-64 assembly (`kos-core`, no C library): it re-hashes the app's sealed image, applies the KOS kernel confinement, root drop, no_new_privs, namespaces, limits, Landlock and seccomp to itself, and becomes the app; any failed step or unknown input starts nothing (`tests/test_corelaunch.py`). The typed password and the master key live in a helper from the same program (`kos-core keys`, `kos/corekeys.py`, `tests/test_corekeys.py`): it reads the password from the terminal itself, does scrypt, the chip secret and the verifier, and gives out only derived keys, never the password or the master key; the administrator's slot uses the same helper. **Everything that decides about administrator power without asking you is compiled too** (the owner's rule of 2027-01-01): an admin session, and one app run as administrator, is a helper of its own (`admin.s`, `kos/coreadmin.py`, `tests/test_coreadmin.py`) with the only hold on that session's master key. It looks who asks (user, terminal session, user namespace), decides with its own table what is free, what needs a yes and what needs the password (`actions.s`, written from the groups in `kos/elevate.py` by `mkactions.py`), writes the log line before it says yes, and ends by itself. Every line of the authorization log is written by compiled code, with its chain and its anchor (`audit.s`), and so is the count of wrong passwords and the wait after them (`throttle.s`). The seal of an app is made and checked there too (`kos/corecheck.py`, `tests/test_corecheck.py`). What an app sends is parsed by a helper from the same program (`kos/corewire.py`, `tests/test_corewire.py`), one per connection, which enters strict seccomp (read, write and exit only) before its first byte and gives back a message built anew and checked in full: what is drawn, and every field of a `request`, `vault` or `service` message (`asks.s`; the services come from `kos/servicespec.py` through `mkservices.py`). Python then decides whether this app may have what it asked for, and does it. In graphical mode the pixels are drawn by another such helper (`kos/coredraw.py`, `tests/test_coredraw.py`): it keeps the app's drawing to itself and makes the output anew each time, the password box last; on a real screen it opens `/dev/fb0` itself and Python never has the picture, elsewhere Python can only read it. The real keyboards and mice are found, opened, taken and read by a third helper (`devices.s`, `kos/coreinput.py`, `tests/test_coredevices.py`; the mouse only once it is allowed), which afterwards can only read, write, wait and set a keyboard's repeat. What the keys and the mouse mean, in all 12 layouts or from a terminal, is worked out there too (`tests/test_coreinput.py`), and the keys are wiped after each answer. The terminal of a session is taken, read and given back by one more (`tty.s`, `kos/term.py`, `tests/test_coretty.py`), also when KOS itself is killed. Python gets every key as an event, except while KOS asks for a password inside an app's screen: then the program that reads the keys keeps them, says only how many there are, and hands the password straight to `kos-core keys` (`secret.s`, `tests/test_coresecret.py`). Outside an app's screen a last one asks: the line where commands are typed, also the one the assistant reads along with, yes or no, and whatever is typed hidden (`ask.s`, `live.s`, `kos/prompt.py`, `tests/test_coreask.py`); it writes the question without anything a terminal could obey, does not show what is hidden, and gives the terminal back also when KOS is killed. What is written on a terminal (the text page, the plain transcript, a graphical app's picture in half blocks or drawn with characters, the password box, the commands of the `cmd` mode) is put together and written by another such helper (`kos/coreterm.py`, `tests/test_coreterm.py`), so no character of an app can be part of an escape sequence. **Memory:** assembly has no compiler that checks bounds, as Rust has. In its place a build for tests (`tests/guardbuild.py`) puts an unreadable page on both sides of every buffer and table, so touching anything next to one is a crash; the other tests run in it and it gets broken and oversized requests (`tests/fuzzcore.py`, `tests/test_coreguard.py`, which also takes checks out and sees that this is noticed). That finds mistakes, it does not prove there are none, and the stack and reads of the wrong place inside a buffer are not covered. **By the owner's choice** (2026-12-31) the move stops here: the other commands and the apps stay in Python, and apps have to pass their proof. **Not covered:** recovery keys, pairing codes and bundle passphrases still pass through Python (moving them needs a cipher written by hand, which the rules forbid), and so does every derived key while it is used (a Python that was taken over could ask for any derived key, also the one that seals apps); asking the password question and trying again (it is also drawn inside an app's screen, and a security chip is read there), remembering that you allowed an app to look at something, checking and trimming the authorization log, the signed record of the administrator keyboard, autonomy tokens and the admin commands themselves (`kos admin`, `kos adminslot`, `kos write`), the proof gate, deciding on and carrying out what an app asked for (permissions, the password question, the work itself), what a typed command means and the wording of the questions are still Python, and Python still chooses which paths and limits an app gets; Intel/AMD 64-bit only; a tree where it is not built, and the Debian package (no binaries in it), use the Python versions and `kos doctor` says so; tested on a stock kernel, not on the KOS kernel. |
| Store layout and native boot binary | `store/apps/` holds the 16 OS apps (moved from the old top-level `apps/`); `store/core/boot/kos-boot.c` is a compiled C binary that links only the C library (its SHA-256 is written from FIPS 180-4 and checked against the NIST vectors and hashlib) and checks every file under `kos/` and `bin/` **and the interpreter** (pinned as `@interpreter`, started with `fexecve` on the hashed descriptor) against a sealed SHA-256 manifest, refuses anything owned by someone else or writable by group or others, and only then starts the core with a clean environment; every failure gives one message. `tests/test_core_boot.py` (24 tests, hostile manifests, links, extra and missing files, wrong interpreter, loose permissions). **Not done:** the core itself is still Python (`kos/`, ~21,000 lines); no C or Rust rewrite of auth, seals, sandbox, protocol or devices exists; enforcement is still not an app (rules 2 and 6 stand until the owner changes them); about 150 suite/pack apps keep their code in the shared `kos/office/`; the manifest is only trustworthy inside the signed pre-boot image; a file can still change between hashing and Python opening it (narrowed by the owner checks; closed by P1 in `docs/PROOF_BEFORE_RUN.md`); the interpreter's standard library, site-packages and shared libraries are not hashed. Not tested on real hardware. See `store/README.md`. |
| System search and memory (`kos/recall.py`) | **Built, local only, words not meaning.** An inverted index with BM25 ranking in whole numbers and exact fractions over the folders the owner adds (`search.add`, the Search Folders app), searched together with the assistant's notes and the AI journal. Sealed at rest (purpose `search-index`, one error on any break). File content comes through `kos/fileread.py` (rule 9). **Not met / not built:** no semantic search (a word that is not there is not found); no live watcher (the index is brought up to date when asked, `search.refresh`); a file inside a searched folder that changes is re-read only then; the index holds the first 240 characters of each file, so it is readable text about the owner's files, protected only by the seal and the password. Not written in C: it is Python like the rest of the OS core; a native port would belong with the trusted-core work. |
| Autofill for every app (`kos/autofill.py`, the Autofill app) | **Built, local only, rules not a model.** Any app with `service:autofill` asks for one field (`autofill.suggest`) or hands over text it shows (`autofill.remember`); the password is asked every call, in a prompt that names the OS-chosen kind of field and the app. Secret fields and card numbers are refused before the prompt. Sealed at rest (purpose `autofill`, one error on any break). **Not met / not built:** an app must still declare `service:autofill` and call the SDK (no app gets it without the permission, and the generated suite apps' text fields do not call it yet); a password per fill is heavy; field kinds are guessed from English labels and fixed patterns, not a model; addresses are found only in `12 Elm Street` form; the OS cannot see or undo what an app does with a value once given; the Contact Manager's own `contacts` folder is not read (people are added on the card). |
| AI journal and undo (`kos/aijournal.py`, the AI Audit app) | **Built for the local agent.** Every run and every tool call (done, failed, refused, or "no") is journalled with what the OS saw, the model's stated reason (labelled as unchecked), and the permission that allowed it; a call that changes files has their before-bytes sealed first (purpose `ai-before`). Undo puts files back only if they are still exactly what the assistant left; a whole run undoes newest first. The journal is sealed, hash-chained, and its head is written into the authorization log on every save, so a flipped byte, the wrong key, a deleted journal or an older copy put back gives one error. With no journal, file-changing tools are refused. **Not covered:** the web, `run_code` and reads cannot be undone (marked so); a file over 1 MiB is changed without a copy and marked not reversible; the anchor check looks at the newest 400 audit lines, so a journal swapped after a very busy log is only caught by the seal and the chain; the before-copies live as long as their entry (2,000 entries). Snapshots of the whole system are a separate piece of work. |
| Command palette (`kos/cmdtiers.py`, `apps/search`) | **Every `kos` command is named with a tier** (look, change, lasting, admin), checked complete by a test. Enter on a command that is an app now opens that app *as that command*: the OS checks the pair (`system.palette_check`) and writes `command.run kos NAME [tier] opens APP` in the authorization log before the open asks its password. **Not met:** a command that is still the OS's own (`setup`, `passwd`, `run`, ...) cannot be run from the palette, by design: the row shows the exact line and tier to type in the terminal. Tiers describe stakes; they do not replace the password (rule 1). |
| Store layout and native boot binary | `store/apps/` holds the 16 OS apps (moved from the old top-level `apps/`); `store/core/boot/kos-boot.c` is a compiled C binary that checks every file under `kos/` and `bin/` against a sealed SHA-256 manifest (libcrypto) and only then starts the core with a clean environment; every failure gives one message. `tests/test_core_boot.py` (18 tests, hostile manifests, links, extra and missing files). **Not done:** the core itself is still Python (`kos/`, ~21,000 lines); no C or Rust rewrite of auth, seals, sandbox, protocol or devices exists; enforcement is still not an app (rules 2 and 6 stand until the owner changes them); about 150 suite/pack apps keep their code in the shared `kos/office/`; the manifest is only trustworthy inside the signed pre-boot image; a file can change between hashing and Python opening it; the interpreter is not hashed. Not tested on real hardware. See `store/README.md`. |
| Admin session (`kos admin on`, `kos/elevate.py`, `tests/test_elevate.py`) | **Bound to the terminal session, not to you**, like `sudo`: any unconfined program started in that terminal while it is on can use it (sandboxed apps cannot; the holder checks their session and user namespace). The master key stays in the holder, but a derived key a program was given stays good until the password changes. Tested as root in a container, over a real pseudo-terminal; **not on a booted KOS**. `kos-init` is root and the owner's shell is not: what `kos-init` writes in KOS's state (the audit log, the failed-login counter, the administrator lease) is handed to the owner (`kos/paths.py`, `tests/test_boot_ownership.py`), or the owner could not authorize anything. So the log is protected from the owner's own programs by its hash chain and password anchors, not by file permissions, and cutting its end off is still not noticed. Files other commands create without `atomic_write` in an admin (root) shell may still be root's. |
| Run as administrator (`kos run --admin`, `kos/elevate.py` `AppRun`, `tests/test_run_admin.py`) | The same holder as the admin session, answering for one app and tied to that app's process, so it has the same limit: an unconfined program started in the same terminal could talk to it. **It is not root:** the sandbox is unchanged, so an app gets nothing it does not ask the OS for. An app that may look at files and also has network access can send out what it looked at without another question, which is what running it as administrator allows. Attached from another terminal, or swapped for an update without a restart, the app is an ordinary one again. Tested as root in a container over a real pseudo-terminal, **not on a booted KOS** or with an exclusive administrator keyboard. |
| Verification | `pack` needs the password too (`app.pack`, refused before anything is written). Still run with no password: `list`, `ps`, `dirs`, `help`. `attach` asks for no new password, and `setup` cannot (no password exists yet). What used to show private state without one - `audit`, `activity`, `security`, `doctor`, `firmware`, `owed`, `ls`, `scan file`, `cell list`, `spaces` - is an app now, and asks for the password in the OS's own prompt every time it reads (actions `audit.read`, `activity.read`, `security.check`, `system.read`, `file.view`, `cell.list`, `space.list`). Not tested on real hardware: the OS's prompt on a framebuffer. |
| Connections blocked | **On the KOS kernel,** every connection of every confined app is denied (connect, bind, listen, send to an address) unless the owner added a rule: one app, protocol, direction, IP address and port, typed out, no wildcards. Every allowed and every blocked attempt is logged and copied into the audit log. **Not covered:** (1) a stock kernel enforces nothing - a boot with `kos.require_kernel=1` on the signed command line (the shipped `kernel/cmdline.txt` sets it) refuses to start, and refuses to run any app, without the KOS kernel; (2) only confined apps are covered - connections made by the OS itself, by anything outside the sandbox, and from inside a kernel cell (its guest kernel does not have the module) are not blocked or logged; (3) rules are IP addresses, never names (resolving a name is itself a connection), and a change reaches an app the next time it is opened; (4) the kernel cannot tell encrypted from plain traffic: an allowed address and port can carry anything, and encryption and certificate checks are still enforced only inside the `web` example (`check_url`, `fetch`); (5) the `network` yes/no and the rules are decided when the app is launched, not at first use; (6) the kernel keeps the newest 256 log lines until the core copies them into the audit log (when an app ends, or when the firewall app reads); a burst in between overwrites the oldest and the loss is counted and written. |
| Pipeline encrypted | Nothing is encrypted. The command channel is plain JSON lines over a socket (`Channel` in `kos/protocol.py`). The real exposure is the broker socket (`kos open`/`attach`: any process running as you can connect) and cell vsock. The kernel module's rule and log files (`/sys/kernel/security/kos/`) are local files only the core can open; they are not encrypted either. Encrypting needs a vetted library; the standard library has no authenticated encryption and KOS has no third-party dependencies yet. |
| The KOS kernel | Linux 6.12.116 with `kernel/patches/0001-kos-lsm.patch` (`security/kos`), built by `kernel/build.sh`, which refuses a source tree whose SHA-256 is not the pinned one and fails if any option in `kernel/kos.config` is missing from the final config. **Tested:** `kernel/test/run.sh` boots it in QEMU with a test program as PID 1 - 96 checks that a confined app is refused (sockets, device nodes, ptrace, rule changes) and that the same call works once the core allows it - on a minimal build and on the full hardened build. **Not tested:** real hardware, KVM, any CPU but x86_64, and stacking with SELinux or AppArmor (neither is configured). The module is out of tree and uses LSM id 114, which is not registered upstream; a new Linux version needs the patch rebased. |
| Everything is an app | **Done:** 18 commands are apps - `audit`, `activity`, `security`, `doctor`, `firmware`, `ls`/`cat`/`explore`, `view`, `scan file`, `optimize`/`settle`/`owed`, `cell`, `convert`, `skills`, `grant`/`spaces`. The command line only opens the app (`kos/launchmap.py` lists which); the app asks the OS through the service layer. **Not done:** (1) the OS still has a Python core: the password check, seals and the app loader, command validation and the session loop, the audit chain, drawing and input, `init`. Phase 1 moved only the enforcement of apps' network, device and ptrace access into the kernel; moving more is not started. (2) Kept in the command line because a new machine needs them before any app exists: `setup`, `install`, `update`, `remove`, `permit`, `list`, `help`, `line` (apps with the same jobs exist: Software Updates, Terminal, KOS Help). (3) The OS's own machinery: `run`, `open`, `go`, `ps`, `attach`, `close`, `boot`, `desktop`, `extend`, `dirs`, `admin`, `write`, `usb`, `aios`, `do`, `exec`, `backup`, `pack`, `passwd`. (4) Limits of the converted ones: Files cannot write (a write needs the exclusive administrator keyboard: `kos write`); Skill Maker previews, and `kos skills --out DIR` (which writes the files through the guarded write) stays a command; the Package Converter still parses the package in the OS, not in the app, and writes its output with a plain create; `scan watch` stays a command because it is a watcher; the Terminal app opens other apps but shows none of their output. |
| Connections blocked | The AI is the first connection the OS makes on an app's behalf and it follows the rule: no endpoint configured means refused and logged (`net.ai` `blocked`), one endpoint only, password per ask, no redirects. Two honest limits: a model on this computer is reached over plain `http://` to a literal loopback address (the bytes never leave the machine, but it is not encrypted, and the rule as written says no plain text); and the API key sits in `<state>/ai.json` (mode 0600, refused if wider), sealed with `kos/crypto.py` (rule 8); a key an older KOS wrote in clear is sealed the next time it is used. The `ask` call blocks the session for up to 30 s. There is still no firewall for anything else. An app's empty network namespace blocks it by default, but the `network` permission is one yes/no at launch that gives the app every host, every port and the ability to listen. Only apps are covered: nothing yet blocks or logs connections made by the OS itself or from outside the sandbox. Privileges are decided at launch, not when first used. Encryption and certificate checks are enforced only inside the `web` example (`check_url`, `fetch`); any other app with the `network` permission can still open plain sockets until connections go through the OS. |
| Pipeline encrypted | Nothing is encrypted. The command channel is plain JSON lines over a socket (`Channel` in `kos/protocol.py`). The real exposure is the broker socket (`kos open`/`attach`: any process running as you can connect) and cell vsock. Encrypting needs a vetted library; the standard library has no authenticated encryption and KOS has no third-party dependencies yet. |
| Everything is separate | **Partly met; most of the OS is still not split.** Done: `apps/` holds the taskbar, App Library, mouse, keyboard, display, wallpaper and the split backup programs, each in its own folder, and a test refuses any shared `kos` import except `kos.sdk`. The mouse, keyboard and display apps are **read-only status screens**: the OS has no settings layer (no pointer speed, key repeat, layout, resolution or brightness), so there is nothing for them to change yet; `request status` is how they ask, it needs no password (like `apps` and `focus`) and a refused ask is not written to the audit log. The wallpaper is only a colour the taskbar fills its own screen with: apps still clear their own canvases and the OS draws no desktop of its own. The taskbar reads it only after `kos grant taskbar space:wallpaper --level read`. **Not done:** `store/apps/app-library` still imports the shared `kos.office.finder` and holds both the list and the search (search should be its own app); the taskbar still holds the bar, the open-apps list and the pins in one app; the password and boot prompts stay in the OS on purpose (an app could cover or fake them). Most CLI commands (`audit`, `activity`, `security`, `doctor`, `firmware`, `optimize`, `scan`, `spaces`, `permit`/`grant`, `runtimes`, `cell`, `usb`, `folders`, `passwd`, `install`) are OS code with no app in `apps/`, and the office packs in `kos/office/` and `examples/` still ship many functions per app. Apps still live in `examples/` too (`hello`, `web`, `ai`, `backup`). `kos desktop install` now installs and permits six apps, so it asks for more passwords than before. Not tested: the graphical drawing of the new apps on a real screen. |
| Catalog apps in their own folders (`suite/split.py`, `suite/engine/qnum.py`, `suite/verify.py`, `tests/test_split_apps.py`, `docs/CATALOG_APP_LIST.md`) | **All 316 catalog entries now have their own `apps/NAME` folder** (rule 6): 254 generated apps that do (part of) their job, 59 screen-only apps for entries marked 'none', and 3 changed or hand-written (below). Most are **generated** from the shared `kos/office` engine, not hand-written: `python3 suite/split.py write` rewrites each module so it makes no decimal (`a / b` -> `qnum.qdiv`, `0.25` -> `Q(1, 4)`, `float()` -> `qnum.qf`, `math.sin` -> `qnum.sin`, `x ** y`, `time.time()`, `%` formats, `json`, `Decimal` -> `qnum.Dec`, `complex` -> `qnum.cx`), keeps only the code the app can reach (tree shaking), turns relative imports into sibling imports, copies in `qnum.py`, and runs every file through the proof gate. An app that still fails the gate or imports OS code besides `kos.sdk` is not copied; three were instead changed: **Script Editor** is hand-written (`suite/special/script-editor.py`): it edits lines, saves in its own storage and checks syntax with `ast.parse`, but **cannot run a script** (running needs `exec`); **Terminal** is hand-written (`suite/special/terminal.py`): it only understands `open NAME` and `help` and asks the OS to open the app (the command language lives in `kos.lang`); **Endpoint Protection System** keeps only the sensitive-data scan, the malware scan needs `kos.scan` and stays in the Scanner app. The 59 entries marked 'none' are **screen-only apps** (`apps/NAME` shows what the app is for and why KOS cannot do it, asks for no permission, does nothing else). **Checked:** every folder packs; `suite/verify.py` runs each against the shared version with the same scripted keys (8 key scripts, plus graphical mode for the 9 drawing apps): 254 of 264 runs show identical screens, the other 10 differ only in numbers shown without a trailing `.0` or zeros (`2` for `2.0`), or in a random seed or a clock (games, password generator, music library, image generator); about 31,000 calls of the kept functions with the same arguments agree except where the new code is more lenient (it accepts a list where the old raised); the exact-number library is tested against `Fraction` and `math` (`tests/test_split_apps.py`, 26 tests). **Not covered:** (1) the **Ctrl-N assistant box is not in the generated apps** (it would add about 2,000 lines to each); the shared `kos/office` versions still have it. (2) **The generated folders are copies**: 600,000 lines of Python across the folders, mostly `ui.py` and `qnum.py` repeated, because rule 6 forbids sharing code; an engine fix is made in `kos/office` or `suite/engine` and written again, and a test fails if a folder drifts. (3) **The shared `kos/office` apps still exist and still build** (`suite/gen.py`); nothing was switched over, so each app exists twice until the owner decides which one the catalog installs. (4) **Numbers are ratios, not floats**: whole results are `int`, others are `Q`; sin, cos, log, exp and non-square roots are rounded to 20 decimal places and any ratio whose denominator would pass 10^40 is rounded, so a long calculation is not bit-for-bit the float result (the unit tests allow 1e-12). Text made with a precision (`{x:.2f}`) prints decimal digits as text, as an `int` does; `str()` of a non-whole number prints `7/2`. This is a **deviation from the 'show 7/2, never 3.5' rule** for text the app asks to be rounded; the owner should decide whether to keep it. (5) Only the first screens of each app, with 8 scripted key sequences, were compared with the original; deeper screens, saved-data round trips and most graphical drawing were not. (6) Not run inside the real sandbox or through `kos install`: the core does not import on this branch (`kos/paths.py` and others are unparseable, the same failures with and without this change). (7) A few apps have no `qnum` call at all but still carry it: it is copied whenever any maths was rewritten. |
| Pipeline encrypted | `kos/crypt.py` is a real, tested encrypted and authenticated channel (X25519 key agreement per connection, HKDF-SHA256 with a password-derived secret mixed in, ChaCha20-Poly1305 records, authenticated length, one key per direction, counters that only go up, a close record so a cut connection is detected). 21 tests try tampering, replay, reordering, dropping, reflection, truncation, a wrong password key, hostile headers and counter exhaustion; known-answer tests check the library against RFC 7748 and RFC 8439. **It is not wired in yet**: the command channel (`Channel` in `kos/protocol.py`), the broker socket (`kos open`/`attach`: any process running as you can still connect) and cell vsock are still plain JSON lines. Wiring the broker needs the password-derived key at both ends, which means `attach` would ask for the password (a behaviour change, so the owner decides). Not covered even once wired: message sizes and timing are visible; a stolen password key defeats it; Python may keep copies of keys in memory. It adds a dependency (`cryptography`, in `requirements.txt`, now `>=47` for ML-KEM); KOS had none. Its key agreement is X25519 only, which a quantum computer breaks; `kos/silent.py` (next row) is the quantum-resistant protocol. |
| KOS-SILENT/1 (the one protocol for any connection) | `kos/silent.py`: **built and tested, not wired to any connection yet.** It grants nothing (the only operations are send, receive and close; no record type carries a permission, a name or a request; it opens, binds, listens and accepts nothing, so it is handed a connection the firewall already allowed; it exposes no peer name, id or address; it imports nothing that decides anything - a test fails if that changes) and gives nothing away (no banner, version, length or type in the clear; the handshake is random-looking bytes; every handshake message is 1248 bytes and every record 1040, so a message's size shows only to the nearest record; nothing is negotiated, so nothing downgrades; a peer without the shared secret gets **no reply at all**, and every handshake failure is the same one message). It is encrypted and quantum resistant: **X25519 + ML-KEM-768 (FIPS 203) hybrid, both mandatory and both mixed into every key**, a 256-bit shared secret (`Grant.key`, from the password) mixed into the key schedule and the handshake, ChaCha20-Poly1305 records with one key and one counter per direction, fresh keys per connection (forward secrecy). Built only from the vetted `cryptography` library, which now must be >= 47 (the first with ML-KEM); if it cannot do ML-KEM the module will not import, there is no fallback to X25519 alone. 39 tests in `tests/test_silent.py` try tampering, replay, reordering, dropping, reflection, truncation, unknown record types, bad padding, oversize messages, a wrong secret, garbage and silent peers, a classical-only peer, and a lying ML-KEM or X25519 secret; three mutations of the code (ML-KEM dropped from the keys, an answer to a bad peer, unchecked padding) were each caught. Three size and padding claims are proved in Z3 with negative controls. **Not covered:** (1) nothing uses it yet: the command channel, the broker socket (`kos open`/`attach`) and cell vsock are still plain JSON lines, and wiring the broker means `attach` asks for the password (a behaviour change, the owner decides); (2) both ends must hold the same 32-byte secret, so it links KOS to KOS (and to cells), **not to an ordinary website**, which needs TLS 1.3 with an X25519MLKEM768 group; (3) it does not hide that a connection exists or the IP addresses at both ends, nor when records are sent or how many (no cover traffic): hiding who talks to whom takes a mixnet, a VPN only moves that trust to its operator; (4) a stolen password key lets its holder open new connections (it does not open recorded ones); (5) ML-KEM is young: the hybrid is there so a flaw in either half alone does not break a connection; (6) the replay memory for first messages is per process, the last 4096; (7) Python may keep copies of keys in memory; (8) the ML-KEM and X25519 code is the `cryptography` library's, which is not proved; the Z3 claims cover only the sizes and padding. |
| Encrypted at rest, error on break (rule 8) | **The rule is written; the code meets it only in a few places.** Today: the root volume is LUKS2 (`kos-init`, pre-boot environment), and the Credential Manager's store (`kos/credentials.py`, `<state>/credentials.bin`) the AI key (`<state>/ai.json` holds `key_enc`, opened in memory for one question), whole-system snapshots (`<state>/snapshots/`) and saved routines (`<state>/routines.bin`) are sealed with `kos/crypto.py`: AES-256-GCM from `cryptography`, a random 256-bit data key wrapped under a key from the scrypt master (`<state>/keyring.bin`), one subkey per purpose, the purpose as associated data, and one error (`cannot decrypt`) for a wrong key, a flipped byte, a cut file or a wrong purpose. A password or chip change re-wraps the data key crash-safe (`crypto.rekey`: staged, then swapped; the next unlock finishes a swap a crash interrupted); it does **not** re-key the data, so an old password plus an old copy of `keyring.bin` still opens it. Everything else is **in clear** once the volume is open: the vault and shared folders (`kos/vault.py`), cookies and passwords stores, the audit log, backups, firewall store contents, sync folders. Nothing is sealed per app or per item under a password-derived key, because the session does not hold the master key while an app runs. The key is derived from the password; **no TPM or secure-element release is built**, so the key does not depend on an unchanged boot chain. Swap, hibernation and core dumps are not covered by any KOS check. A wrong key does give an error at the LUKS layer, but nothing makes the *other* paths (a bad seal, a tampered vault item) answer with one uniform error: several return their own messages. Quantum: `kos/silent.py` is the hybrid channel (built, not wired); LUKS2 uses 256-bit symmetric keys, but its password KDF and any TPM wrapping are whatever the host's `cryptsetup` is configured with, and KOS does not check them. **Not tested:** any of this on real hardware, and no test yet fails when new code writes secrets in clear. Until a check exists, review every new write to disk against rule 8 by hand. |
| Whole-system snapshots and routines are OS core, not apps | `kos/snapshot.py` and `kos/routine.py` run in the OS: a snapshot reads and rewrites every system tree, and a routine runs OS commands, which no sandboxed app can do. The Shortcuts app is the front end for routines (it calls them scripts, and *asks* through the `shortcuts` service); there is none for snapshots yet. Snapshots are file level on ext4, not block level: a power cut in the middle of a restore leaves a part-old, part-new system (run the restore again, or restore the automatic "before restoring" snapshot). Owners are restored only as root. A restore refuses any file it would write that does not scan clean or is over the 64 MiB scan limit, so a large changed library can block a rollback. Both are Python, not native binaries. |
| Fractions or decimals, whichever is accurate (rule 5) | Enforced for new code only. 390 inexact decimal uses (`float()`, `/` on numbers, and literals like `0.1` that a float cannot hold exactly) still exist in 35 files (mostly `kos/office/` packs: audio, ML, geo, calc, media, and clock/timeout code in `firmware.py` and `cli.py`). `tests/fractions_baseline.json` records them so they cannot grow; none is converted yet. It was 680 in 44 files before the rule changed from "no decimals" to "whichever is accurate": the 290 that went away were exact literals (`1.0`, `0.5`, `0.0`) that were never wrong, not code that got fixed. **Not covered:** `kos/admin.py` (recorded at 3) cannot be scanned at all because it does not parse at HEAD (a checker that cannot parse a file reports nothing, so its old count is kept, not zeroed); the checker looks at the literal, not at what later arithmetic does with it (an exact `0.5` times an inexact float is inexact); it is an AST scan that misses `a / b` between two plain names (could be a `Path` join) and floats that come from library calls. **Apps are not bound by this rule** (rule 1): they may use floats, and only whole numbers cross the command protocol. The catalog apps made by `suite/split.py` still use exact numbers, by their own check (`inexact`). The Calculator store app still says "answers are shown as 7/2, never 3.5" and cites "rule 6" (in `manifest.json`, `app.py`, the store table, `docs/STORE_TODO.md` and the README store list): it always shows the fraction, which stays accurate, but that wording is out of date. |
| Files are the bytes the drive returns (rule 9) | `kos/fileread.py` is used by the search index and the AI journal; `tests/test_fileread.py` covers links, folders, devices, limits and a read the drive fails. **Not covered:** most other reads in `kos/` still use plain `open`/`read_bytes`; files with no hash or seal of their own (the owner's documents) are only as good as what the drive returned, so silent corruption in them is not noticed; drive health (SMART) is not read. This replaced the rule that files are read by cell charge level: no drive reports levels to an OS, so that code only turned finished bits into pretend levels and back, at many seconds per MiB against about 1 ms for a normal read. |
| Utilities (`apps/running-programs`, `apps/disk-usage`, `apps/checksum`, `apps/hex-viewer`, `apps/duplicate-finder`, `tests/test_utilities.py`) | Five apps, each opened by a command: `kos programs`, `disks`, `checksum`, `hex`, `duplicates`. **Running Programs** (`kos/programs.py`) lists every program with user, memory and processor use, and stops one after your password; a stop is tied to the program's start time and a pidfd, so it cannot reach another program with the same number, and it refuses KOS itself and the first program. Command lines are never read. **Disk Usage** (`kos/diskuse.py`) shows how full each disk is and what fills a folder; one password counts a whole tree. **Checksum**, **Hex Viewer** and **Duplicate Finder** (`kos/filebytes.py`) read ordinary files only and never follow a link. **Not done:** nothing here changes a file: no hex editing, no deleting of duplicates (KOS has no service that lets an app write or delete your files); no disk repair or partitioning; no history, and no disk or network use for each program. A count stops after 2 minutes and says so. Never tried on a booted KOS image. |
| Text Opener (`apps/text-opener`, `kos/textfile.py`, service `files.text`, `tests/test_text_opener.py`) | Opens any Unix text file by its path, or from a folder list: no ending needed (the `#!` line and the name say what it is), any size (parts of at most 256 KB, from the start or from the end, with line numbers that stay right across parts), Unix/Windows/old Mac line endings, UTF-8, UTF-16 and Latin-1. The password prompt names the real file behind a link; folders, devices, pipes and files with zero bytes in them are refused. **Not covered:** it only reads (`kos write` changes a file), it does not open compressed logs (`.gz`) or files inside a zip (the Files app does zips), find looks in the part that is open and not in the whole file, and each part asks for the password again unless an admin session is on. On the framebuffer, letters outside Latin are still drawn as a box (a terminal shows them). |
| Proofs | Six claims about the channel are proved with Z3 (nonce never repeats, length header round-trips, sizes fit, counter cannot wrap, replay and skip refused). They prove the model, not the `cryptography` library or Python, and nothing is proved for the sandbox, the password prompt or the firewall. Z3 is a development dependency (`requirements-dev.txt`). |
| Everything is an app | Asking for "everything an app" is **not** met: this change added the AI as an app (`examples/ai`) and the browser's `ask`, and made the core smaller to ship, but did not move any existing built-in out of the OS. `kos ai set|show|clear` is OS code (it holds the endpoint and key, which an app must never see). `kos convert` is built into the OS, not an app, and like `pack` it writes its output with a plain create rather than the guarded `file.write` path. Converted programs have no stdin, no network and no arguments yet, so only simple non-interactive programs are useful. `kos skills` is built into the OS, not an app (an app can't write files, and it needs the command list, which no `request` returns yet). With `--out`, every file is a separate guarded write, so it asks for the password once per file; the empty `kos-app-NAME/` directories are created without the guarded path. The line shell (`kos line`), `ls`/`cat`/`explore`, `scan`, `audit`, `activity`, `optimize` and `settle` are built into the OS, not apps. Only the taskbar and App Library are apps today. |
| Everything is an app | `kos convert` is built into the OS, not an app, and like `pack` it writes its output with a plain create rather than the guarded `file.write` path. Converted programs have no stdin, no network and no arguments yet, so only simple non-interactive programs are useful. `kos skills` is built into the OS, not an app (an app can't write files, and it needs the command list, which no `request` returns yet). With `--out`, every file is a separate guarded write, so it asks for the password once per file; the empty `kos-app-NAME/` directories are created without the guarded path. The line shell (`kos line`), `ls`/`cat`/`explore`, `scan`, `audit`, `activity`, `optimize` and `settle` are built into the OS, not apps. Only the taskbar and App Library are apps today. |
| Modding layers | `kos/overlay.py` merges mod files over a base in an owner-chosen load order (see `docs/MODDING.md`). Nothing reads files through it yet, the CLI's base is empty because KOS has no core file set, and the writable `user` layer is memory only. Most of the wider "modding-centric OS" list (Wasm sandbox, hot-swap with state serialization, watchdog rollback, input hooks, driver processes) is **not built**; that doc says which items and why. |
| Programs | `ask:ACTION` permissions only cover the five `request` actions that touch the backup vault, the app list and the read-only kernel status (`apps`, `backup`, `backup_add`, `backup_remove`, `kernel`). `open`, `close` and `focus` stay inside `system`, which is still all-or-nothing (and all of them at once): a program that opens other apps holds the whole `system` permission. `network` is still one yes/no per program. Programs of one app get separate data folders and share only through `owns:`/`uses:` spaces, but nothing stops you permitting every program of an app, which gives that set of programs the union of their powers. The old single-app `examples/backup` (one program, `system`) still ships and is still the one the older tests cover. `kos install FOLDER` asks the password once per program. Only ordinary apps can be programs, not extensions or mods yet. Not tested: a graphical-mode run of the split backup programs (they have a text page only). |
| Programs | `ask:ACTION` permissions only cover the four `request` actions that touch the backup vault and the app list (`apps`, `backup`, `backup_add`, `backup_remove`). `open`, `close` and `focus` stay inside `system`, which is still all-or-nothing (and all of them at once): a program that opens other apps holds the whole `system` permission. `network` is still one yes/no per program. Apps of one group get separate data folders and share only through `owns:`/`uses:` spaces, but nothing stops you permitting every app of a group, which gives that set of apps the union of their powers. Single-file apps are covered by packing, install and permit tests, but **no single-file app has been run in the real sandbox yet**, and a single-file app must be Python (`app` / `app:FUNCTION`). Permits are now pinned to the file's hash, so updating an app (new bytes) means `kos permit` again; permits made earlier have no pin and are unrestricted. The 200-character id limit is the only bound on group depth. The old single-app `examples/backup` (one program, `system`) still ships and is still the one the older tests cover. `kos install FOLDER` asks the password once per app. Only ordinary apps can live in a group, not extensions or mods yet. Nesting apps inside a folder app (the older `mail.compose.attach` layout) is now refused; use a group. Not tested: a graphical-mode run of the split backup programs (they have a text page only). |
| Org blueprint | `docs/ORG_BLUEPRINT.md` maps the "organization-centric OS" blueprint to KOS. Only the parts that fit inside one sandboxed app exist: Semantic Graph and Rule Router (`kos/office/pack_org.py`). The semantic object kernel, graph file system, matrix workspaces, state snapshots, data bus, structured pipes, component apps and the kernel event router are **not built** (they need the kernel, a window manager or cross-app access). Both apps keep data in clear, bounded, and their hash chains are not signatures. |
| Cookies and passwords | `cookies` and `passwords` are manifest permissions (`kos/kapp.py`). Each unlocks its own OS-kept store (`<state>/appdata/<app>/cookies/`, `.../passwords/`) through the `vault` command's `store` field (`secret_put/get/keys/delete` in the SDK). `storage` does not reach them and they do not reach `storage`; an app without the permission is refused and the refusal is logged, as is every use (the key name, never the value). `kos secure` lists which permitted apps hold them, and a manifest update that adds one is refused until you permit again. **Not covered:** values are stored **in clear** on the LUKS2 volume (the same gap as the vault): there is no password-sealed encryption, because KOS has no vetted authenticated cipher and adding one is the owner's decision. Reading them does not ask for the password (the run permit and the password at launch still apply). Nothing in the browser (`examples/web`) uses them yet, so there is no cookie handling or login filling. Not tested: a real sandboxed app using them. |
| File summaries | Every user file has a text summary (`kos/summary.py`): vault and shared-folder items (a `.summaries/` folder beside them, rewritten on each put, removed on delete, created on first ask for older items), `kos write` (printed, stored by content hash under `<state>/summaries/`), and backed-up files (stored the same way, shown by `kos backup list`). File search indexes the summary and shows it first. The summary is the kind, size, shape and a quoted start ("PNG image, 64x48 pixels", "text drawing, 3 lines"): it does **not** describe what a picture shows, which would need a model. Text is summarised too, with no exemption; the quoted start is untrusted and cleaned. **Not covered:** apps cannot ask for a summary (no `vault` protocol op, so no new message to validate yet); files an app only ever saw through `kos ls`/`cat`/`explore`, or anything written outside these three paths (for example `kos convert`, `pack`, and the OS's own plain writes), get none; summaries of removed backups and overwritten `kos write` files are not pruned; a summary is only as old as the last write, so a file edited outside KOS is stale until it is written again. |
| Pictures | `kos/vectorize.py` turns pixels into `rect`/`line` ops, it is not an image codec. Small, flat pictures (icons, pixel art, diagrams) are exact; a photo is posterised and blocky because it must fit 5000 ops, and the cap on input is 512x512 pixels. No antialiasing or alpha, and no file decoding (PNG/JPEG): the app hands it rows of colours. Tested through the real `Framebuffer` and the protocol validator, never on `/dev/fb0` or the terminal backend, and no existing app uses it yet (the image editor still exports files only). The **load effect** (`kos/reveal.py`, see "Load effect" below) sits on top of it and has the same limits, plus its own: see the "Load effect" row. |
| Load effect | `kos/reveal.py` + the `load-effect` settings app + the `load-preview` demo app give **pictures an app hands to `App.scene`** the full effect. Every graphical window now follows the same switches in the OS (`kos/windows3d.py`, see the "Windows in 3D" row), without the unblur. For pictures: a *thing* is a connected patch of one colour in a pixel picture; the 48 biggest are animated, the rest stay flat, and a thing needing more than 2000 boxes (a comb, dither) stays flat. Blur is blocky cell-averaging mixed into the interface colour, not a Gaussian. The measuring band is never drawn: the thing is shown as a filled shape the size of the band, filled in rows one source pixel tall, so its edge is stepped. In 3D the unblur steps draw only blurred top faces; walls and shadows appear on the last frame, and a small thing can blur away at the coarsest steps. 3D is drawn with `rect`/`line` only (no polygons, no depth buffer): walls are 1-pixel strips along each thing's exposed edges, things are painted lowest layer first (no sorting between neighbours), shadows fall on the ground only, and layers come from containment (a thing inside another thing's box is one layer up), not from any depth in the picture. A busy picture drops walls, then shadows, then lifting to stay inside the op budget (`Rendered.note` says which). The band ends within one source pixel of the true hull (whole-number rounding). The pause between frames is `select.poll`, so it is whole milliseconds and a slow app blocks its own events while it plays. The setting reaches an app only after `kos grant APP space:load-effect --level read`. Not tested: on `/dev/fb0` or the terminal backend, with a real mouse (frames are checked against the protocol validator and the headless `Framebuffer`; the pointer is simulated). |
| Windows in 3D (`kos/windows3d.py`, `tests/test_windows3d.py`) | Every page an app draws in **graphical** mode stands up: its parts (bars, panels, buttons) get a side facing the mouse and a shadow, near the mouse space is bent (the foot of each part is drawn towards it, along a curve), and the first page arrives with each part growing out of a point, large ones first, a little too far and back. The parts' faces never move, what is added is always drawn under the page's own words and buttons, and the password box is untouched. On until the owner switches it off in the Load Effect app (arrival and 3D apart); off if that setting is corrupt. **Not covered:** text, `tui` and `cmd` screens have no 3D. The parts are guessed from the drawing commands (48 biggest, at least 16x9 pixels), so an app that draws no boxes, or a picture made of tiles, stays flat, and a wrong guess gives a side to something that is not a window. It is one app per screen, as before: there is no window manager, so nothing overlaps. The added drawing shares the 30 ms per frame: the Python drawing took 16 to 18 ms for the desktop at 1920x1080, `kos-core` 1 to 7 ms. Tested on the headless screen only, never on `/dev/fb0`, a booted image or with a real mouse. |
| Image to 3D (`apps/image-to-3d`, `kos/picfile.py`, services `picture.list` and `picture.open`, `tests/test_image_to_3d.py`) | Turns one PNG, JPEG, BMP or PPM picture into a solid that turns on the screen, and saves it as an OBJ file. See "Image to 3D" below for how. **The back is a guess** from symmetry; one picture does not hold it. Tried on pictures drawn by computer (seven shapes under four lights with noise and JPEG blocks: the outline matched 92% or better) and on **one real photo**, a steel cylinder with a logo over its corner. Hair, glass, busy backgrounds, several lights and a thing cut off by the edge will go wrong. One thing at a time, seen at 96 cells across, so small details are lost. Flat sides need a visible corner where three sides meet: 26 of 32 boxes turned at random were found, the others came out round. The light was up to 41 degrees off on the box and the mug. A shadow of the same tone as the thing can be taken for part of it. **Parts are found from the outline only**: a part in front of the middle (a button, an eye) or one with no dent beside it is not seen, all parts are centred at one depth, and hollow things come out filled. On 12 drawn things under four lights each, the 7 made of parts were always split, but 8 of those 28 pictures gave one part too many or too few, and 1 of the 20 pictures of a single piece (a ring) was split. No real photo of a thing with parts was tried. Only a rectangular label over one side is recognised as not belonging. A cylinder is only seen as one when it is tilted between about 8 and 65 degrees; a cone, cup or bottle seen from above still gets a rounded top. An S seen from the side cannot be told from a stick, so that is a choice, and how it bends is made up. HEIC, WebP and GIF are refused. The saved file is coarser than the screen (at most 200,000 characters, no texture, colours per point) and saving needs the administrator keyboard. |
| Desktop screen and Windows-key search | `apps/desktop`, `apps/search`, `kos/devices.py` (Meta key), `Session.route`, `tests/test_search_key.py`. **Still no window manager and no real popup:** each app owns the whole screen, so the Windows key *switches* to the search app, which draws a centred panel on the dimmed wallpaper colour; the desktop's icons are not visible behind it (a true overlay would mean the OS compositing one app's frame over another's, not built). Search matches installed **app names only** (no files, no web, no commands; the old App Library search in `kos/office/finder.py` is separate and unchanged). The Windows key works only from the real keyboard (evdev): a terminal cannot send it, so there is no key for it in `kos boot desktop` on a terminal; the lens on the Dock does the same switch. It does nothing until the keyboard is booted. **The look is the Mac's** (`kos/look.py`, `tests/test_look.py`): every window drawn with `Canvas.window`, and every text page shown graphically, has a grey title bar with three round buttons. Red closes the app; **yellow and green are only drawn** (an app cannot put itself aside, Ctrl-Q does that). A few apps that draw their own page (whiteboard, photo and map tools) still have their old bar. The Dock holds the App Library, search, the favourites that are installed (a fixed list in the app) and what else is open, with a dot under open ones. The password box and the font are unchanged. Some icons have a picture made of boxes, the rest a letter, a click chooses and a second click opens (password prompt in the OS's own overlay), no drag, no windows. **Top menu bar:** search, AI assistant, settings, reminders, sound, Wi-Fi, battery and a date and clock along the top; a click switches to that app when it is open, else asks the OS to open it (same password prompt), and names the app when it is not installed. The icons are **launchers, not live readings**: the desktop opens no device, so Wi-Fi and battery show no signal or charge, the speaker is drawn crossed out because apps get no audio device, and the bell opens Reminders (KOS has no notifications: apps cannot run in the background). The clock is read from local time in whole seconds and redraws on the next event after the minute turns (no timer event exists, so an idle screen can show a stale minute). `kos boot desktop` now opens up to three background apps, so it asks for a password for each one that is not already running; a machine installed before this keeps the plain taskbar and no popup until `kos desktop install` is run again. Not tested: on `/dev/fb0` or with a real Windows key (the key is tested through the evdev byte format and `Session.route`). |
| Search box | The Ctrl-N box and the App Library's `/` search (`kos/office/finder.py`) only *show*: a command hit is the line to type, never a run, and an app hit is a `request` the OS still asks your password for. File search covers only what the app can already read (its own vault plus the shared folders it was granted), at most 200 items and 20,000 characters each per place, and never keys that look like credentials (`llm`, `api_key`, `token`, `password`, ...), the agent's chat history or exports. That filter is a **name pattern, not a classifier**: a secret stored under an ordinary key name (say `note-7`) would be searchable by that same app. The App Library has no files of its own, so it searches apps and commands only, and its "Ask the assistant" row opens the `ai-assistant` app but cannot hand it your question. The command list is a generated table (`python3 -m kos.office.cmdindex --write`); a test fails if it drifts from `kos help`. Not tested: the graphical-mode drawing of the Ctrl-N box. |
| Migration and sync across operating systems | `clients/kosync/` (not a KOS app): a portable Python client for Linux, macOS and Windows with two separate programs - `migrate` (one encrypted, checksummed bundle of your folders and app list; an import checks the whole bundle first, fixes names the new OS cannot hold and prints every rename, never overwrites, never writes through a symlink) and `sync` (a three-way merge through any shared folder that only ever holds ciphertext; conflicts keep both versions). Format in `clients/kosync/PROTOCOL.md` with fixed test vectors. 60 tests (`tests/test_kosync.py`), and each safety check was removed in turn to confirm a test fails without it. **Not done:** no iPhone or Android app (no toolchain or device here; the protocol file is the contract for one); only run on Linux - the Windows and macOS name rules and the app lists (`winget`, `brew`) are tested as functions, simulations and fake command runners, never on those systems; **not a KOS app and not wired into KOS** - a KOS app cannot read or write arbitrary files (`files.read` returns up to 256 KiB of text, writes need the administrator keyboard), so a KOS front-end needs new `migrate.*` / `sync.*` services (spec, handler, `ACTIONS` entries, password before any read) first; this client therefore sits outside rules 1-6 (no `authorize`, no proof gate, no firewall rule - it opens no connection itself, the shared folder is whatever you mount); permissions, xattrs, ACLs, empty folders in sync and unused-object cleanup are not handled; the encryption has had no independent review. |
| Mouse pointer | `kos/pointer.py`, drawn by the OS in graphical mode: a plus (its middle is the exact click point) in a diamond in a circle, with an arrow outside that points the way the mouse last moved. Each pixel of it is white over a dark picture and black over a light one. While the mouse moves, the picture around it bends outward, more the faster it goes (full bend at two screen widths a second), and settles when it stops. The bend is drawn on the outgoing picture, stops above the status bar and is never drawn while a password prompt is up, so it cannot distort what the OS says; the app is told nothing. Where `kos-core` is built it draws the pointer and the bend too (`store/core/native/pointer.s`); how fast the mouse goes and where the arrow points is still worked out in Python. There is no setting to turn the bend off yet. The text modes (`tui`, `chars`) keep the terminal's own pointer or one inverted cell. Not tested: a real mouse, `/dev/fb0` or a real terminal, and the speeds are chosen, not measured. |
| Moving in from another system (`kos movein`, `kos shortcuts`, `kos/movein.py`, `kos/shortcuts.py`, `tests/test_movein.py`, `tests/test_shortcuts.py`, `tests/test_shortcuts_app.py`) | A folder map for Windows, Debian/Ubuntu, macOS, ChromeOS, Android and iPhone: user folders are copied into `/home/owner` (password first, before even the folder names are read; mode 0600, never executable; never overwrites, keeps both; never follows or writes through a link; the source is only read), system folders are listed with what KOS has instead and never copied, app settings only with `--settings` and only into `kos-staging`. Shortcut profiles per system: chords from the keyboard (`super-e`, `ctrl-shift-escape`, `alt-tab`) are taken by the desktop only for the moves it already makes (search, App Library, home, the app before, open an installed app with the password). **Not done:** lock screen, screenshot, clipboard history, power menu, sign-out, console switching and pinned-app keys do not exist in KOS, so those keys are listed as "not in KOS yet" and still reach the app; touch gestures are only listed with the key that does the same (no touch input); the Windows key now opens search on its **release** (so it can start a chord), and chords need the real keyboard (a terminal cannot send super or alt); `kos shortcuts` takes effect at the next `kos boot desktop` (a change in the Shortcuts app, as soon as you leave it); the owner's own keys (`shortcuts-own.bin`) are sealed under the password and a damaged file costs those keys, not the desktop, but a sealed file put back from an older copy is not noticed; a desktop opened with an autonomy token has the profile's keys only; a script started by a key runs on the plain terminal between two apps, so it is not drawn as a KOS screen; a script has no conditions, loops, waits or schedule; `shortcuts.json` is a plain file (the profile's name only), encrypted at rest only because the root is LUKS2; cloud-only files (OneDrive, iCloud, Google Drive) must be downloaded first; an iPhone is read through its DCIM folder only; not an app yet (it reads a whole other disk, which a sandboxed app cannot). Tested with folders built to look like each system and scripted key events; **not tested** on a real NTFS/APFS disk, a real phone over MTP, or a real keyboard. |
| Graphics frames | `kos/display.py`: graphical frames are queued and drawn in order onto the scene already on screen (the last frame, changed), not swapped in whole. Each render has a 30 ms drawing budget; once it runs out, only *big* ops (clipped bounding box of at least 1/16 of the screen, a `clear` always) are applied and small ones are dropped for good, so a dropped small change stays missing until the app redraws that area. Lines and text count by bounding box, so a thin line is always "small". An app that relied on each frame starting blank must now send `clear`. Not tested: timing on real hardware (`/dev/fb0`) or the terminal backend, and the 30 ms budget is a guess, not measured. |
| Keyboard app and layouts (`kos keyboard`, `store/apps/keyboard`, `kos/keylayout.py`, `tests/test_keyboard.py`) | Twelve layouts for a real keyboard (US, US international, UK, German, French, Spanish, Latin American, Italian, Portuguese, Swedish, Dvorak, Colemak) with AltGr and dead keys, key repeat (off, slow, normal, fast) and Caps Lock (Caps Lock, Ctrl, Esc, nothing). The app draws the keyboard, lights the key you press, types where you click, and saves through `keyboard.change` (password); the change holds from the next key on, in every app. **Password prompts always read US keys without Caps Lock**, as at start-up, so a layout can not lock you out. **Not done:** the on-screen keyboard types only inside its own app (an app may not send keys to another, so typing into other apps would have to be drawn by the OS); Latin-script layouts only; a terminal uses its own layout; Caps Lock has no light and starts off again in each app; `keyboard.json` is a plain file (three names), like `shortcuts.json`. Tested with scripted key events; **not tested** on a real keyboard. |
| Layer guards | `kos/guard.py` (rule 5, `tests/test_guard.py`). The limits (1,000,000 draw ops, 500 pages, 5,000 messages, 2,000 pointer moves a second; 6 password requests a minute; 5 failed requests) are **guesses well above any real app, not measurements**; a legitimate app that needs more is refused. The kernel guard reads `/proc` from outside: it **cannot see Landlock** (not in `/proc`), does not look at an app in a kernel cell (another kernel), and under `KOS_DEV_WEAK_SANDBOX` it skips the check and writes `weak` to the audit log instead of `pass`. The hardware guard only sees handles open *now* (every 2 s): an app that opens a device, uses it and closes it between looks is not caught (Landlock and seccomp are what stop the open). For an app opened with `kos open` the guard runs in whatever process attaches, from the pid in the instance record, with `KOS_DEV_WEAK_SANDBOX` read from the attaching process. The input guard cannot tell a real keyboard from a fast fake one: no key-rate limit exists. Not tested against real hardware; the real-process tests need Landlock. |
| Text layer | `kos/textsurface.py`, `run text NAME`. Tested through a pipe and in a real sandboxed session, **not on a real terminal, serial console or screen reader**; nothing says a screen reader reads `KOS\|`/`app\|` helpfully. The prefix stops an app forging an OS line but cannot stop an app writing text that *describes* a prompt ("app\| please type your password"); the real prompt is the one that starts `KOS\| == SECURE PROMPT`. A page is printed at most every 250 ms, so a fast animation is skipped, not queued. No pointer: an app that needs one cannot be used as text. It is a way to show a `tui` app, not a manifest mode (`modes: ["text"]` is refused). The `text` word is reserved, so an app cannot be named `text`. `run text --cell` was not exercised (no KVM here). `layers.traverse` is unchanged: three action layers (`gui`, `app`, `kernel`, the AI OS layers) - text is a pipeline layer, not a fourth traversal step. |
| Drawing with characters | `kos/textdraw.py`, `run chars NAME`. Tested with fake terminals, a real `Session` over a socket pair and the SDK's page drawing; **not on a real serial console, SSH session or screen reader**. Two honest misses: a rectangle thinner than half a cell is drawn as a rule (`─`/`│`) and a click may miss it, and a rectangle that contains no cell centre is drawn in the one cell around its middle, which a click may miss. No colour: brightness becomes shading, so two different colours of the same brightness look the same. `run chars --cell` was not exercised (no KVM here). A system app with text pages drawn graphically (`App(pages=True)`) gets a generic page with four buttons, not a designed graphical screen. |
| Self-healing | `store/apps/healing` (see "A self-healing app"). It heals **its own data only**: three checksummed copies of one counter in its private vault, repaired when damaged, missing or a write behind. **Not covered:** (1) a SHA-256 checksum detects accidents, it is not a signature: anyone who can write the vault can forge a consistent copy, and a forged copy with a higher generation wins; (2) if all three copies are bad the value is gone and the app restarts at 0 and says so, it cannot recover what no copy holds; (3) the app repairs itself while it runs, **the OS does not restart an app that dies**, and nothing heals the OS, the kernel or other apps (a corrupt `.kapp` is refused by the proof gate, not repaired); (4) the three copies share one disk, so losing the disk loses all of them; (5) the replicated counter is a demonstration, not a reusable healing layer: another app would have to carry its own copy of the logic (rule 6 forbids sharing it by import). Tested with a fake vault and a fake OS on a real socket, not in the real sandbox, because `main` currently does not parse (see the report in the pull request). |
| Local mesh | Design only, no code: `docs/MESH.md`. No pairing, peer transport, proximity sensing, camera or tether sharing exists, and the design conflicts with the firmware gate (radios are unbound at boot) and needs the same encryption dependency decision as the pipeline row above. |
| Smart home | `store/apps/home/` (`home.devices`, `home.pair`, `home.control`), `tests/test_home_apps.py`: three separate apps sharing the `home` folder (`owns:`/`uses:`, `kos grant ... --level write`); every record read back from the folder is checked and hostile ones are hidden and counted; levels are whole numbers (0-100, thermostat 10-30). **Not covered:** it controls nothing real - control stores what you asked for, because KOS has no device-to-device transport, no encryption on the wire and no device-side agent (see Local mesh); there is no `state` reported back; text mode only (no graphical screen); one writer at a time is assumed (two apps writing the same record: the last wins); limits (64 devices, 24/16-character names) are guesses; the apps are not installed by `kos desktop install`. **Tested:** the apps' own `main()` with a fake SDK, the proof gate, packing, and the real shared-folder permission store. **Not tested:** a run inside the real sandbox/session - the OS import chain is broken on this branch (see the note on the pull request). |
| Device chooser | `kos/compute.py` decides which device a task should run on (host processor, GPU, NPU, kernel cell, linked device) from the task's kind, memory, whether its data may leave this machine (`private`, true unless said otherwise) and whether it must run apart from the main kernel (`isolate`). It fails closed: a device that cannot be shown to pass every check is refused with its reason and there is **no fallback to a weaker place** (an isolated task with no cell gets *no device*, not the host). Whole numbers only. Reached through the `compute.list` / `compute.choose` services (manifest `service:compute`, password typed in the OS's own prompt before anything is read, every choice written to the audit log) and the `device-chooser` app (`kos pack store/apps/device-chooser`). Tested exhaustively (every task kind x memory x flags x subset of five devices) and with four mutations of the code that the tests catch. **Not covered:** (1) **It only decides.** No launcher asks it: `kos run`, `code.run`, `cells` and the sandbox still place work where they always did, so "every computational task" is **not** met. (2) **GPU, NPU and linked devices are listed and never chosen**, because KOS has no executor for them (an app may not open a device, and the OS has no GPU/NPU executor or run-a-task-on-a-peer action); `EXECUTORS` in `kos/compute.py` is the one table that changes when one is added. (3) The kernel lists a GPU or NPU but its memory and load cannot be read without opening a device file, so their size is *unknown* and a task that states a memory need is refused there. (4) The host processor's memory is `MemAvailable` at the moment of the call, not a reservation. (5) Linked devices are `online` if not paused; whether they are reachable is only known at connection time. (6) The affinity table (`AFFINITY`) is a judgement, not a measurement: nothing benchmarks a device. Not tested on real GPU/NPU hardware or with a real running cell. |
| Smart home | `apps/home/` (`home.devices`, `home.pair`, `home.control`), `tests/test_home_apps.py`: three separate apps sharing the `home` folder (`owns:`/`uses:`, `kos grant ... --level write`); every record read back from the folder is checked and hostile ones are hidden and counted; levels are whole numbers (0-100, thermostat 10-30). **Not covered:** it controls nothing real - control stores what you asked for, because KOS has no device-to-device transport, no encryption on the wire and no device-side agent (see Local mesh); there is no `state` reported back; text mode only (no graphical screen); one writer at a time is assumed (two apps writing the same record: the last wins); limits (64 devices, 24/16-character names) are guesses; the apps are not installed by `kos desktop install`. **Tested:** the apps' own `main()` with a fake SDK, the proof gate, packing, and the real shared-folder permission store. **Not tested:** a run inside the real sandbox/session - the OS import chain is broken on this branch (see the note on the pull request). |
| App Builder | `apps/app-builder/`, `tests/test_app_builder.py`: its own app (permission `owns:app-drafts` only, nothing else). Name, description and screens are checked (name rules copied from `kos/kapp.py`, since an app may not import it) and saved as `NAME.manifest.json` and `NAME.app.py` in the `app-drafts` shared folder. `kos desktop install` puts it in the store and you open it from the App Library. **Not covered:** it does not pack or install: the draft sits in a shared folder, not on a path, so `kos pack`/`kos install` cannot take it yet, and a service to pack and install a draft (password, scan) is not built; the starter code only shows a screen; text mode only; no edit or delete of drafts. **Tested:** validation with hostile names/descriptions/screens, a refused write, and that a saved draft packs through the proof gate. **Not tested:** a run inside the real sandbox/session. |
| Store (`apps/store/`) | 206 apps made from the default-app lists of Android, iPhone, Mac, Windows 11, Linux, Vision Pro, Google VR, Google Glass and the proposed iGlasses (`docs/REQUESTED_DEFAULT_APPS.txt`) and from six more request lists (`docs/REQUESTED_*.txt`: VR / AR, desktop, neural interface, functions, productivity, file viewers), merged by what each does (rule 6); a function the productivity suite or KOS already does is mapped to that app, not copied (`apps/store/README.md` lists every requested line and where it went). Generated by `python3 suite/store_gen.py write` from `suite/store_data.py`; each app is its own folder with its own code, imports only `kos.sdk`, and packs through the proof gate (`tests/test_store_apps.py`). **16 do a real part of the job, none is complete:** Calculator (exact fractions), Clock, Calendar, Contacts, Notes, Text Editor, Journal, Reminders, Passwords, Characters, Unit Converter, App Store (a list; it cannot install), and four that ask the OS for one function through a `service` (one service group each, password in the OS's own prompt, read only): Camera (one greyscale 128 x 96 still drawn as text, `service:camera`), Magnifier (one 160 x 120 still, zoom 1 to 4 times, `service:camera`), Hardware Inspector (processor, GPU, NPU, kernel cells and linked devices from `compute.list`, which no app used before, `service:compute`) and Tips (twelve fixed lessons, asks for nothing). **The other 190 are screens only** - each states what the app is for and which missing part of KOS it needs (audio, network rule, system service) and does nothing else; several of those entries describe a function KOS already has as an OS app (`audit-log`, `activity`, `security-check`, `files`, `kos-help`), so building them again would break rule 6 and they should be marked covered instead (`docs/IDEAS.md`; not done yet). **Not covered:** Camera and Magnifier take no video, no colour and cannot save a picture (no write service), and each picture asks the password again; Hardware Inspector does not list audio hardware, screens, printers or sensors; nothing here touches a microphone, radio, sensor, network or other app; Clock does not tick (an app gets no timer events); Passwords inherit the in-clear gap in the rows above; the app-store app cannot install; apps that already exist in KOS are not copied (`apps/store/README.md` lists them). **Tested:** every app's `main()` with a fake SDK, including refusals and hostile stored values; the four service apps (`tests/test_store_service_apps.py`) with every screen and service call passed through the OS's own validator (`kos.protocol.validate_app_message`), hostile and malformed answers, every terminal size down to 40 x 12, a check that each asks for exactly the services its manifest names, and the real SDK over a socket pair; 15 deliberate breakages of those apps were each caught by a test. **Not tested:** a real camera (the capture answer is the documented one, from the service's code, not from a run of it); the service handlers themselves, because `kos/services.py` cannot be imported on this branch (merge `c5885c0` left `kos/paths.py`, `store.py`, `admin.py`, `optimize.py`, `init.py` and `cli.py` unparseable, so the OS core does not start; `tests/test_sources_parse.py` fails on it); a run inside the real sandbox (this container's Python lacks `fcntl.F_ADD_SEALS`). |
| No reboot (`apps/norestart`, `kos/norestart.py`, `tests/test_norestart.py`) | After an update, an app that is already open keeps running the old file from memory. This finds those (each instance records the sha256 it was launched from; the install seal says what is installed), starts the new file next to the old one and closes the old one only when the new one is running (make before break: a failed start leaves the old app alone), through the same `layers.traverse` door as any launch, so the seal, the permit pin, the approved permissions, the sandbox and the firewall all still apply. Reached through `norestart.status` / `refresh` / `auto` / `stop` (manifest `service:norestart`, password in the OS's own prompt). Install it like the other function apps: `kos pack apps/norestart`, `kos install`, `kos permit`. **"Automatic" and the password rule:** you type the password once, for `norestart.auto`, for 1-24 hours. That starts a watcher (a fresh process, handed the keys over a pipe) that holds a *lease*: the seal, firewall and audit keys derived from the password, in locked memory, never on disk, wiped when the time is up, when you stop it, and in any process forked from it. A lease can authorize only `app.open` of an app whose file was updated and `app.close` of its old copy, once each, and cannot prompt; every such decision is logged as `lease:...` so it is never mistaken for a typed password. It never widens anything: a new file that is not permitted and pinned, that now asks for the network, `system`, `admin` or a new `ask:`, an installed version older than the running one, or an instance someone is attached to is left running and listed as `needs-you` / `in-use`. **Not covered:** (1) **a new kernel or new firmware still needs a reboot** (kexec is compiled out and modules must be signed): the screen says so, from a newer `/boot/vmlinuz-*` or `/lib/modules/*`, or from a note `kos/fwflash.py` leaves after a verified write; nothing else is checked, so a reboot reason this does not know about is not shown. (2) **The OS's own Python code is not swapped**: a process keeps the modules it imported. Apps that started before the OS files changed are listed as "restart the desktop, not the machine", and the watcher stops itself when the OS code changes under it instead of starting programs with old code. (3) The desktop's own apps (taskbar, App Library) are always attached, so they are never swapped by themselves. (4) An app's in-memory state is lost in a swap; its private data folder is kept. (5) While a lease is alive, anything that can read the OS process's memory holds three keys: the same trust as the session for one launch, for longer. Python may copy immutable bytes; measured here by scanning writable memory as root, one copy in the watcher and none in the broker it started, which is a measurement, not a guarantee. (6) `<state>/norestart/watcher.json` and `reboot-needed.json` are plain files (a pid, counts, reasons; no key): not encrypted at rest, so rule 8 is not met for them. (7) An instance started before the OS recorded its sha256 is `unknown` and needs one manual restart. (8) Polling is in whole seconds (no decimal sleeps), so starting and stopping the watcher can take a second longer than necessary. **Not tested:** a real kernel or firmware update, a person attached to a real desktop, and a real boot chain. |
| Device chooser | `kos/compute.py` decides which device a task should run on (host processor, GPU, NPU, kernel cell, linked device) from the task's kind, memory, whether its data may leave this machine (`private`, true unless said otherwise) and whether it must run apart from the main kernel (`isolate`). It fails closed: a device that cannot be shown to pass every check is refused with its reason and there is **no fallback to a weaker place** (an isolated task with no cell gets *no device*, not the host). Whole numbers only. Reached through the `compute.list` / `compute.choose` services (manifest `service:compute`, password typed in the OS's own prompt before anything is read, every choice written to the audit log) and the `device-chooser` app (`kos pack apps/device-chooser`). Tested exhaustively (every task kind x memory x flags x subset of five devices) and with four mutations of the code that the tests catch. **Not covered:** (1) **It only decides.** No launcher asks it: `kos run`, `code.run`, `cells` and the sandbox still place work where they always did, so "every computational task" is **not** met. (2) **GPU, NPU and linked devices are listed and never chosen**, because KOS has no executor for them (an app may not open a device, and the OS has no GPU/NPU executor or run-a-task-on-a-peer action); `EXECUTORS` in `kos/compute.py` is the one table that changes when one is added. (3) The kernel lists a GPU or NPU but its memory and load cannot be read without opening a device file, so their size is *unknown* and a task that states a memory need is refused there. (4) The host processor's memory is `MemAvailable` at the moment of the call, not a reservation. (5) Linked devices are `online` if not paused; whether they are reachable is only known at connection time. (6) The affinity table (`AFFINITY`) is a judgement, not a measurement: nothing benchmarks a device. Not tested on real GPU/NPU hardware or with a real running cell. |

A section-by-section comparison with a "formally verified microkernel"
hardening blueprint (what exists, what is only a kernel option, what cannot be
met on Linux, and what the blueprint overclaims) is in `docs/BLUEPRINT.md`.
| Linked devices, sync, migration, agent | **There is no native client for iPhone, Android, Windows or macOS in this repository.** What exists is the KOS side and the exact wire format with test vectors (`docs/SYNC.md`; `tests/test_sync_spec.py` implements sections 2 to 4 from the document alone and checks it against the real code), so a client can be built. Everything here was run on one Linux machine over loopback sockets: **not tested across real machines or networks, and not on any other operating system.** **A peer that is not KOS is a remote party holding a key:** none of KOS's password, sandbox, audit or firewall exists on its side. **"Every permission" means every permission can be *asked for*, not granted silently:** the owner of the receiving device still types the password (rule 1), and `NEVER_REMOTE` is never available to a peer, because one stolen device could otherwise change the password on or unlink all the others. Only `sync.read` and `sync.apply` have handlers on the receiving side; any other action is refused as "cannot do that yet". **Rule 3 is met by the OS's own code, not by the kernel:** `linkdev.open_client` / `open_listener` refuse unless the sealed firewall store has a `sync` rule for that address and port, and log `net.link`, but the kernel module confines apps only, so nothing stops other OS code opening a socket. The device identity key is sealed under the password, not held in a TPM or enclave. No discovery (mDNS, Bluetooth, QR) and no NAT traversal: a link needs an address and a port. The 15 s handshake timeout is a guess. **Sync:** whole files only, no rename detection (a rename re-sends the bytes), no resume across connections, no modes, timestamps or symlinks, trash capped at 1000 items, and a local attacker who can swap a folder for a symlink *between* the safety check and the rename is not stopped (no fd-relative I/O). A synced folder is a real directory the owner registers (`sync.share`), not a KOS *space* (a space is a flat store of text items); the password and the registration are the access control, so no `kos grant` is involved. **Migration:** device-bound secrets (password, audit log, firewall rules, AI key, link identity) are deliberately not carried; extended attributes, ACLs and hard links are not preserved; it does not install an operating system; apps are staged for `kos install`, not installed; the bundle is only as strong as its passphrase (12 characters minimum). An I/O failure *after* verification (a full disk) can leave some files written; none is ever half-written. **Agent:** only a model on this computer (a remote or https endpoint is refused). A model can be talked into asking for a write by text in a file it reads; the password prompt, which names the file and its size, is the only thing that stops it, and the tool-result fence lowers that risk without removing it. |
| KOS folder as a remote drive (`clients/kosdrive/`, `tests/test_kosdrive.py`) | A program for the *other* computer (Linux, macOS, Windows; Python and `cryptography`), **not a KOS app**, so rules 1 to 6 hold on the KOS side only (password, audit, firewall rule, pinned key). Run on Linux only, with Chromium and one WebDAV client (`cadaver`): **Finder, Windows Explorer, Firefox and Safari were not tried**, nor two real machines or KOS on hardware. **One plain `http` connection exists, on the other computer, to itself** (127.0.0.1, behind a secret address new every time): a browser and a file manager need it; between the two computers everything is encrypted. A page cannot reach the web, other folders or change the drive, but **WebRTC is not blocked** (browsers have no switch for it), so a hostile page could still leak its own folder that way. One connection at a time: when it ends, `sync.serve` is started again on the KOS computer. Files are saved whole, up to 256 MiB; extra properties and times are not kept. The link is X25519 only (not quantum resistant), like every linked device. KOS's own screen cannot draw HTML: the drawing happens on a computer with a browser. |
| Assistant model and harness | `kos/localmodel.py` (`kos model`, the step `kos setup` offers), `kos/agenttools.py`, `tests/test_localmodel.py`, `tests/test_agenttools.py`. **Model:** a Qwen3.5 GGUF (0.8B/2B/4B/9B; the quickest 0.8B unless you ask for `--size best` or a size) pinned by size and SHA-256, downloaded over verified https from Hugging Face with redirects only to its own hosts, resumable, deleted on any mismatch, skipped with one line when offline. **Not covered:** the download is the OS's own connection, which the kernel firewall does not confine (the password and host allow-list are the guard); the pins were read from Hugging Face's listing on 2026-12-11 (the `fast` one from a copy dated 2026-11-11) and no real download was run from this repository's test sandbox (it cannot reach huggingface.co); the weights are not sealed separately (public data, on the LUKS2 root); `llama-server` (llama.cpp) is a native program, not a sandboxed `.kapp`, and KOS neither ships nor downloads it: install it from your distribution or put it at `/opt/kos/llama/llama-server`; it runs only after `kos model start`, bound to 127.0.0.1. **Harness:** find, search, edit, sandboxed code, web page, web search, plan, sealed memory, and five read-only OS services. **Not covered:** no shell (on purpose: no prompt can describe one honestly) and no way to open or drive other apps (rule 6); `run_code` cannot see the workspace; `web_fetch`/`web_search` are OS connections outside the kernel firewall (the per-call password naming the host and the `net.agent` audit line are the guard) and web search depends on DuckDuckGo's HTML page, which can change; the reply parser now takes one JSON object out of a sentence or after a `<think>` block (two objects stay refused), because small local models add prose: the password, not the parser, is the guard. **Not tested:** a real model driving the harness end to end, a real web site. |
| Quick assistant | `kos/quickai.py` (`kos line --ai`, `ai on` in the line shell, `kos do`), `tests/test_quickai.py`. What the word list does not know goes to the model on this computer, which answers with one `kos` command, never prose. It reads each word while you type and works the answer out when you pause, so Enter usually finds it ready. A grammar limits it to a fixed list of lines and KOS checks the answer against that list again. Looking runs; changing waits for Enter; what is hard to undo is only shown. Every command keeps its own password, proof and permit. `kos model tune` keeps the thread count this computer answers fastest with. **Not covered:** speed was chosen over accuracy, so it will pick wrong commands; it can not choose among your installed apps by name (it guesses one); it works in the line shell and `kos do`, not in a graphical app; whoever can reach 127.0.0.1 as you can also use the model server. **Not tested:** the answers of a real Qwen model. Speed was measured with the real `llama-server` and a model of the same shape with random weights. |
| Code translation: one app per language (`apps/python-translator`, `javascript-`, `typescript-`, `java-`, `cpp-`, `csharp-`, `go-translator`) | Each app reads programs in its one language and writes them as x86-64 assembly, or in any of the other six languages, on this computer only; it never runs them. The seven are copies of one source (`suite/translators`, written out by `suite/translators/write.py`; a test fails if one drifts). **Assembly:** GNU `as` with `.intel_syntax noprefix`, no C library, `_start`, only `syscall`, a self-relocating static PIE, the same conventions as `store/core/native`. `tests/test_translators.py` builds and runs 16 sample programs and every character printed must equal what the original printed; damaged programs must build and never die from a signal. **Not covered in assembly:** **KOS cannot run the result yet**: it has no assembler of its own and refuses compiled apps, so today it is built with `as` and `ld` on another Linux; the routines a program needs come from C put through `gcc` (`suite/translators/runtime.c`), not written by hand; memory is never given back while a program runs; a whole number that passes 64 bits stops a Python or JavaScript program with an error; `catch`/`except` takes every error, not only the kind it names; letters outside plain English count as 2 to 4 places in Python, JavaScript, Java and C# programs. These programs cannot be KOS apps: they read the keyboard and print, and do not speak the app protocol. **Not covered in any direction:** outside libraries, files, threads, async code, regular expressions, groups of values (tuples), functions kept in variables, type parameters (generics and templates), pointers, several `except`/`catch` parts. Those pieces stay in the result as a comment marked `NOT TRANSLATED` with the reason and are counted on the screen, so a program that uses them does not work until they are written by hand. **Known differences between languages, said on the screen where they happen:** whole numbers stop at about 2 billion in Java, C++ and C#; `True` prints as `true`; 3.0 prints as 3 in some; Go and C++ go through a map in their own order. The C# results were run by hand, not by the tests. A result is a first version to read and test, not a promise that the two programs behave the same. A saved result goes to the app's own shared folder (`python-translations` and so on), not to a file on the disk: that needs the `admin` permission, which these apps do not ask for. |
| Atlas, the map maker (`suite/atlas_core.py`, `apps/atlas/*`, `docs/ATLAS.md`) | **Done and tested on made-up scenes with a known answer** (`tests/test_atlas_core.py`, `test_atlas_apps.py`): depth from two or more cameras (whole-number block matching with a left-right check, a mirrored camera, and a vote between pairs), sources found by comparing sensors, two-microphone bearing, files laid out as a town, any bytes placed in space and near-copies folded into one mark that keeps the count, trends, routines, surfaces and objects, and a store whose every write is atomic per chunk (a failed write loses nothing: tested at every write). Breakages made on purpose in the core and in the OS modules (about thirty) were each caught by a test; four were not caught at first, which is why those tests were added or tightened. **Not covered:** (1) **it recognises nothing**: it records that something person-sized moved at a place and a time, never who, and a photo is placed by its bytes, not by what is in the picture; (2) **no real camera or sensor has been used** - the camera path is tested against a fake driver, the sensor path against a fake sysfs tree, the apps against a fake OS; (3) depth needs cameras that are rectified (same height, same direction) with spacing and focal length told to it (`atlas.place`); it does not calibrate them, handles yaw only, and does not work out how the rig moved from the pictures; flat or repeating surfaces get no answer; the leftmost `max_disp + 2` columns never do; (4) a single point source is assumed, and with unknown strength two places fit equally: it returns both (`alt`); (5) "smell" is a gas sensor's resistance, never the name of a smell; (6) planes are found along the map's own x, y, z axes only; (7) text is placed by its words (lexical, not meaning); a binary by 4-byte patterns from its first 256 KiB and last 64 KiB, and on KOS from its first 4 KiB; (8) the map keeps at most 380 chunks (the folder holds 500 items) and forgets the least corroborated first; (9) **the map is stored in clear inside the shared folder** (rule 8 gap, same as every other shared folder); (10) the eight apps each carry a byte-identical copy of the core (`suite/atlas_sync.py`; a test fails if one drifts); (11) the stereo takes about 0.2 s per pair at 160x120 in pure Python. |
| Cameras, sensors, clock and folder trees for apps (`kos/camera.py`, `sensors.py`, `filewalk.py`; services `camera.*`, `sensor.*`, `clock.now`, `files.walk`) | Each is a service: the group must be in the manifest, the password is typed in the OS's own prompt before anything is opened or read, a request that cannot fit is refused *before* the prompt, and the answers are scrubbed. A camera capture is one bounded call (30 s at most, at most 600,000 characters), the camera open only inside it and closed in a `finally`. **Nothing captures in the background on KOS, by design**: every capture, sweep and walk is started by a person with a password, so "always collecting" is only as continuous as the person presses `s`; the library in another program can run continuously. **Never run against real hardware:** the V4L2 code (YUYV only, 64-bit only, no MJPEG, no colour, no hardware sync between cameras: they are read one after another) is tested against a fake driver that uses the same structure layouts; the ioctl numbers equal the ones 64-bit Linux uses. The sensors are Linux IIO sysfs files read from a fixed list of names (no serials); a reading that is not a plain number is skipped and counted; no microphone path exists (the bearing maths is tested, nothing records sound). `files.walk` never follows a symlink or leaves the filesystem, returns at most 2000 entries, and returns text heads and 4 KiB samples (at most 400,000 characters in all) except for files whose *name* looks like a secret: a name pattern, not a classifier. |
| Drop in a zip (`kos/ziprun.py`, service `zip.run`, app `zip.run`) | The zip is scanned, inspected (no `..`, absolute names, symlinks, encrypted entries or zip bombs; at most 300 entries, 24 MiB unpacked), proven (a packed `.kapp`'s own proof, or one worked out from the exact bytes, as `kos pack` does), then the password names the program, the zip's SHA-256 and what it asked for, and it runs like a line of code: no network, files, devices or OS functions, 30 s, every printed line prefixed `app| `. What it asked for is shown and **never granted**; a program that needs more is installed the usual way. **Not tested: the real sandbox launch** (this container's Python cannot seal a memfd, so everything up to the launch is real and the process is a thread speaking the real protocol over a socket pair). The scanner crashes on an encrypted zip entry (`RuntimeError` is not caught in `kos/scan.py`); the runner refuses what it cannot scan, but `kos install` and `scan file` share that scanner. |
| Repository state | A bad merge left both sides of several conflicts in `kos/kapp.py`, `kos/session.py`, `kos/cli.py`, `kos/office/pack_devvc.py`, `tests/test_nested.py` and `tests/test_packs.py`, so the package did not import and 399 of the 1300+ tests ran. Those hunks are repaired, keeping the stricter side of each (an add-on still cannot ask for `system`, `ai`, `admin`, `ask:` or `service:`). **17 tests still fail, the same 17 with and without the linked-devices work; they are listed in the status section below.** `kos/nodecimal_baseline.json` is stale for about a dozen older files, which is why the decimals ratchet fails; the new files all have zero. |

## How it works

```
power on
  └─ pre-boot environment (initramfs "sub-OS", signed with the kernel)
       asks for password → unlocks LUKS2 disk (key stays in kernel RAM) → hands over
  └─ kos-init (PID 1)
       asks for password again → unlocks the session AND boots the elevated
       administrator keyboard (same password, no second prompt) → starts your
       line shell. Starts nothing else. Ever.
  └─ you type, in any language:  run hello   /   abre hello   /   运行 hello
                                   write notes.txt hi   /   desktop
     (every line is a command - human language runs a KOS command, code runs sandboxed)
  └─ run hello                       → password → app opens as a text page
                run graphical hello  → password → app opens graphically
                   "Boot mouse?"     → y → password → mouse now sends commands to the app
                   "Boot keyboard?"  → y → password → keys now go to the app
```

| Idea | How it's built |
|---|---|
| Debian to KOS upgrade (`kos debian`, `kos/debupgrade.py`, `tests/test_debupgrade.py`) | Installs KOS beside a running Debian and boots it once, with `confirm` and `undo` (see "Upgrade a Debian machine to KOS"). **Only works when Debian's root is ext4 directly on LUKS2**, because that is all the KOS pre-boot opens: an unencrypted root, Debian's own "encrypted LVM" layout, LUKS1 or another filesystem is refused by `check` with the reason. That leaves most Debian installs out for now. It does not build the KOS kernel (run `kernel/build.sh` first) or install missing tools (it names the `apt install` line). Debian's programs are not carried over: under KOS no Debian service starts and no Debian program runs unless converted with `kos convert` (static programs only). The hit list (`kos/debapps.py`) matches only programs that have a menu entry, by desktop-file id or program name from a hand-made table (a test checks every app id and scope against the catalogue and the Store); command-line tools, a program it does not know, and settings or data inside a Debian program are not mapped. Replacement apps are packed, not installed (no KOS password exists yet), and screen-only ones are not packed. Your Debian home folder stays where it is; KOS's home is `/home/owner` for the same user id. **Verification is the disk password, not the KOS password** (none exists yet), checked by `cryptsetup`; `Authority.authorize` is not used. It is a command, not an app, because it runs before KOS exists. The journal (`/var/lib/kos-debian/journal.json`) is a plain file, encrypted at rest only because the root it lives on is LUKS2. `finish` keeps only the uid-1000 user's home (moved into `/home/owner`); other users' homes and data outside packages stay where they are but are not given to KOS, and the Debian user accounts stay in `/etc/passwd`. Which packages `apt-get autoremove` really takes depends on each machine's dependencies, so `finish --dry-run` lists them; the result on a real Debian was not seen. **Tested** against a fake machine (a folder with `/proc`, `/sys`, `/etc` and fake `cryptsetup`, `ukify` and `efibootmgr` that keep the boot entries): check on every root layout, a wrong password changes nothing, upgrade then undo leaves the machine byte-for-byte as before, a failed build can be undone, confirm puts KOS first. **Not tested:** a real Debian machine, real firmware boot entries, a real KOS boot from it, or Secure Boot signing. |
| Debian conversion | `kos/debconv.py`, `kos/debshim.py`, the Package Converter app (`kos convert`): a `.deb` becomes a `.kapp`. The package is read in memory only (never unpacked to disk), bounded and path-checked, and the result is scanned; a flagged or unconvertible package is refused **before** any password prompt. The password (`app.convert`) is needed to write the file, and `kos install` then scans again, asks again and seals. **Maintainer scripts are never run and never kept.** Only **statically linked** programs convert (dynamic ones are refused with the package's `Depends` shown); symlinks and devices are dropped; setuid bits are stripped; the app gets **no permissions**. A small shim runs the program from a sealed in-RAM file with no stdin, a 10 s limit and a 64 KiB output cap, and shows its output as a text page. |
| Skill maker | `kos/skillmaker.py`, the Skill Maker app (`kos skills`; `kos skills --out DIR` writes the files and stays a command): one skill for the commands (read from the real parser) and one per installed app. One password (`skill.make`) verifies every app's seal first; a tampered app is skipped. Each file is scanned, and a flagged app skill is left out. An app's free-text description never reaches the instructions - it sits in one inert, labelled data block. Printing writes nothing; `--out DIR` writes each file through the guarded `file.write` path. |
| Password on everything | `kos/auth.py`: scrypt-derived master key; every action (`app.run`, `device.mouse`, `file.view`, ...) needs the password typed for *that* action. All decisions go to an audit log (`kos audit`). |
| Debian conversion | `kos/debconv.py`, `kos/debshim.py`, `kos convert`: a `.deb` becomes a `.kapp`. The package is read in memory only (never unpacked to disk), bounded and path-checked, and the result is scanned; a flagged or unconvertible package is refused **before** any password prompt. The password (`app.convert`) is needed to write the file, and `kos install` then scans again, asks again and seals. **Maintainer scripts are never run and never kept.** Only **statically linked** programs convert (dynamic ones are refused with the package's `Depends` shown); symlinks and devices are dropped; setuid bits are stripped; the app gets **no permissions**. A small shim runs the program from a sealed in-RAM file with no stdin, a 10 s limit and a 64 KiB output cap, and shows its output as a text page. |
| Skill maker | `kos/skillmaker.py`, `kos skills`: one skill for the commands (read from the real parser) and one per installed app. Every app can ship a `help.json` (its own help command: `{"about", "commands": [{"name", "help"}]}`, validated in `kos/kapp.py`, never run); the skill maker puts it in the app's skill as a second inert data block. **Not enforced:** an app without `help.json` is still valid and its skill says it has none; only `examples/hello` ships one so far. `kos help APP` does not read it (reading needs the seal check and password). One password (`skill.make`) verifies every app's seal first; a tampered app is skipped. Each file is scanned, and a flagged app skill is left out. An app's free-text description never reaches the instructions - it sits in one inert, labelled data block. Printing writes nothing; `--out DIR` writes each file through the guarded `file.write` path. |
| Apps as administrators; the kernel as an app | **`admin` permission** (`kos/system.py`, `request admin` / `request write`, `examples/admin-write`): an app can ask the OS to write a file as the administrator. It is not root and cannot write itself; the OS refuses before any password unless the administrator keyboard is booted on a capable kernel, then the password prompt names the app and the file, then the guarded `write_file` runs (scan, quarantine on a hit, disk optimize, nothing owed). Paths must be absolute and free of control characters, KOS's own state and symlinks are refused, one write is 200,000 characters at most. `admin` is not part of `system`, never rides in on an extension or mod, is pinned by `kos permit`, and is recorded on the instance from the verified manifest at open time. **`kernel` app** (`examples/system/kernel`, permission `ask:kernel`): a read-only window onto what Linux protects, the cells and the administrator keyboard; it can ask that one question and nothing else. Honest limits: the kernel's *enforcement* (the sandbox, Landlock, namespaces, KVM) is not an app and cannot be, since an app cannot confine itself, so only its status is. The kernel app cannot start or stop a cell yet. **Not tested on hardware:** on a real exclusive lease the write needs the keyboards taken for the one action; if the desktop session already holds them the write is refused (fails closed), so admin writes from a running desktop are not proven to work on real hardware. Tested with the development weak lease only. An app that holds `admin` and is permitted can overwrite any file the owner types the password for; the password prompt is the only guard on what, so read the path. The command channel is still plain JSON (see the encryption gap). |
| AI in the OS | `kos/ai.py`, `request ask`, `examples/ai`, the browser's `ask`: an app never talks to a model, it asks the OS. Needs the `ai` manifest permission (an extension or mod cannot have it; it grants no `system` power). One endpoint, chosen with `kos ai set` (password): `https` with the certificate checked, or `http` to a literal loopback address for a local model. Each ask needs the password, and the prompt names the app, the host and how many characters leave; `ai.ask` and `net.ai` go in the audit log. The model has no tools and its answer is plain text lines, so nothing in it can open, run or write anything; text an app hands over (a web page) is fenced as untrusted data, which lowers prompt injection but cannot remove it, which is why the answer can do nothing. |
| Lean build | `packaging/lean.py`, `python3 packaging/build_deb.py --lean`: package `kernal-os-core` is only the OS core (`bin`, `kos/*.py`, the two system apps) with docstrings and comments stripped and xz compression. 89 KB (89,152 bytes), against 398 KB (397,602) for the whole repository. Raw stripped core source is about 345 KB. The Python interpreter and the Linux kernel are not counted: KOS is a layer on them, so the whole system is not kilobytes. The whole test suite passes against the stripped sources (`KOS_LEAN_FULL=1`). Reproducible with the same Python only. |
| Password on everything | `kos/auth.py`: scrypt-derived master key; every action (`app.run`, `device.mouse`, `file.view`, ...) needs the password typed for *that* action. All decisions go to a tamper-evident audit log: hash-chained, with every grant anchored to your password (`kos audit`, `kos audit --verify`). |
| 7 KiB core (`micro/`) | `micro/`, `make -C micro check`: a separate C99 core with the KOS rules in miniature (password for every action, bytecode apps verified at every launch, default-deny requests, audit ring, hostile-input checks) in **512 bytes of RAM** measured on the host (globals 248 + peak stack 264) against a 7,168 byte budget, fuzzed under ASan/UBSan. **Not covered:** never run on a real microcontroller or emulator; no encryption; no password hashing (the board supplies `hal_pw_check`); no network or firewall; no persistence or installer; no hardware memory protection. See `micro/README.md`. |
| Apps are zip files that are never unzipped | `kos/kapp.py`, `kos/loader.py`: the zip is stored as-is, sealed with a password-derived key. At run time it's copied into a sealed in-RAM file (memfd) and run from there. A modified zip refuses to run. |
| Mouse/keyboard are "booted" | `kos/devices.py`, `kos/session.py`: apps never touch devices. The OS reads them and sends **commands** (`key`, `pointer`, `button`) to the app; the app answers with commands (`screen`, `frame`) that the OS checks and draws. Password prompts are an OS overlay the app can't see or cover. Ctrl-Q always leaves the app; Ctrl-C copies and Ctrl-V pastes (`kos/clip.py`), and neither ever stops anything. |
| Everything goes through the security system | Apps run as `nobody` under Landlock + namespaces + a seccomp denylist (`kos/sandbox.py`): no reading your files, no writing, no network unless you allow it with your password, no `bpf`/`io_uring`/`perf`/keyring syscalls, 1 GiB of memory and 64 MiB per file at most. If the kernel can't enforce Landlock, apps don't start. The seccomp filter is x86_64 only (`kos doctor` says so). |
| Multi-kernel in parallel | `kos/cells.py`: a *cell* is a separate Linux kernel (KVM micro-VM) pinned to its own CPU cores. `run hello --cell c1` runs the app inside it over the same command protocol. |
| Virus scanning | `kos/scan.py`: a static/heuristic scanner (EICAR + hand-written rules for reverse shells, obfuscated `eval`, credential-file reads, fork bombs, curl-pipe-shell, ...) that recurses into zips without extracting them. Every `install` and `update` is scanned *before* the password prompt; a flagged file is quarantined, never installed. `kos scan watch DIR` scans every file written under a directory - started with your password, like a cell, so it's bounded and visible, not a silent background daemon. |
| Apps need permission to run | `kos/permit.py`: a persistent grant, separate from the password - `kos permit NAME` decides an app is allowed to run *at all*, once. It never replaces the password: `run`/`open` still ask for it on every single launch regardless. |
| The KOS kernel and the firewall | `kernel/`, `kos/kernel.py`, `kos/firewall.py`, the Firewall Management app. The kernel module (`security/kos`) is where connection rules are enforced: PID 1 claims the **core** once per boot (`prctl`), the core confines each app with a never-reused id before the app runs any code (one way, inherited by every child and across `exec`), and from then on the kernel denies that app every connect, bind, listen and send to an address, every device node but `null/zero/full/random/urandom`, and `ptrace`, `bpf`, `perf_event_open` - unless the core wrote a rule for exactly that app, protocol, direction, IP address and port. The owner's rules live in `<state>/firewall/rules.json` sealed with an HMAC under a key derived from the password (a file that fails its seal gives the app no rules); at launch the core writes an app's rules to the kernel *before* the fork (only if the owner said yes to the network for that launch), and at exit takes them back and copies the kernel's log of allowed and blocked attempts into the audit log (`kos audit`: `net.connect ... allowed/blocked`). A boot with `kos.require_kernel=1` (the shipped command line) refuses to run apps on a kernel without the module. |
| Services: how an app asks the OS | `kos/servicespec.py` (the whole list: 94 services in 34 groups, one schema each), `kos/services.py`. An app whose manifest says `"service:audit"` can send `{"cmd":"service","id":N,"name":"audit.tail","args":{...}}`. The OS checks the name and every argument against the schema (an unknown key, a bool for an int, a path with a control character: refused), checks the manifest asked for that group, asks for the password **in its own prompt, now, for this call**, runs the handler, scrubs every string in the answer of control and bidi characters and bounds its size. A handler that crashes returns a generic error, never a traceback. An extension or a mod can never hold a `service:` permission. |
| Connections (`kos/connections.py`, `apps/connections`, `kos connections`, `tests/test_connections.py`) | **Shows and switches; does not join.** One screen for what this computer is connected to: network ports and Wi-Fi cards, whether one leads to other networks, radios, Bluetooth, USB, linked devices and their folders, and how many TCP connections are open per port. `connections.list` asks the password once; `connections.radio` switches Wi-Fi or Bluetooth through the kernel's rfkill switch and reads it back; pausing and unlinking a device use `link.scope` and `link.unlink`. No address, serial number or Wi-Fi name is returned. **Not built:** (1) joining a Wi-Fi network and pairing Bluetooth: KOS has no program for either; (2) KOS has no DHCP client and nothing that switches a network port on, so a KOS machine does not get online by itself even by cable; (3) the KOS kernel config names no Wi-Fi driver and no Bluetooth, so on the KOS kernel those rows are expected to be empty. (4) Which app holds a connection is not shown, and UDP is not counted. **Not tested:** real Wi-Fi, Bluetooth, USB or radio switches (made-up `/sys` trees stand in for them); the open-connection count was checked against a real kernel. |
| The OS's own apps | `kos/office/pack_system.py`, `pack_os.py`, `kos/sysapps.py`, `kos/launchmap.py`: Audit Log, Security Check, Files, Scanner, Kernel Cells, Shared Folders, Package Converter, Skill Maker, Terminal, Firewall Management, System Information and Diagnostics, Storage and Disk Management, Process and Resource Monitor, Software Updates, Credential Manager, and three read-only views on one service, `system.facts` (`kos/sysinfo.py`, topics memory, load, battery, network, settings; whole numbers only, the load averages passed on as the kernel's text): Battery and Power, Network and Wireless (which apps ask for the network, how many firewall rules, whether the kernel enforces them; it does not manage Wi-Fi), Device Settings (permitted apps, extensions, shared-folder grants, chip, admin password, stored credentials). None of the three changes a setting. Each is a sandboxed `.kapp` that formats what the OS tells it. `kos desktop install` installs them together under one password (`app.install.all`): every file is scanned first and one flagged file stops the lot before any prompt. |
| Per-app cache, wiped on exit | `kos/cache.py`: each run gets one private, writable scratch directory inside its sandbox (the sandbox previously allowed *no* writable directory at all). The moment that app's process ends - clean exit, `kos close`, anything - the directory is overwritten and deleted. |
| Every line is a command | `kos/lang.py`, `kos/coderun.py`: a line of human language (en/es/fr/de/pt/it/ru/zh/ja) becomes exactly one structured `kos` command - never a shell string. A line of **code is a command too**: *run this line* - but never on the host. It is scanned, needs your password, and runs as a one-shot app in the usual sandbox (no files, no network, time limit, nothing carries over to the next line). `kos do WORDS...` runs one line; `kos line` is the shell; login starts it instead of `/bin/sh`. |
| The OS is made of apps | `kos/desktop.py`, `kos/system.py`, `apps/`: the **taskbar** and the **App Library** are ordinary sandboxed apps. They never touch the screen or other apps - they *ask* the OS with a `request` command (needs the `system` permission in the manifest + a permit; opening/closing needs your password in the OS's own prompt). The **right mouse button is the App Library**, handled by the OS from any app. |
| Elevated administrator keyboard + **requires** | `kos/admin.py`, `kos/requires.py`: *requires* is a dependency, not an action. **Unlocking requires the elevated administrator keyboard, which requires the kernel**: the unlock password boots the keyboard (a lease signed with a password-derived key, bound to this boot) and if the kernel protections are missing the computer simply does not unlock. **Writing a file requires a security scan and a disk optimize afterwards**: the write is recorded on a ledger as owing both, they are done in order under the same password, and anything left owed (a crash, a failed step) survives restarts and blocks the next write until `kos settle`. |
| Backups (the backup app) | `kos/backup.py`, `examples/backup`: **content-addressed, deduplicated** backups. A file body is stored once under its SHA-256 no matter how many names or times it is added; every file is **scanned before it is stored** (flagged files never enter the vault); `add`/`list`/`remove`/`restore` each need the password; the index is HMAC-sealed with a password-derived key and every body is re-hashed when read, so tampering is refused. **Restore is a write**, so it goes through the guarded write (admin keyboard, scan, optimize) and never overwrites. The `backup` app is a sandboxed front-end that can't read files itself - it *asks* the OS (`system` permission) and the password is typed in the OS's own prompt. |
| Whole-system snapshots | `kos/snapshot.py`: `kos snapshot create NAME` records every system tree (`/opt/kos`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib*`, `/var/lib/kos`): content in 4 MiB chunks, each compressed and sealed, named by a keyed hash so the same bytes are stored once across snapshots; the manifest (paths, modes, owners, times, xattrs, symlinks) is sealed too. `/home` is never captured or touched. Security state that must only move forward (password verifier, keyring, throttle, audit log, autonomy grants, admin lease, quarantine, the snapshot and backup stores) is never captured and never rolled back. `kos snapshot restore ID` needs the admin keyboard and the **owner's** password (`OWNER_ONLY`), compares by content, decrypts and scans every file it would write **before** writing anything, records the current system as an automatic "before restoring" snapshot, then writes each file to a temporary name and renames it, never through a symlinked parent. `--dry-run` checks everything and changes nothing. Any broken, swapped or missing chunk or manifest is the one error `cannot decrypt`. |
| Routines | `kos/routine.py`: `kos routine add NAME --step CMD ...` chains KOS commands into one named routine, each step checked against the real parser when saved; `kos routine run NAME` runs them in order, stopping at the first failure (`--keep-going`, `--dry-run`). **Each step keeps its own permission**: it runs through the command it names, so it asks for that command's own password and is logged under that action; the `routine.run` password only opens the sealed list. A routine can not contain `routine`, `setup`, `passwd`, `adminslot`, `chip`, `debian`, `snapshot restore` or an interactive shell, and that is checked again at run time. |
| Router and islands | `store/apps/router/islands` (`router.islands`) and `store/apps/router/plan` (`router.plan`), `tests/test_router_apps.py`: two separate apps sharing the `router` folder (`owns:`/`uses:`). **Islands:** weights (whole numbers) become 0 or 1 by a threshold, units are dots and 1s are lines, joined dots are one island; a union-find finds them (checked against a brute-force search on 300 networks). **Plan:** reads a prompt and chooses local or cloud, an effort level (instant, low, medium, high, max) and how many islands run (the effort's share, at least one, the biggest first); a prompt that mentions a password, key or the like stays local; an optional tidy step (filler words, spaces and repeated lines only) is used only while switched on. Every choice can be overridden. **Not covered:** (1) it is advice only: nothing is sent and no model runs, because `kos/ai.py` has one endpoint and two (local and cloud) need an OS change with its own password prompts; (2) nothing turns an island off in a real model, and nothing exports a real model's weights into the `router` folder; (3) **a normal trained network has one island** (every unit reaches every other), so there is nothing to switch off until a model is pruned or trained into separate blocks, and which islands a given prompt needs is not worked out, only the biggest run first; an island that is off gives zero to what reads from it, so quality can drop and nothing here measures that; (4) weights must already be whole numbers (a quantised model), a decimal is refused; (5) the effort score is a hand-written word and length count, not a trained model, so it will misjudge prompts (hence the overrides), and the local-context limit of 8000 characters is a guess; (6) the secret check is a word list, not a detector; (7) Z3 proofs are not used: the island count bounds (at least 1, at most all, never falling as effort rises) are tested over every size from 1 to 64 instead of proved; (8) text mode only, and not installed by `kos desktop install`. **Tested:** both apps' own `main()` with a fake SDK that has no way to send anything, hostile networks and island records, and mutation checks (breaking the union step, the threshold, the whole-number check, the secret rule, the island floor and the record check each made tests fail). **Not tested:** a run inside the real sandbox, and the OS proof gate: `kos/kapp.py`, `kos/cli.py` and `kos/session.py` do not compile on this branch, so that one test skips here. |
| Linked devices, sync, migration, local agent | `kos/linkdev.py`, `kos/syncer.py`, `kos/migrate.py`, `kos/agentrun.py`, `kos/portable.py`, the apps `devices.*`, `sync.*`, `migrate.*` and `agent.run` (`apps/`, each its own app asking for one `service:` group), the wire format in `docs/SYNC.md`. **Linked devices:** pair in person (a signed, ephemeral X25519 exchange; the same 6-digit code on both screens; each owner types their own password; no account, no cloud). A linked device may then *ask* the other for any action except the ones that would let one device take over the other (`NEVER_REMOTE`: change the password, link or unlink devices, log in, the administrator keyboard, boot input devices). **Asking is not getting:** the owner of the receiving device still types the password, once per action and target per connection and every time for writes, running code, installs, firewall and grants; every request is audited there; a link can be paused or removed with the other device off. A linked device meets the same commands-layer guard as an app (`message-budget` ends the connection, `prompt-budget` 6 a minute, `failed-requests` 5), so it cannot flood the owner with prompts. **Sync:** a three-way comparison that loses nothing: both sides edited keeps both (`name (conflict ...).ext`), a delete moves the file to a recoverable `.kos-trash`, an edit beats a delete, every write is hash-checked before it is moved into place and refused if the file changed since it was listed, a peer can name a folder you chose and never a path. **Migration:** one `.kmig` bundle (scrypt, ChaCha20-Poly1305), verified completely before a single file is written, never overwrites, bytes never converted, names that Windows or macOS cannot hold are renamed and listed in `MIGRATION-REPORT.txt`; apps and the old permission list are *staged*, not applied. **Agent runner:** a model on this computer (plain `http` to loopback only, `kos model start` sets one up), one folder, the harness in `kos/agenttools.py` (list, read, find, search, create, edit, sandboxed code, web page and search, plan, sealed memory, system facts, app list, security check, audit log, clock), the password at the moment of use (every time for a write, an edit, a note or the web, and the prompt names the file or host; code and OS services in the OS's own prompt), a "no" ends the run, no shell and no other apps. Tests: `test_linkdev`, `test_syncer`, `test_migrate`, `test_agentrun`, `test_sync_services`, `test_sync_apps`, `test_sync_spec`. |
| Standard data folders | `kos/folders.py`: `kos folders create` (password) makes 27 shared folders in four groups (user data, system, apps, security) in the permission store, owned by `@os` - not a valid app name, so no app can claim one with `owns:`. Every one is closed until you grant an app (`kos grant APP space:documents --level read`). `kos folders` lists them without a password. **Not covered:** a folder holds what an app puts in it, nothing moves in by itself; nothing reads the real keychain, boot sector or settings into the matching folder; data is plain files in a 0700 directory on the LUKS2 disk (no cipher of its own); `sensitive` is a label, the same password rule applies to all. See `docs/INTEGRITY_BLUEPRINT.md` for the bare-metal, memory and key-capture parts of the larger blueprint, which are **not built**. |
| Apps backed up as addresses | `kos/applinks.py`: `kos backup link APP https://...` stores the app's name, version, address and SHA-256 (a few hundred bytes) instead of the app. `kos backup fetch APP` downloads it, **refuses it unless the SHA-256 is the pinned one**, then installs through the normal install (scan, then the password again). Password on `link`, `links`, `unlink` and `fetch`; the index is HMAC-sealed; https only with certificate and host name checked, no redirects, 512 MiB cap, every attempt logged as `net.applink`. **Not covered:** this is the only connection KOS makes to an address an app-owner typed, and it is a per-command allow, not a firewall rule; the hash proves the bytes are the ones linked, not that they are safe; a link is not a copy, so if the server drops the file the app is gone; the address is not checked when linked, only when fetched; a fetch refuses an app that is already installed instead of updating it; tested with a fake server and the real opener's settings, **not** against a live https server. |
| AI OS: KOS is the engine | `kos/aios.py`: four layers only - the graphical button clicker (`gui`), terminal app commands (`app`), kernel commands (`kernel`, NeuroClaw's Linux permission tools) and the auto skill maker (`skill`). KOS carries a request to the NeuroClaw engine on this computer and asks for no password; the engine's own tool gate and approvals decide what happens. Nothing else of NeuroClaw is reachable, nothing autostarts, and the engine address must be loopback. |
| Security check | the Security Check app (`kos security`, `kos/secure.py`): one read-only check that changes nothing and asks for the password (`security.check`) because what it reports is private, nothing running in the background. Kernel protections, private folders and secrets, audit-chain integrity, every installed app rescanned and compared with what was installed, permissions nothing uses any more or that were never pinned, owed work, crash leftovers. Exit code 3 if anything failed. |
| KOS folder as a remote drive | `clients/kosdrive/`, on top of `kos/linkdev.py` and `kos/syncer.py`. The KOS computer keeps the system and the files; another computer opens a shared folder as a drive and does the computing and the drawing. Put an HTML file in the folder and that computer's browser runs it on its own processor and graphics chip. Pair once, share a folder (`sync.share`), wait (`sync.serve`), then `python -m kosdrive open HOST PORT FOLDER` there. The owner types the password once to let the folder be read and once more at the first change; an overwritten or deleted file goes to `.kos-trash`. |
| Firmware control (no ME, PSP or BMC in charge) | `kos/firmware.py`, `boot/initramfs/firmware.sh`: before the disk is unlocked, and again in `kos-init`, KOS looks for management processors that run below the OS - **Intel ME/AMT, AMD PSP, server BMCs (IPMI)**, and every other chip with its own firmware (Thunderbolt/USB4, USB-C port controller, embedded controller, network, GPU, NVMe, wireless), plus a missing IOMMU. If one is running it alerts, cuts the OS's side of it (unbinds the driver, forbids rebinding) and **refuses to boot**. Only an Intel ME whose own status register says *disabled* is believed off. `kos.firmware=warn` on the signed kernel command line boots anyway. **This cannot switch them off** - see the limits in `docs/ARCHITECTURE.md`; almost no real hardware will boot under the default policy (VMs will). There is no resident checker: it runs once at boot and at each unlock. An owner-written allow list (`boot/firmware.allow`, `/etc/kos/firmware.allow`) accepts chips whose firmware you replaced yourself; The gate itself never flashes anything; the separate, password-gated flasher `kos/fwflash.py` can write firmware you supply and sign (see the next row). `kos firmware` also lists which protections (IOMMU, memory encryption, LUKS2, Thunderbolt security) narrow what the remaining chips can see. |
| Firmware flasher (KOS firmware images you supply) | `kos/fwflash.py`, `python3 -m kos.fwflash`: `keygen` and `sign` (offline), `plan` and `flash` (dry run unless `--apply`). **There is no KOS firmware in this repository: you build the images (coreboot, LinuxBoot, an me_cleaner'd SPI image) and sign a bundle with your own Ed25519 key; the flasher only checks and writes it.** A bundle is `manifest.json` + `manifest.sig` + image files; the public key is `etc/kos/firmware.pub`, and with no key nothing loads. Each image names the hardware it is for (a PCI id, or board vendor and name; no wildcards) and an image for another board is never written. Each chip is its own action `firmware.flash` (password in the OS's own prompt, after a typed `FLASH <id>`, audited); no terminal means no flashing. Before a write: mains power, the chip read twice and identical, a 0600 backup in `<state>/firmware-backup/`, the image staged and re-hashed. After: read back and compared with the signed hash; on a mismatch the backup is written back and checked. **Only the system flash (`spi-flash`, through `flashrom`, whole chip) has a writer.** The ME and PSP live inside that chip, so they change by flashing a whole-chip image. BMC, embedded controller, Thunderbolt, USB-C, NIC, GPU, NVMe and wireless have a slot that **refuses and says why**; no safe general way exists to rewrite them from a running OS. **Not done:** it is OS code with no app in `apps/` yet (writing a chip is hardware, so the write itself must stay in the OS, but a screen for choosing a bundle should be its own app); it is not wired into `kos setup` or first boot (`kos/cli.py` does not compile on main, see below), and no installer runs it for you: run it yourself after install. It does not make the boot gate pass by itself: allow-list the chips you replaced (`boot/firmware.allow`). **Not tested on real hardware:** the tests use a fake sysfs and a fake chip; `flashrom` was never run. A real write can brick a machine; keep a hardware programmer and the backup. |
| Hardware map (every device and connection) | `kos/hardware.py`: `kos hardware scan` (password, action `hardware.scan`, audited) reads sysfs read-only and writes `<state>/permissions/hardware/{devices,links,scan}.json`: every device with its subsystem, driver and parent, and the connections between them - `bus` (a device and what it hangs off, with PCIe link speed/width and USB port path), `dependency` (the kernel's supplier/consumer links) and `devicetree-endpoint` (declared port-to-port wiring on boards that have a device tree). Each record has a `resource` name (`hw:...`, `hwlink:...`) in the permission store's naming style. A second scan reports what appeared or went away. **It cannot see solder joints, PCB traces or pins - no kernel interface exposes them - nor what is at the far end of a port (a live network `carrier` is not an identity), nor individual GPIO lines (only the count per chip; naming a line needs an ioctl on a device file, which the OS does not open without the password), nor devices the firmware hides.** Serial numbers and MAC addresses are never read; strings a device supplies are stripped of control characters and capped. Virtual devices (`/sys/devices/virtual`) are left out. **FPGAs:** devices the kernel's FPGA framework registers (`fpga_manager`, `fpga_region`, `fpga_bridge`) are marked `fpga` with their kind and `name`/`state`/`status`, and `notes.fpga` counts them; a PCI device from an FPGA vendor (Xilinx/AMD, Altera/Intel, Lattice) is only a `pci-candidate`, a guess, since those vendors make other chips. This is detection only: **nothing loads a bitstream, no KOS kernel option for FPGA SoC boards (Zynq, Cyclone V) is added, and the fabric's contents are not visible**; FPGA nodes that exist only in the device tree (no registered manager) are not recognised. **Tested only with a fake sysfs**, never a real FPGA board. **Other processors** (`processor` mark, `notes.processors`): *stated by the kernel or device:* CPU (cpu subsystem), GPU (PCI class 0x03), AI accelerators such as NPU/TPU (accel subsystem or PCI class 0x1200; the kernel does not say which kind), coprocessor cores such as DSP/MCU (remoteproc; likewise), security processors (TPM, Intel MEI). *Guesses, marked `?`:* ISP, platform GPUs and Google TPU cards from a driver name or vendor id (ids from memory, unchecked). The instruction set is named CISC/RISC from the machine name, a coarse label. A device tree is reported as typical of a SoC, not proof. **Not recognisable from software, so not detected:** QPU, photonic, thermodynamic (TSU), wetware, wafer-scale (WSE), LPU, PPU, Cell SPU, DPU; an APU shows as a CPU plus a GPU, never one chip. Fake-sysfs tests only. **Neuromorphic chips** are `candidate`s only: Linux has no neuromorphic framework, so the only signals are the BrainChip (Akida) PCI vendor id (written from memory, not checked against a real card) or an `akida*` driver name. Intel Loihi, SpiNNaker and TrueNorth have no id of their own and are **not recognised**; nothing talks to or programs any of them. **Not done:** the `hw:` names are only names - no grant is checked against them and no app-facing command reads the map, so apps cannot use or even see it yet; it is one scan, not a resident watcher, so a device plugged in later shows up only at the next scan; the checksum in `scan.json` catches a half-written or edited map, not an attacker who can write the folder. **Tested:** a fake sysfs tree (including hostile strings, symlink escapes, caps and cut-short scans) and this VM's real sysfs (virtio, ACPI, PCI). **Not tested on real hardware:** USB sticks, Type-C ports, Thunderbolt, GPIO chips, real PCIe link speeds, the supplier/consumer (`devlink`) layout (this kernel had none) and the device-tree endpoint graph (synthetic trees only, written from the kernel's documented layout). |
| Security chip (TPM 2.0) as a second factor | `kos/chip.py`, `kos/chipcmd.py`, `kos chip [status\|enroll\|remove\|recover\|allow]`. `enroll` (password, action `chip.enroll`, audited) seals a random 32-byte secret in the TPM and mixes it into the master key (`HMAC(secret, scrypt(password))`), so the password alone derives the wrong key: a copied disk or `auth.json` is useless on another machine, and deleting the `chip` block downgrades nothing (the verifier was made from the mixed key). It re-seals every app like `kos passwd`; `kos passwd` keeps the chip. A **recovery key** is shown once (and must be typed back); it wraps the same secret, so `kos chip recover` (password + recovery key, throttled and audited) re-seals it to a replaced or cleared chip with the master unchanged, or `--drop-chip` leaves the chip. **Allow list (several computers):** `kos chip allow` lists the computers whose chips may open this drive (no password, no device). On an allowed computer `kos chip allow invite NAME` (owner password, `--hours` 1-168, default 24) shows a one-time pairing code; with the drive in the new computer, `kos chip allow add` takes password + code (throttled, audited as `chip.allow.add`), seals the same secret to that chip and uses the code up; `--recovery` uses the recovery key instead. `kos chip allow remove NAME` (owner password) drops a computer or a pending code; the last computer stays (`kos chip remove` instead). The master never changes, so nothing is re-sealed. A computer not on the list is refused whatever the password; the password is always needed too. Not the network MAC address: it is not a secret and can be set to anything. Limits: removal deletes that chip's sealed copy, but an old copy of `auth.json` + that computer + the password still opens it (change the password too); a pending code is as strong as the recovery key until used or removed, and its expiry is KOS's check, not cryptography. `recover` now adds the chip here to the list rather than replacing it. `kos security` reports the chip without opening it; the device is opened only while a password is being checked. Default policy `--pcr sha256:7` ties the secret to the Secure Boot state, so changing it needs `recover`; `--pcr none` seals with no policy. **Not tested on a real TPM:** this container has no TPM, no `swtpm` and no `tpm2-tools`; the tests use a fake chip and check only the *shape* of the `tpm2_*` command lines (argument list, secret only on stdin, no password bypass attribute). Run it once on real hardware or `swtpm` before relying on it. **Not covered:** the LUKS disk key is not sealed to the chip (the boot-time unlock is still the passphrase; see `docs/BLUEPRINT.md`); the audit log's earlier password anchors do not verify after enrolling, same as after `kos passwd`; a crash between re-sealing apps and writing `auth.json` leaves apps refused until you re-run, same window as `kos passwd`; nothing here is an app in `apps/` yet (opening the chip is OS enforcement, a screen for it should be its own app); a running, unlocked machine can use the chip as the OS does; the secret passes through Python memory, which cannot be wiped reliably. |
| Hardware map (every device and connection) | `kos/hardware.py`: `kos hardware scan` (password, action `hardware.scan`, audited) reads sysfs read-only and writes `<state>/permissions/hardware/{devices,links,scan}.json`: every device with its subsystem, driver and parent, and the connections between them - `bus` (a device and what it hangs off, with PCIe link speed/width and USB port path), `dependency` (the kernel's supplier/consumer links) and `devicetree-endpoint` (declared port-to-port wiring on boards that have a device tree). Each record has a `resource` name (`hw:...`, `hwlink:...`) in the permission store's naming style. A second scan reports what appeared or went away. **It cannot see solder joints, PCB traces or pins - no kernel interface exposes them - nor what is at the far end of a port (a live network `carrier` is not an identity), nor individual GPIO lines (only the count per chip; naming a line needs an ioctl on a device file, which the OS does not open without the password), nor devices the firmware hides.** Serial numbers and MAC addresses are never read; strings a device supplies are stripped of control characters and capped. Virtual devices (`/sys/devices/virtual`) are left out. **Not done:** the `hw:` names are only names - no grant is checked against them and no app-facing command reads the map, so apps cannot use or even see it yet; it is one scan, not a resident watcher, so a device plugged in later shows up only at the next scan; the checksum in `scan.json` catches a half-written or edited map, not an attacker who can write the folder. **Tested:** a fake sysfs tree (including hostile strings, symlink escapes, caps and cut-short scans) and this VM's real sysfs (virtio, ACPI, PCI). **Not tested on real hardware:** USB sticks, Type-C ports, Thunderbolt, GPIO chips, real PCIe link speeds, the supplier/consumer (`devlink`) layout (this kernel had none) and the device-tree endpoint graph (synthetic trees only, written from the kernel's documented layout). |
| Open apps like websites | `kos/address.py`: `kos go kos://web/example.com/news` opens the app `web` and tells it the path, the way a browser opens a site. `run` and `open` take addresses too; an app can ask for one with a `request`. Addresses are checked strictly (no other schemes, `..`, `%`, `#`, whitespace or control characters) and the path is *data for the app*, never a file name or a command. |
| Mod file overlay | `kos/overlay.py`, `kos overlay`: mods ship files under `overlay/`; the OS merges them over a read-only base at read time, last in the load order wins, `X.kos-delete` hides a file, writes are copy-on-write in memory, `core/` is protected. Order changes need the password (`overlay.order`). |
| Extensions and mods, still apps | `kos/extensions.py`: two kinds of app, both ordinary sealed, scanned, permitted `.kapp`s. An **extension** adds to an ordinary app, like a browser extension (bookmarks for `web`). A **mod** modifies a system app (pins and a new accent for the taskbar, a shelf for the App Library). They are *data*, not code injected into another app: the host's zip and seal are never touched, and the OS hands the host the validated entries after `hello`. Nothing happens until you switch one on with `kos extend NAME` (password; a mod is a separate `app.mod` action); the switch pins the exact build you approved, so an updated or tampered add-on stops contributing until you approve it again. |
| Every app action passes gui, app, kernel | `kos/layers.py`: opening, running, closing, switching to and extending an app all go through one door, `layers.traverse`, which sends the request through the **graphical button clicker** (is there a button for it?), then **app commands** (is it permitted?), then **kernel commands** (the password, the seal, the sandbox), in that order. A layer that says no stops the rest, so an unpermitted app is refused before any password is asked. Every layer's `pass` or `refused` is in `kos audit`. A test fails if any other code asks for the password to use an app. |
| Disk optimization | the Storage and Disk Management app (`kos optimize`, `kos/optimize.py`): recompresses installed apps to the smallest lossless size and re-seals them at the new bytes, prunes dead background-app records, trims the audit log - all under one password. |

## Build the KOS kernel

```
kernel/build.sh                 # Linux 6.12.116 + the KOS security module -> build/kernel/bzImage
kernel/test/run.sh              # boot it under QEMU (no KVM) and run the module's 96 checks
```

`docs/KERNEL.md` says what the module enforces, what it does not, and how to work on the patch. The
shipped command line (`kernel/cmdline.txt`) sets `kos.require_kernel=1`: an image built with any other
kernel starts, says why, and runs no apps.
| Groups of apps | `kos/kapp.py` (`find_programs`, `pack_tree`), `kos/permit.py`, `store/apps/backup/`: **every page is an app, and an app is a file** (`NAME.py` with its `NAME.json`; a folder with a `manifest.json` is also still an app). A **group** is a folder with no manifest: it holds only apps and other groups, so it has no code and no permissions to give. Groups nest with **no level limit**; an app has no apps inside it. An app's id is the group path joined with dots (`docs.editor.format`). Permissions are asked for in the app's own manifest and approved on that one file: `kos permit` pins the permit to the file's sha256, so a different file under the same name needs a new permit. Nothing is inherited, up or down the tree. See [Groups of apps](#groups-of-apps). |
| Disk optimization | `kos optimize` (`kos/optimize.py`): recompresses installed apps to the smallest lossless size and re-seals them at the new bytes, prunes dead background-app records, trims the audit log - all under one password. |

## A self-healing app

`store/apps/healing` keeps one whole number in three copies (`a`, `b`, `c`) in its own private storage. Each copy
holds a generation and a SHA-256 checksum. On start and after every key it checks all three and repairs
what is wrong without being asked:

| what it finds | what it does |
|---|---|
| a copy that is missing, unreadable or fails its checksum | rewrites it from the best copy |
| a copy one write behind (a write that was cut short) | brings it forward: an interrupted write is finished, not undone |
| every copy bad | restarts at 0 and logs that the old value is lost. It never invents a value |
| an error in its own event loop | drops its in-memory state, reloads from storage, logs it and carries on |
| the storage refuses the repair | says "could not be rewritten" and keeps running |

The best copy is the valid one with the highest generation (ties: the value most copies hold). It asks the
OS for `storage` and nothing else. Keys: up/down change the number, `c` check now, `d` damage a copy so you
can watch it heal, Ctrl-Q back.

```
kos pack store/apps/healing -o dist/healing.kapp
kos install dist/healing.kapp           # asks for the password
kos permit healing
run healing
```

## Groups of apps

Every page is an app, and an app is a file. Apps live in **groups**: folders that hold only apps
and other groups. Permissions go to the file, never to a group:

```
apps/docs/                      a group: no manifest, no code, no permissions
    spell.py + spell.json       the app docs.spell        (one file + its manifest)
    editor/                     a group inside the group; groups nest as deep as you like
        format.py + format.json     the app docs.editor.format
store/apps/backup/list/manifest.json  a folder app (several files) is still an app: backup.list
```

```
kos pack apps/docs -o dist/docs         # one .kapp per app; -o is a folder
kos install dist/docs                   # every app, each with its own password
kos permit docs.editor.format           # one file at a time; `kos permit docs` is refused (a group)
run docs.editor.format                  # kos://docs.editor.format opens it too
```

**Atlas** (`apps/atlas/`, `docs/ATLAS.md`) is a map of anything: eight apps that share one folder, `atlas`. A *mark* says
what, where (in whatever space fits), when, how much and what it is about; a depth pixel, a whiff of gas, a file, a note,
random bytes and a count of likes are all marks. Redundant data folds into one mark that keeps the count, what is
corroborated is kept longest, and `atlas.digest` makes the map smaller and smarter (surfaces, routines, sources, themes,
trends). `zip.run` (`apps/zip/run`) runs a zip's program in the sandbox with no permissions.


* **Where the requirements live:** a program's `manifest.json` (name, modes, permissions) sits in its own
  folder. Its `name` must be exactly its folder path with dots (`store/apps/backup/add/` is `backup.add`), or
  packing is refused, so a program cannot take another program's or app's name. Up to four levels.
* **A program's zip holds only its own folder.** The folders of its sub-programs are left out. Plain
  resource folders (`assets/`) stay in.
* **Permissions are per program.** `kos permit` records what *that* program's manifest asked for; an
  update that asks for more is refused until you permit again. Permitting one program permits no
  other. Beyond `network` and the shared-folder permissions, a program may ask the OS for single
  things with `ask:ACTION`: the OS gives it a bridge that answers only those and refuses the rest
  (audited as `bridge.ask`) before any password prompt. `system` is every request and stays for apps
  like the taskbar; an extension or a mod cannot hold `system`, `admin` or any `ask:`.
* **Programs do not share anything by name.** Each has its own cache, data and run folders
  (`kos dirs backup.list`). They meet only in shared folders (`owns:` / `uses:`), which still need a
  grant for each program.
* **One file, one manifest.** `NAME.json` is an ordinary manifest (name, modes, permissions); its `name`
  must be exactly the group path plus `NAME`, or packing is refused. The file is packed as `app.py`, so
  the entry must be `app` or `app:FUNCTION`. A `.py` with no `.json`, a `.json` with no `.py`, or any
  other loose file in a group is refused: code with no manifest would run with no permissions listed.
* **An app has no apps inside it.** A folder with a `manifest.json` that holds another app is refused;
  make it a group. A name cannot be both an app and a group.
* **No depth limit.** The only bound is an id of at most 200 characters, because the id becomes the
  file name `<id>.kapp`.
* **Permissions belong to the file.** `kos permit` records what that file's manifest asked for and the
  file's sha256. An update that asks for more, or a different file with the same name, is refused until you
  permit again (permits made before pinning have no pin and are not restricted). Permitting one app
  permits no other. Beyond `network` and the shared-folder permissions, an app may ask the OS for single
  things with `ask:ACTION`; `system` is every request and stays for apps like the taskbar; an
  extension or a mod cannot hold `system` or any `ask:`.
* **Apps do not share anything by name.** Each has its own cache, data and run folders
  (`kos dirs docs.spell`). They meet only in shared folders (`owns:` / `uses:`), each needing its own grant.

## Install as a Debian package

The whole repository builds into one `.deb`, from the last commit (so a version
always means the same bytes; building twice gives identical files):

```
python3 packaging/build_deb.py          # -> dist/kernal-os_VERSION_all.deb
sudo dpkg -i dist/kernal-os_*.deb       # installs files only
kos setup                               # choose your password
```

It installs the tree under `/usr/lib/kernal-os/` with `kos` and `kos-run` in
`/usr/bin`. It has **no maintainer scripts**, starts no service, touches
nothing in `/etc` and creates no state, which is KOS's own rule applied to its
package. Needs `python3 (>= 3.11)`; the full test suite was run from an
extracted copy on 3.11, 3.12 and 3.13. Not done yet: a license (the repo has
none, so the package ships no copyright file), a changelog, and an apt
repository.

## Upgrade a Debian machine to KOS

`kos debian` turns a running Debian machine into KOS without a reinstall, the way a distribution
upgrade does, and keeps Debian as the way back (`kos/debupgrade.py`):

```
kos debian check                                  # look only: what would change, what stops it
kernel/build.sh                                   # the KOS kernel -> build/kernel/bzImage
sudo kos debian upgrade --kernel build/kernel/bzImage [--sb-key db.key --sb-cert db.crt]
reboot                                            # boots KOS once: disk password, then choose the KOS password
sudo kos debian confirm                           # from Debian again: make KOS the default boot
sudo kos debian finish                            # the update: Debian's system goes, your files stay
sudo kos debian undo                              # or, before finish: take KOS back out; Debian is as it was
```

`finish` works like a system update: the system is replaced and the owner's files stay. It runs only
after KOS has booted on the machine and its password was chosen. It **moves** (renames, never copies or
deletes) everything in the Debian user's home into `/home/owner`, makes KOS the only boot entry, deletes
Debian's boot entries and `EFI/debian`, and removes every Debian package except what KOS runs on
(`apt-get autoremove --purge` with python3, cryptography, cryptsetup and the boot-image tools kept). It
asks you to type REPLACE and the disk password. It cannot be undone.

`check` also prints the **hit list**: every program Debian shows in its menus and the KOS app that takes
over from it, with how much of the job that app does today (`kos/debapps.py`, 312 Debian program names
mapped to 57 KOS apps from the catalogue and the Store; anything else says "no KOS app yet"). `upgrade`
packs the ones that do (part of) the job into `/home/owner/kos-staging/apps`; after the first KOS boot,
`kos install /home/owner/kos-staging/apps` installs them, each with the KOS password.

It only **adds**: the KOS tree in `/opt/kos`, `/sbin/kos-init`, `/etc/kos`, `/var/lib/kos` and
`/home/owner` for user id 1000, one UEFI image at `EFI/KOS/kos.efi` on the existing EFI partition, and
a firmware boot entry set as **BootNext only**, so a KOS boot that fails costs one reboot. Every change
is journalled with its SHA-256, and `undo` removes exactly that, leaving anything KOS made since.
`upgrade`, `confirm` and `undo` need root and the **disk password**, which `cryptsetup` reads and tests
before anything is written (there is no KOS password on Debian yet).

## Move in from Windows, macOS, Debian, ChromeOS, Android or an iPhone

Two commands make KOS feel like the system you left: your folders where you expect them, and the keys you know.

```
kos movein                                   # the six systems and where each keeps your folders
kos movein windows                           # the map: C:\Users\NAME\Documents -> /home/owner/Documents, and
                                             # what KOS has instead of System32, Program Files, AppData...
kos movein windows --from /media/old/Users/zach            # look (password): what is there, what would be copied
kos movein windows --from /media/old/Users/zach --copy     # copy it into /home/owner (password)
kos movein auto --from /media/phone --copy   # guess the system from the folder (DCIM + Android = a phone)
kos movein macos --from ... --settings --also Projects     # also app settings (into kos-staging) and a folder

kos shortcuts show windows                   # Win+E files, Win+D desktop, Ctrl+Shift+Esc Activity, Alt+Tab ...
kos shortcuts use macos                      # Cmd+Space, Cmd+Tab, Cmd+Option+Esc (password; next desktop boot)
kos setup --from-os windows                  # the same, chosen while setting the password

kos open shortcuts                           # the Shortcuts app: see, find and change any of them
kos shortcuts set Win+B open:calculator      # the same from the command line: a key of your own (password)
kos shortcuts set Win+D off                  # give a key back to the app you are in
kos shortcuts mine                           # your own keys (password); kos shortcuts clear [KEY] undoes one, or all
```

**The Shortcuts app** lists every key the desktop takes, lets you choose the system whose keys you know, and lets you
give any key something else to do: one of the desktop's moves (search, App Library, home, the app before, Files,
Settings, Activity, Terminal, Help), any installed app, or nothing. Press `n` and hold the keys, or type them. A key of
your own needs Ctrl, Alt or Win (or an F key), so it can never swallow typing; Ctrl+C, Ctrl+V, Ctrl+Q and the Windows key alone stay the
OS's. One password shows the list, one more makes each change, and the OS's prompt names the key and what it will do. A
change made in the app works as soon as you leave it; one made with `kos shortcuts` works from the next desktop boot.

**Copy and paste.** Ctrl+C copies and never stops a program. It copies the line you are on (the text field with the
cursor, or the picked row of a list), or the whole page when there is none; Ctrl+Shift+C is always the whole page (on
KOS's own screen: a terminal sends it as Ctrl+C). Ctrl+V types the text into the text field you are in, in the same app
or another one on the desktop. The status bar says what was copied. No app can read the clipboard: it gets the text
only when you press Ctrl+V in it. The clipboard is in memory only and gone when the desktop ends. **Ctrl+Q** leaves an
app, also one that hangs: on the desktop the app stays open (`kos close ID` stops it), and an app
started with `kos run` ends. In the KOS shell Ctrl+Q stops the command that is running. Not there yet: selecting text
with the mouse, copying the part of a line that runs off the screen, more than 10,000 characters, pictures, and a
clipboard history. Copy does not work in an app that draws its text as shapes, and password prompts take no paste.

**Scripts.** Press `s` in the Shortcuts app to write a script: a saved list of KOS commands, one on each line, such as
`open calculator` or `backup list`. Start it from the app, or give it a key (`k`, or
`kos shortcuts set Win+M "script:my day"`). Saving, changing, deleting and starting a script each ask your password. A
script is a routine (`kos routine`), with the same limits: every step also asks for its own password and passes the
same proof and permission checks as if you had typed it, a script stops at the first step that fails, and it can never
contain a command that changes the password, the chip or the whole system. An admin session (`kos admin on`) does not
change that a script needs the password to save, change, delete or start; its steps then ask only what that session asks.

Only your own folders are copied, as plain data: an `.exe` or a script lands non-executable and KOS will not run
it (apps come only as proven `.kapp` files). System folders (`C:\Windows\System32`, `Program Files`, `/etc`,
`/usr/bin`, `/System`, `Android/data`) are never copied. Nothing is overwritten and the old disk or phone is only
read. A shortcut whose action KOS does not have yet (lock, screenshot, clipboard history) is shown as such and the
key still reaches the app. On the old machine, `python -m kosync migrate export --auto` packs the same standard
folders into one encrypted bundle (`clients/kosync`). On a Debian machine you are turning into KOS, use
`kos debian` instead: `finish` moves your whole home into `/home/owner`.

## Productivity suite

149 products were asked for (document/spreadsheet/slides editors, mail, calendar, databases, project and
security tools, AI assistants, ...). **144 are built as apps; 5 are not, with the reason in the catalogue.**
Honest breakdown: 51 full, 93 partial (a real, useful part - the catalogue says exactly what is missing),
5 not built. See [docs/CATALOG.md](docs/CATALOG.md) for every product, its app name and its scope.

```
bin/suite list                list every product, scope and app name
bin/suite build DIR           pack one .kapp per app into DIR
kos install DIR/document-editor.kapp && kos permit document-editor && run document-editor
```

How it fits the security model: apps are ordinary sandboxed `.kapp`s (manifest + 3-line launcher); all code
lives in `kos/office`, on every app's import path like `kos.sdk`. Each app gets one folder:

```
<state>/appdata/<app>/cache/   scratch for each run, wiped the instant the app ends
<state>/appdata/<app>/data/    private user data (the vault); never wiped, survives updates
<state>/appdata/<app>/run/     live state of its running instances (record, socket, log)
<state>/permissions/grants.json  ONE universal permission store, for every app
<state>/spaces/<name>/         shared folders, created by the app that owns them
```

Apps *ask* the OS (a `vault` command) to put/get/list/delete named text items - never paths. No password
prompt for that (the run permit + the password at launch still apply), size/count caps apply.

**Shared folders.** An app whose manifest says `owns:contacts` creates the `contacts` folder, and its
permission, the first time it uses it. Any other app that says `uses:contacts` can look for it, but is only
let in after you grant it (`kos grant email-client space:contacts --level read`, with the password): the
manifest has to ask *and* the permission store has to say yes, and nobody can take over a name someone else
owns. Anyone holding a grant of at least the level asked for may use it - that is the whole rule. Wired so
far: Contact Manager owns `contacts` (Email Client and Appointment Scheduler look people up in it),
Calendar Manager owns `calendar` (the scheduler books onto it), Task Manager owns `tasks` (the collaboration
and workspace apps show the same tasks). `kos spaces` shows who owns what and who has access; `kos dirs APP`
shows an app's folders.

`kos permit` now records which manifest permissions you approved; if an update asks for more (say `network`)
it is refused until you permit again. AI apps additionally declare `network` (password at launch) and work
**without** a model using local deterministic tools; connect a model in the app's settings for open-ended
answers.

What is real vs. what is not: SQL is real SQLite; spreadsheets have a real formula parser (no `eval`); mail has
a real delivery pipeline; TOTP matches RFC 6238; the suite's Audit Log Manager and the OS audit log (`kos audit --verify`) are both hash-chained; search is BM25. What is not:
anything needing audio/video/camera/screen/other machines (conferencing, voice, capture, scanning, speech) and
anything that needs two *people* or two *machines* to share live data - every app is single-user and local, and apps share only through the owned folders above.

## Commands

```
kos setup                  choose your password, then the assistant's model (--model ask|auto|none|SIZE)
kos install app.kapp       install (kept zipped, sealed); a folder installs every .kapp in it
kos pack GROUP -o FOLDER   a group of apps: one .kapp per app (see Groups of apps)
kos update app.kapp        update to a NEWER version (downgrades refused)
kos remove NAME / kos list
run [graphical|text|cmd] NAME   run in the foreground: text page, graphical, plain text, or raw command stream
kos open [graphical|text|cmd] NAME   open in the background, return immediately
kos ps                     apps opened with 'kos open'
kos attach ID               connect your terminal to one (Ctrl-Q detaches, doesn't kill it)
kos close ID                actually stop one
kos ai set|show|clear       the one AI endpoint (password; key from $KOS_AI_KEY or a hidden prompt, never argv)
kos model fetch|start|tune|stop|status|list|remove   the assistant's own model on this computer (kos setup offers it)
kos go kos://NAME[/path]    open an address, like a browser's address bar (open and run take them too)
kos extend NAME             switch an extension or mod on for the app it extends (password; --revoke, --list)
kos desktop install         pack, scan, install + permit the taskbar, the App Library and the OS's own apps
kos boot desktop            the desktop: desktop screen + App Library + search popup (--graphical for pixels)
kos ls PATH / kos cat PATH  opens the Files app: browse/view real dirs and zips, never extracted
kos explore [PATH]          opens the Files app
kos activity                opens the Process and Resource Monitor app (what's open + recent password decisions)
kos view FILE               opens the Text Opener app (password first)
kos permit NAME             give an app permission to run (password still needed every run)
kos grant APP space:NAME    opens the Shared Folders app: let an app into a shared folder
kos spaces                  opens the Shared Folders app: who has access to what
kos dirs APP                an app's cache / data / run folders
kos scan file PATH          opens the Scanner app (it asks the password to read the file)
kos scan watch DIR...       scan every file written here until Ctrl-C, or Ctrl-Q in the KOS shell (password)
kos scan watch DIR... --background   same, but backgrounded like 'kos open'
kos scan jobs / kos scan stop ID     list / stop a background watch
kos update all --from DIR   update every installed app that's newer in DIR, all scanned first
kos optimize                 recompress apps, prune dead state, reclaim disk space
kos mv SRC DST                one password each for move, optimize, and scan - decline any, it stops there
kos scan protect DIR          lock a directory: no writes for anyone until a watch covers it
kos scan unprotect DIR        unlock it permanently
kos keyboard                 the Keyboard app: layout, key repeat, Caps Lock, on-screen keyboard
kos control ID mouse|keyboard ...   drive a booted device with a command (same password, same gate)
kos autonomy grant ACTION TARGET --for 3600 --uses 1   issue a temporary, unattended permission
kos autonomy list / actions / revoke ID                see/limit what autonomy can ever do
kos close ID --token GRANT   (also cell start/stop, scan watch, permit, boot desktop) - no password, no TTY
kos adminslot setup / status / remove   a second, higher-privileged password (root shell at login)
kos autonomy grant-privileged ACTION TARGET   needs the ADMIN password - genuinely can install/run/optimize
kos install FILE --privileged-token GRANT     (also: kos optimize) - fully unattended, admin-authorized
kos cell start NAME --kernel K --initrd I --cpus 2,3
kos optimize                 opens the Storage and Disk Management app: recompress apps, prune dead state
kos admin [status|on|off] | [boot|lock]  one password, then none for a while (see "Admin session"); the administrator keyboard
kos convert                 opens the Package Converter app (static programs only)
kos skills [--out DIR]       opens the Skill Maker app; --out DIR writes the files (a guarded write)
kos write PATH --text T      write a file (needs the admin keyboard); owes a scan + optimize afterwards
kos backup add PATH...       back up files/folders (scanned, stored once per content)
kos backup [list]            what is backed up + what deduplication saved
kos backup restore ID DIR    put one item back (guarded write, never overwrites)
kos backup remove ID         forget one item (body deleted when nothing else uses it)
kos snapshot create [NAME]   record the whole OS (not /home) so it can be rolled back
kos snapshot [list]          the system snapshots
kos snapshot restore ID      roll the whole OS back (owner's password, admin keyboard); --dry-run first
kos snapshot remove ID       delete one (chunks nothing else uses go with it)
kos routine add NAME --step CMD [--step CMD ...]   chain commands into one routine
kos routine run NAME         run its steps in order; each step asks its own command's password
kos routine [list] / remove NAME
kos owed / kos settle        open the Storage and Disk Management app: what writes still owe / do it now
kos exec --code LINE         run one line of code as a sandboxed command
kos backup link APP URL      back up an app as its https address + SHA-256 instead of its bytes
kos backup links / fetch APP / unlink APP   list the links / download+verify+install one / forget one
kos folders [create]         the 27 standard data folders (create needs the password)
kos owed / kos settle        what earlier writes still owe / do it now
kos exec --code LINE         run one line of code as a sandboxed command (--lang=ruby etc.)
kos runtimes                 which languages code can run in (password); add NAME PROGRAM / remove NAME
kos do WORDS...              one line of human language, run as one command
kos line --ai                the line shell; the assistant reads along and answers with commands (kos model start first)
kos line [--explain]         the line shell: every line you type is a command
kos cell                    opens the Kernel Cells app: start, list and stop cells
kos aios status             the four AI OS layers and whether NeuroClaw answers
kos aios gui|app|kernel|skill WORDS...   one request on one layer (no password)
kos usb list|check|write|test   boot from a USB stick: write an image to one safely (see below)
kos doctor                  which kernel protections this machine has
kos audit [--verify]         every password decision; --verify checks the log for tampering
kos security                 check everything KOS can verify about itself (no password, read-only)
kos firmware                management processors (Intel ME, AMD PSP, BMC) and whether the OS would boot
kos chip [enroll|remove|recover]  security chip (TPM) second factor; no argument shows status, no password
kos prove check|write|scan|fix PATH  proofs for an app folder or .kapp: claims that hold for every input, a 1-10 scan, verified fixes (--ai optional)
kos prove report [--repo O/N] [--send]  queued zero-day reports, filed on GitHub with the password; incidents | release APP for breaches
kos firmware plan           read-only advice: which blocking chips have open firmware, which must be disabled or allow-listed
kos hardware scan           (password) map every device and connection the kernel can see into <state>/permissions/hardware/
kos hardware [show|links] [TEXT]   (password) list the saved devices, or the connections between them
kos audit                   every password decision
```
kos doctor                  opens the System Information and Diagnostics app
kos audit                   opens the Audit Log app: every password decision, and a tamper check
kos security                opens the Security Check app (read-only; asks the password)
kos firmware                opens the System Information and Diagnostics app (press f)
kos firmware plan           the same app (press p): read-only advice
```

A command that is an app now (marked "opens" above) only opens that app, with no arguments: type the
path or the name inside it. If the app is not installed it says so and exits 66 - `kos desktop install` installs
them. `kos/launchmap.py` lists, for every command, whether it is an app, kept in the command line because a new
machine needs it before any app exists (`install`, `update`, `remove`, `permit`, `list`, `help`, `line`), or the
OS's own.

Five ways to run an app: `run NAME` (a text page), `run graphical NAME`
(pixels), `run text NAME` (plain transcript, nothing but characters), `run chars NAME`
(a graphical app drawn with characters, mouse included), `run cmd NAME` (no drawing at all - the raw stream of commands the
OS is sending the app and the app is sending back, for scripting or for
seeing exactly what crosses the wire).

**Pictures.** KOS has no image command: a frame is `clear`, `rect`, `line` and
`text` only, at most 5000 ops. An app that wants to show a picture turns the
pixels into geometry first, with `Canvas.image(rows_of_pixels, x, y, scale)`
(`kos/vectorize.py`, standard library, app side; the OS core is unchanged and
still validates every op). One background `rect`, then each row cut into runs
of one colour, identical runs on consecutive rows merged into one box, boxes
one pixel thin sent as `line`s. A picture too busy for the budget degrades
(fewer colours, then blockier) instead of overflowing; the returned
`Vectorized.lossless` says which you got.

**Load effect.** A picture does not have to appear all at once. `app.scene(rows_of_pixels, x, y, scale)`
finds each *thing* in it (a connected patch of one colour) and `app.show_scene(canvas, scene, vp)` shows it the
way the device owner set in the `load-effect` app (`kos/reveal.py`). For every thing:

1. it starts as a **point**;
2. a rubber band grows out of the point to the **biggest room it will take up**, its bounding box. With 3D on, that
   box is seen in perspective at the thing's own **distance**, so a nearer layer takes up more room: the size of
   the band is how far away it is;
3. the band **tightens inwards** until it presses on every outer edge: the convex hull, its outline;
4. the picture, blurred into the interface background colour the whole time, **unblurs** in steps until it is
   exact. With 3D on, the last frame is the thing standing in place with its walls and shadow.

**The band itself is not drawn.** It is the method: what you see is the thing, a dim filled shape the size of the
band, growing, tightening and sharpening. (`Scene.frames(band_lines=True)` draws it as a yellow outline, to look at
the method.) The 3D is one-point perspective with **the mouse as the vanishing point** (call `show_scene` again with
the pointer position and `effect={..., "on": False}` to move it); each layer is one step higher (a thing inside another
thing's box is one layer up), walls facing the mouse are filled in, and a **sun** direction shades them and throws
shadows on the ground.

The settings are saved as `"ON 3D LX LY MS"` in the `load-effect` shared folder. The settings app owns the folder;
an app that follows it declares `uses:load-effect` and the owner runs
`kos grant APP space:load-effect --level read`. Without that, or with a corrupt value, the setting is **off** for that app and the
picture just appears. `load-preview` is a small demo app that does all of this on a built-in picture.

**Windows in 3D.** The OS itself does the same for every graphical page (`kos/windows3d.py`). It reads the page's drawing
commands, finds the boxes the window is made of, and puts a side and a shadow under each one; the mouse is the
vanishing point, and it bends the space around it: near it the sides are drawn towards it along a curve. The app needs no change and no permission, and gets no say. A face never moves, so a click lands where it
always did. The Load Effect app switches the arrival and the 3D on and off; both are on until then.

**Image to 3D** (`apps/image-to-3d`). `kos pack apps/image-to-3d -o image-to-3d.kapp && kos install image-to-3d.kapp`,
permit it, then `run graphical image-to-3d`. Everything is worked out in the app, with no model and no network:

1. **Outline.** A window grows from a point until no side of it touches the thing. A rubber band then closes on it: a big
   ball pressed in from all round, then smaller ones. Shadows and holes are told apart from the thing.
2. **Perspective.** Straight edges are followed to where they meet. Two lines always meet, so a point counts only when three agree.
3. **Light.** Each patch of one colour gives a light, a middle and a dark point and a line through them; where the lines
   meet is the light. A thrown shadow measures the sun's direction better, and is used first. How dark a place is gives its
   angle to the light: the darker, the closer to parallel with the rays. Then perspective is looked at again without the shadows.
4. **Solid.** An even thin sheet is blown up like a balloon, most where the outline is furthest away, to a predicted volume. Shading
   shapes it only inside one colour; what does not fit the light and the perspective is taken as colour. A visible box corner gives flat sides;
   a side is one colour in another shade, so the shades find the corner when its edges cannot be followed.
5. **Back.** Round all the way, mirrored, twisted (like an S), or none, whichever the outline fits, and smoother than the front. A label
   over one side is taken off first, and what it hid is copied from the other side. A can seen from above becomes a true cylinder. The
   back grows where two fronts of negative space touch, more when they are further from the outline. An S seen from the side looks like
   a line: "S from the side" makes the half you cannot see. The `b`
   key picks another.
6. **Colour.** The middle of the nearby pixels, with the extremes cut off.

7. **Parts.** The thing is taken apart where two dents face each other (a neck, the place where a pole meets a lamp's foot), and where
   something sticks out that a big ball cannot reach (a mug's handle, an arm). Each part goes through steps 2 to 6 by itself, so a mug's
   body becomes round although the whole mug is not. A bar and a coin seen from the side have one outline; the light tells them apart.
   `p` shows the parts together, pulled apart, one at a time, or the thing as one piece. The saved file has one object per part.

Hold the mouse over the solid and it bends the space around it: the net of lines behind and the solid itself are pushed
outward, and the light follows. `m` switches that off. The saved file is never bent.

Several apps can be open at once: `kos open` launches one in the background
and hands your shell straight back. `kos ps` lists what's open, `kos attach
ID` connects your terminal/mouse/keyboard to one of them (each device still
needs booting with the password for that terminal), and Ctrl-Q detaches
without killing it - only `kos close` does that. There's no multi-app
desktop view unless you ask for one with `kos boot desktop`.

`kos ls`/`kos cat`/`kos explore` treat real directories and zip files
(including `.kapp` apps) as one continuous tree - `cd`-ing into a zip is
just another `cd`, and nothing is ever extracted to disk to look at it.

**Autonomous action, without ever storing the password.** `kos autonomy
grant app.close hello-abc123 --for 3600 --uses 1` needs your real password
once, right then, to mint a *temporary permission* - not the password
itself, which is never written down anywhere. That permission can later be
redeemed - `kos close hello-abc123 --token GRANT_ID` - by a cron job or any
other unattended process, with no terminal and no password at all, but only
for the exact action it names, only until it expires or runs out of uses.
The set of actions that can ever be granted this way is short and fixed
(`kos autonomy actions`) and deliberately excludes anything that installs,
updates, runs, or opens an app, or optimizes - those verify or derive a
cryptographic seal, and a redeemed grant is built so it structurally cannot
do that (see `kos/autonomy.py`). That boundary is the whole design, not a
missing feature.

**A second, higher-privileged password, and what it deliberately unlocks.**
`kos adminslot setup` (needs the owner's password) creates an admin account -
off by default, until someone with full owner access explicitly makes one.
It reverses two things from the very first version of KOS, on purpose:
logging in with the admin password at the real console gives a **root
shell** instead of the owner's unprivileged one, and `kos autonomy
grant-privileged ACTION TARGET` (admin password only) issues a grant that
genuinely **can** install, run, update, or optimize things unattended,
because it carries the real seal key rather than being blocked from ever
deriving one. Both are real, tested, and off unless you turn them on:
`kos admin status` shows whether one exists; nothing about the owner's own
password or its normal grants changes if you never create one. **The admin
account itself only ever lasts until the next reboot** - its keyslot lives
on `/run` (tmpfs), not the persistent disk, so `kos-init` mounting a fresh,
empty `/run` on every boot wipes it unconditionally, before anyone has even
logged in. Root access and privileged autonomy are something you re-decide
every session, never a standing account sitting on disk. Treat a privileged
grant file the same way you'd treat a password - anyone who can read it can
act with it until it expires.

Included apps: `examples/hello` (text + graphical + cmd-mode demo) and
Included apps: `examples/backup` (a front-end for `kos backup`: `kos pack
examples/backup -o backup.kapp && kos install backup.kapp && kos permit backup`,
then `run backup` - `r` lists, `a` adds a path, `d` removes; each asks the OS for
your password), `examples/hello` (text + graphical + cmd-mode demo) and
`examples/web` — a no-graphics browser: type a URL, the page appears as a
folder of links you click through, type `run` to view the page text. Every
page it fetches is scanned before you see it; the status line says so.

Everything that enters the system is scanned before it's trusted: `install`
and `update` refuse and quarantine a flagged `.kapp`, without ever asking
for your password on it, and `kos scan watch DIR` extends that to any
directory you point it at. Installing an app doesn't grant it permission to
run - `kos permit NAME` does that separately, once; the password is still
asked on every single launch regardless. Each run gets a private, writable
cache directory that is securely wiped the moment that process ends, so
nothing an app writes outlives it. `kos optimize` reclaims disk space:
recompressing installed apps (re-sealed at the new bytes), dropping old
quarantine files and dead background-app records, and trimming the audit
log.

## Admin session: one password, then work

Typing a password for every action wears people out, and worn-out people pick weak passwords or stop reading
the prompt. So:

```
kos admin on                  # the password once; everyday commands in this terminal ask for nothing
kos admin on --minutes 120    # how long at most (default 60, up to 480)
kos admin status              # is it on, and how long is left
kos admin off                 # end it now (no password: giving power up is free)
```

Logging in at the console with the admin password (`kos adminslot`) starts one by itself. It ends after 15
minutes without use, at the time limit, at `off`, when the terminal session ends or locks, when the password
changes, and at a reboot. Every action is still logged and anchored (`granted-session`, `granted-yes`).

| In an admin session | You type the command | An app asks the OS |
|---|---|---|
| Look at things (files, log, lists, status) | nothing | Y/N once per app and target |
| Everyday changes (install, remove, open, close, write, back up, move) | nothing | Y/N every time; writing any file as admin, changing the firewall, permitting an app, switching on a mod and sharing a folder: **password** |
| Sending out, opening up, AI agents (AI requests, network access, firewall, agent tools, cameras) | Y/N every time | Y/N every time (firewall: password) |
| Keys, stored secrets, no way back (change password, admin account, security chip, firmware, show or delete a credential, delete a backup, restore a snapshot, autonomy grants, linking devices, migration) and scripts (save, delete or start a routine) | **password** | **password** |

A Y only counts after one second with no key pressed, so an app cannot slip a question under a key you were
already pressing, and an app you refuse three times is not heard again in that session. Without `admin on`,
everything asks for the password as before. The whole list is in `kos/elevate.py`.

### Run one app as administrator

```
kos run --admin APP           # or just say: run APP as administrator
kos open --admin APP          # in the background; press `a` on an app in the App Library for the same
```

This is for one app and one run. It always asks for your password first, also inside an admin session, and the
bottom line says `ADMINISTRATOR` while it lasts. Until the app closes (at most 8 hours):

| The app asks the OS to | Ordinary app | Run as administrator |
|---|---|---|
| look at something its manifest has the permission for | password | nothing (filling in your autofill details: Y/N) |
| change something, send something out, boot the mouse or keyboard | password | Y/N every time |
| write a file as the administrator | refused, unless its manifest has `admin`; then password | Y/N naming the file (password on the administrator keyboard where that is exclusive) |
| permit an app, change the firewall, share a folder, switch on a mod; keys, stored secrets, no way back | password | **password** |

It is not a way around anything else. The app still has to be permitted, unchanged since you installed it and
proven, and it stays in the same sandbox behind the same firewall. It cannot make another app an administrator,
extensions and mods cannot be run this way, and no autonomy token stands in for the password.

## Addresses, extensions and mods

```
kos go kos://web/example.com/news?page=2   open the browser straight at that page (asks the password)
kos open graphical kos://hello             or kos://hello?mode=graphical
kos> kos://web/example.com                 in the line shell, a lone address opens it, like a URL bar
```

An extension or a mod is an app whose manifest says what it extends, and which ships `extension.json`
(data, validated at install, never run):

```
{"kind": "extension", "extends": "web", ...}          manifest.json: adds to an ordinary app
{"kind": "mod",       "extends": "taskbar", ...}      manifest.json: modifies a system app (taskbar, app-library)

extension.json:  {"entries": [{"label": "Wikipedia", "address": "kos://web/en.wikipedia.org"}],
                  "colors":  {"accent": "#c2410c"}}   (colors: mods only)
```

```
kos desktop install            once: the taskbar and App Library are the apps a mod modifies
kos pack examples/mods/taskbar-pins -o taskbar-pins.kapp && kos install taskbar-pins.kapp
kos permit taskbar-pins        it is an app, so it needs a permit like any app
kos extend taskbar-pins        password; the taskbar now shows its pins the next time it starts (a-i opens one)
kos extend --list              what is switched on, and the build each one is pinned to
kos extend --revoke taskbar-pins
```

Examples: `examples/extensions/web-bookmarks` (bookmarks on the browser's start page),
`examples/mods/taskbar-pins` (pinned apps + accent on the taskbar) and `examples/mods/library-shelf`
(a shelf of shortcuts + accent in the App Library). Rules the OS enforces: an extension cannot target a
system app and a mod cannot target an ordinary one; neither can ask for the `system` permission (the power
to open and close apps never rides in on an add-on); an app's `extension.json` must match its kind.
A pinned entry is only a *request* to open an address - the OS still runs it through gui, app and kernel
and asks for your password. Only the host app that was extended is told about it, and only apps written
to show entries do: the taskbar, the App Library and `web` do.

## Every line is a command

```
kos> run hello                  kos> abre hello                kos> 运行 hello
kos> please scan notes.kapp     kos> lance l'app hello         kos> write notes.txt "hi there."
kos> print(6 * 7)               -> asks your password, runs in a sandbox, prints 42
kos> run hello; rm -rf /        -> a command too: shell code, but there is no sandboxed
                                   shell runtime, so nothing runs (and it never touches the host)
kos> @ruby puts 6*7             -> ruby, in the same sandbox: 42
```

Human language: the words are only *names for existing commands*; each one
still asks for the password exactly as `kos ...` does. The first meaningful
word is looked up in the lexicon (politeness words and articles skipped,
case/accents ignored, CJK matched by prefix); otherwise "I don't know that
command" with a did-you-mean. Shell command names (`ls`, `cat`, `kill`) are
not words in the lexicon - they are code.

Code: detected by syntax, scanned, then run as a one-shot sandboxed app with a
password and a 10 s limit. Python runs as an app; every other language is a
**row in a table** (`kos/runtimes.py`): a trusted interpreter plus one argument
list. Built in: JavaScript (node), Ruby, Perl, Lua - each only if its program is
installed *and* trusted (a regular file, owned by root or you, that nobody else
can change, in a directory nobody else can change). They run directly under the
same sandbox (no files, no network, private scratch directory, 10 s limit,
64 KiB of output, control characters shown as `\x1b` not obeyed, children
killed with them), about 20-40 ms a line. Say which language with
`@ruby puts 1+1` (the line shell guesses Python/JavaScript/SQL/C... by syntax).
**Built languages:** C, C++, Go, Rust and PHP are built rows. The line is wrapped into a
whole program (`printf("hi\n");` gets `main` and the usual includes, `fmt.Println(1)` gets
`package main` and its imports), written to `main.EXT` in the line's scratch directory,
compiled there by the host's own compiler under the same sandbox (one password for build
and run, 60 s for the build, then the usual 10 s for the program), and only then run. The
code is only ever the contents of that one file, never a compiler argument, so it cannot
add flags. Go builds offline (`GOPROXY=off`, `GOTOOLCHAIN=local`, no cgo). Only for these
rows the scratch directory also lets a program run from it and files be deleted in it
(`SandboxPolicy.exec_dirs`); it is wiped when the line ends. A compiler installed behind a
launcher shim (rustup's `rustc`) is reported as not installed. **Limits:** only the compiler
driver passes the trust check; the helpers it starts (`cc1`, `as`, `ld`, Go's tools) are
read from `/usr` like any library, not pinned. A build gets 4 GiB of address space instead
of 1 GiB. The Rust row was not run here (this machine has only rustup).
`kos runtimes` lists languages; `kos runtimes add NAME PROGRAM [--arg=-e --arg={code}]`
adds one (password; the program's SHA-256 is pinned and checked on every run, and
`{code}` must be one argument right after a flag so code can never be read as
a flag); `kos runtimes remove NAME` removes it (password). A language with no
runtime (SQL, shell...) is still a command - understood, scanned, logged - and
says so. `kos line --explain` shows how each line was understood.
Honest limits: it is a verb lexicon, not language understanding; the verb comes
first; each code line is its own app, so variables do not persist.

## One search box

Press **Ctrl-N** in any suite app (or **/** in the App Library). One line, no modes to pick, and the box
decides what you meant:

```
find> bac                         Commands:  kos backup  - deduplicated backups: add | list | restore | remove
                                  Assistant: Ask the assistant: bac
find> how do I back up?           Assistant: Ask the assistant: how do I back up?   (first: it reads like a question)
                                  Commands:  kos backup ...
find> quarterly                   Files:     note-1  - the quarterly report is due on friday
find> (empty, Enter)              Talk to the assistant
```

* **Commands** come from `kos help`. Choosing one shows what it does and the exact line to type. KOS never runs
  a command for you and never takes your password from an app: if the command needs it, the shell asks.
* **Files** means only what this app can already read: its own data and the shared folders you granted it
  (`kos spaces`). Nothing new is opened and there is no new permission. Credential-looking keys and the
  assistant's own history are never indexed.
* **Assistant** opens this app's built-in agent with your words already sent. With no model connected it
  answers from local tools and says so.
* The **App Library** adds installed apps to the same list (Enter asks the OS to open one, with your password in
  the OS's own prompt). Text from app descriptions and files is untrusted and stripped of control characters
  before it is drawn.

## Search everything, and see what the AI did

Three apps and the OS behind them, all on this computer (nothing here opens a connection):

* **Search** (the Windows key) is one box for apps, **commands** and **everything else**. Commands come with their
  tier - `look`, `change`, `lasting`, `admin` (`kos/cmdtiers.py`) - and Enter runs a command that is an app now
  (`kos audit` opens the Audit Log) with the command's name in the authorization log. The last row,
  "search files, notes and the assistant's history", asks the `search.query` service: your password in the OS's
  prompt, then files from the folders you chose, the assistant's notes and what it did before.
* **Search Folders** (`kos searchfolders`) chooses which folders are searched. Nothing is indexed until you add
  one; hidden folders, symlinks, secret-looking names (keys, `.env`, passwords) and binary content are skipped. The
  index is sealed under your password (`<state>/search/index.bin`).
* **AI Audit** (`kos aiaudit`) lists every run and every action of the local assistant, newest first. Enter opens
  the **why** panel: what it did in plain words, which permission allowed it (`agent.tool` every call / once per run,
  or the OS's own prompt), the files it created, changed or deleted, and its own reason, labelled as its words.
  `u` undoes the action, `U` the whole run. An undo is refused if the file changed since, so it never throws away
  later work.

The assistant uses the same index through its `search_computer` tool, which asks the same password.

## Autofill and suggestions in every app

Tap a field in any app - built in or not - and the OS can offer what fits: your name, email, phone, address,
birthday, a person you added, or a phone number, date, address or link that another app just showed you
(`kos/autofill.py`). An app gets it by asking for `service:autofill` in its manifest and calling the SDK:

```python
from kos.sdk import App
app = App()
for s in app.autofill("Email", typed="za"):        # [{"value", "kind", "from"}], best first
    ...                                             # show them under the field; put the chosen one in it
for a in app.notice(message_text):                 # keeps its emails, phones, dates, addresses, links
    ...                                             # [{"verb": "Add to calendar", "app": "calendar-manager", ...}]
```

* **Every fill is your decision.** The password is asked in the OS's own prompt, which names the kind of field and
  the app (`the email field in notes-app`), never the app's own label, so an app cannot word the prompt. The app
  sees only the few values that fit the field.
* **Never secrets.** A field labelled password, PIN, card number, security code, SSN, IBAN ... is refused before
  any prompt, whatever kind the app claims, and a value that looks like a card number is never kept or offered.
  That is the Credential Manager's job.
* **Found in apps, with the OS in the middle.** `notice` hands the OS text an app is showing; the OS keeps what it
  finds, labelled with that app, and suggests it first in other apps' fields for a day. Apps never pass data to
  each other. Suggested actions only name an app; opening it is an ordinary `request open`.
* **Your card.** The **Autofill** app (`kos autofill`) adds, lists and forgets entries, forgets everything found in
  apps, and lets you try a field the way an app would. Sealed under your password (`<state>/autofill/card.bin`).

## The desktop is made of apps

```
kos desktop install       # once: packs, scans, installs and permits the apps in apps/ (each asks)
kos boot desktop          # or just say: desktop
```

There is no window manager. `boot desktop` opens the **desktop** (home: the wallpaper colour, an icon for every
installed app, and a bar along the bottom with Start and what is open; the plain **taskbar** is used instead if
`desktop` is not installed), the **App Library** and the **search** popup as background apps and moves your terminal
between running apps: desktop → pick an app → attach; **right mouse anywhere → App Library**; **Windows key anywhere
→ search popup** (type letters, up/down, enter opens, escape goes back);
Ctrl-Q returns home; Ctrl-Q on the home screen leaves (nothing is closed).
Mouse and keyboard are booted once, with your password, and carry over as you
move. Opening a new app from the library asks for your password in the OS's own
prompt, which no app can see or cover. Any app can be part of this: give it
`"permissions": ["system"]`, `kos permit` it, and it can list, open, close and
switch apps - but only by asking, and only with your password for anything that
starts or stops something. Starting the desktop asks for the password five
times (desktop, taskbar, library, mouse, keyboard); after that, switching is free.

Every function of the OS is its own folder in `apps/`, and each folder is one app
(rule 5): `taskbar`, `app-library`, `mouse`, `keyboard`, `display`, `wallpaper`, `load-effect` and `load-preview` today.
Open the mouse or display app from the App Library to see how the OS reads it; they only
show state. The keyboard app (`kos keyboard`) is the on-screen keyboard and its settings:
layout, key repeat and Caps Lock, saved with your password. The wallpaper
app picks the desktop colour and keeps it in its own shared folder; the taskbar uses it
once you run `kos grant taskbar space:wallpaper --level read`.
The `load-effect` app sets how pictures load (arrival effect, 3D layers, sun direction, speed) and
`load-preview` shows it; see "Load effect" under Pictures.

## "Requires"

`kos/requires.py` is one small table, and it is the whole policy:

```
session.unlock  requires (before)  admin.keyboard
admin.keyboard  requires (before)  kernel
file.write      requires (before)  admin.keyboard
                requires (after)   scan, optimize
```

*Before* is a chain followed deepest-first: login asks for the password once,
checks the kernel, boots the administrator keyboard with that same password,
and only then unlocks. If a link fails, nothing above it happens and the
refusal names the chain: `session.unlock requires admin.keyboard requires
kernel: Landlock (kernel sandbox) is not available`.

*After* is an obligation. `kos write notes.txt --text hi`:
1. needs the keyboard booted this boot, the kernel present, and the password typed on it;
2. writes the file and records on the ledger that it owes `scan` and `optimize`;
3. scans what is on disk (flagged → moved to quarantine, exit 3), then optimizes the disk, under the same password;
4. strikes each off as it is done. Whatever is still owed survives a crash and blocks the next write: `kos owed`, then `kos settle`.

Honest limits: the lease is a signed record, not a separate privileged
process - a program running as you can read it but not forge it, and it still
needs the password to write through KOS; it does not stop a program running as
you from calling `open()` itself (that is what the app sandbox is for). Exclusive
keyboard capture needs real evdev hardware and has **not been run on hardware
here**; over a plain terminal set `KOS_DEV_ADMIN_WEAK=1` (the lease is then
marked WEAK and the keyboard is not exclusive).

## Try it on any Linux machine

```
export KOS_ROOT=~/.kos-dev PATH=$PWD/bin:$PATH
kos setup
kos pack examples/hello -o hello.kapp && kos install hello.kapp
run hello
run graphical hello        # draws in the terminal with 24-bit color
python3 -m unittest discover -s tests -v
```

## Building a bootable image

`kernel/kos.config` (hardening config fragment), `boot/mkinitramfs.sh`,
`image/mkimage.sh` (UEFI + LUKS2 disk image), `image/run-qemu.sh`.

### Booting from USB

```
sudo image/mkimage.sh --kernel bzImage --rootfs rootfs.tar --out kos.img
bin/kos usb check kos.img              # GPT + EFI/BOOT/BOOTX64.EFI present?
bin/kos usb test kos.img               # boot it in QEMU attached as a USB stick
bin/kos usb list                       # which USB disks it would write
sudo bin/kos usb write kos.img /dev/sdX   # then pick the stick in the firmware boot menu
```

`write` refuses anything that is not a whole, unmounted, writable USB disk big
enough for the image (`--allow-non-usb` relaxes only the USB rule, never the
mounted one), makes you type the device name, writes, reads the stick back and
compares every byte, then moves the backup GPT to the end of the stick. UEFI
boots removable media from `EFI/BOOT/BOOTX64.EFI`, which `mkimage.sh` writes
(and now fails the build if missing). `kernel/kos.config` builds in
xHCI/EHCI/usb-storage/UAS/SCSI-disk since the pre-boot initramfs cannot load
modules, and the pre-boot waits up to 60s for the stick before giving up.
Secure Boot: enroll the key you signed with, or the stick will be refused.

The first time, KOS asks for the disk password, then lets you choose its own. No app is installed yet: type
`kos desktop install`, then `kos boot desktop --graphical`. At the `kos>` prompt a line that starts with `kos`
is the full command; anything else is read as your own words.

**Booted so far:** in QEMU only (2026-12-26, UEFI, as a disk and as a USB stick, unsigned, with Linux 6.14
because the pinned 6.12.116 could not be downloaded there). Not on a real computer, and not with Secure Boot. A
mouse or keyboard plugged in after you log in works in graphical mode only after you `exit` and log in again:
KOS runs no udev, so `kos-init` hands the devices over at login. On a very slow machine the 30 ms drawing
budget leaves small parts of a picture out (seen under emulation on the desktop's icons).

## Status (honest)

* **Linked devices, sync, migration, local agent (this round):** `tests/test_linkdev.py` (pairing over real sockets incl. a man in the middle getting a different code, a stranger, wrong passwords, a tampered/replayed/reordered record, the sealed link list, scope, both-ends authorization, the commands-layer guard: prompt flood, repeated failures, message flood, and that a stranger at a listening port causes no prompt), `test_syncer.py` (every row of the three-way table, the applier's refusals: wrong bytes, short files, symlinks, traversal, changed-since-listed, a hostile peer's manifest and chunks, interrupted transfers), `test_migrate.py` (a flipped bit at nine positions, truncation at every record boundary, dropped and swapped records, forged-but-authentic bundles with bad paths, never-overwrite, Windows/macOS names), `test_agentrun.py` (a model obeying an injected instruction is still stopped at the password prompt; the folder wall; budgets; a real local HTTP model), `test_sync_services.py` (the service door, and **two separate devices pairing and syncing real files end to end through the services**), `test_sync_apps.py` (all 12 apps pack through the proof gate and are driven with a fake OS), `test_sync_spec.py` (the wire format in `docs/SYNC.md` is read back out of the document and reproduced by the real code, and a clean-room client written from the document alone talks to the real server). **Whole suite: 1550 tests, 17 fail, and it is the same 17 that fail on the repair commit alone** (checked on a clean copy of that commit at a path where the sandboxed-app tests can run): `test_an_ask_kernel_app_gets_the_kernel_and_no_password_is_asked`, `test_cells_are_listed_as_plain_data_only`, `test_system_gets_it_too_but_another_ask_does_not`, `test_the_app_draws_what_the_os_says` (the kernel report's shape), `test_convert_service_needs_the_password_and_the_result_installs`, `test_permitting_a_group_is_refused_and_names_its_apps`, `test_the_permit_command_records_the_files_hash` (fixtures that pack without a proof), `test_files_audit_and_activity_services_never_hand_back_escape_codes` (a missing `contextlib` import in a test), `test_a_wrong_password_prints_nothing_for_every_one_of_them`, `test_cancelling_the_prompt_shows_nothing`, `test_desktop_install_puts_the_os_apps_in_and_permits_them`, `test_every_command_in_the_help_table_is_classified`, `test_every_command_is_an_app_or_says_why_it_is_still_the_os`, `test_the_list_is_exactly_what_kos_help_lists` (commands that moved to apps, and `hardware`, `overlay`, `folders`, `runtimes`, `ai` that `kos/launchmap.py` does not classify), `test_no_app_code_lives_outside_apps` (`examples/system` still exists), `test_new_code_has_no_decimals_and_old_code_cannot_grow` and `test_no_file_gains_a_decimal` (`kos/nodecimal_baseline.json` and `tests/fractions_baseline.json` are stale for older files; every new file here has zero). **Not tested:** anything across two real machines or a real network, any operating system but Linux, any native client, the sandbox running the new apps for real (this container's Python lacks `fcntl.F_ADD_SEALS`, so no sandboxed app can start here: the apps are driven with a fake OS instead), and the agent against a model other than a stub HTTP server.
* **Tested here:** password/grants/audit, app sealing and tamper detection,
  running from the zip in RAM, the sandbox (verified: app can't read
  `/etc/passwd`, write files, use the network or signal PID 1), the command
  protocol, device booting flow, rendering, update/downgrade, the cell agent,
  the `open`/`ps`/`attach`/`close` background lifecycle (including a real
  fork+daemonize broker, over a real pty), `cmd` mode, zip `cd`/browsing,
  the scanner (EICAR + heuristics, recursing into zips), install/update
  quarantine, the inotify watcher, permits, per-run cache wipe-on-exit
  (verified over a real pty: gone after a clean exit), `kos optimize`'s
  recompress-and-reseal, `kos scan protect`/`watch` actually blocking a
  non-root write and auto-quarantining a flagged one (verified over a real
  pty, including confirming the lock does nothing against root - only
  matters, correctly, once the owner runs as uid 1000), `kos control`
  driving a real running app through the broker, and `kos mv`'s three
  independent password prompts (declining any one stops it there, proven
  by test).
* **Written but not yet booted:** the initramfs, kos-init as real PID 1, the
  image builder, framebuffer/evdev on real hardware, starting KVM cells (no
  (verified over a real pty: gone after a clean exit), and `kos optimize`'s
  recompress-and-reseal.
* **Also tested here (this round):** the line shell (many languages, code
  refusal incl. shell glue, `kos do`/`kos line`); the admin keyboard (login
  grant boots it with one prompt, kernel gating, expiry, other-boot, forged
  lease, weak mode) and the guarded write (scan → optimize → write order,
  flagged data never written, one password for the whole pipeline); the
  `request` protocol and system bridge (permit, password, wrong password,
  focus); real sandboxed taskbar/App Library sessions (right mouse is the
  OS's, devices carry over, the library opens an app with a password typed in
  the OS prompt through a real broker); and the real CLI end to end through a
  pseudo-terminal (`desktop install`, `admin boot`, `write`, EICAR blocked,
  `boot desktop` with switching, right-click, launching from the library).
* **Backup (this round):** dedup across names and re-adds, versions of a
  changed file, directory walking (symlinks and KOS state skipped), password on
  every action with nothing changed on a wrong one, flagged files never stored,
  shared-body removal, a tampered index and a tampered body both refused,
  restore through the guarded write (round trip, never overwrites, refused
  before any password without the admin keyboard), the app's requests through
  the bridge, and the real CLI through a pseudo-terminal. **Not run here:** the
  `backup` app *running* inside the sandbox - this container's Python lacks
  `fcntl.F_ADD_SEALS`, so no sandboxed app (existing ones too: 14 pre-existing
  test failures) can start; the app's key handling and requests are unit-tested
  instead.
* **Also tested here (hardening round):** a seccomp filter checked three ways (BPF program interpreted, syscall
  numbers compared with the kernel header, every denied call tried from inside the real sandbox); the audit chain
  including a forger who re-links it and concurrent appends/trims (nothing recorded is lost); hostile file and
  zip-entry names (no escape sequences reach the terminal); the broker sleeping with zero wakeups; `kos security`
  against eight deliberately broken installs.
* **Programming languages (this round):** the language table (`kos/runtimes.py`) and its
  guards (hostile argument lists, untrusted or swapped programs, a damaged registry), and
  Perl run for real inside the sandbox (reads, writes and network refused; runaway, flooding and
  terminal-escape output; children killed; a pinned custom language refused once its program
  changes); node and ruby were also run by hand through the same path. C, C++, Go and PHP are
  built and run for real in the sandbox (`tests/test_runtimes.py`: reads, writes and network
  refused for the program, the compiler refused `#include` of a file outside `/usr`, a line that
  does not build runs nothing, runaway and flooding stopped, children killed, scratch wiped).
  **Not covered:** SQL, shell, Java (no sandboxed runtime); Rust (row built, never run here);
  the interpreter's own bugs (a language runtime is a large attack surface and the sandbox is the
  only wall); a program swapped *between* the SHA-256 check and its start (the check is by path,
  not by file descriptor); running as an unprivileged user (the dev container runs as root, where
  the sandbox drops to `nobody` and a scratch directory under root-only parents is unreachable for
  Python and interpreted rows; built rows give their scratch directory to `nobody`, `cache.alloc_exec`); lines do not share variables or state.
* **Written but not yet booted:** exclusive evdev capture for the admin
* **Written but not yet booted on real hardware or QEMU:** `kos usb` end to end on a real stick (its logic, refusals, byte-for-byte verify and the QEMU argv are unit-tested), the USB kernel options, exclusive evdev capture for the admin
  keyboard, the graphical desktop (`boot desktop --graphical`), the initramfs, kos-init as real PID 1, the
  image builder (including its new bytecode precompile step, which only had its syntax and its `compileall` command checked), framebuffer/evdev on real hardware, starting KVM cells (no
  KVM in the dev container).
* The userland is Python (stdlib only) to move fast. Python can't fully wipe
  secrets from memory; the security core should be ported to Rust.

See `docs/ARCHITECTURE.md` for the threat model and `docs/IDEAS.md` for the
running backlog of what's next.
