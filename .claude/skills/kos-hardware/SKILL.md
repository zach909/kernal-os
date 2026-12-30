---
name: kos-hardware
description: Which KOS code is allowed to touch hardware - the screen (/dev/fb0), input devices (/dev/input evdev), KVM and vsock, and the administrator keyboard - and how to work on it without hardware. Use when changing anything that opens a device file, reads real input, draws to a real display, or starts a cell in kernal-os.
---

# KOS hardware layer

**This does:** is the only code allowed to open the screen, input devices,
KVM and the administrator keyboard.

**So the AI:** adds no unprompted device open, closes every exclusive grab,
keeps hardware out of the sandbox, and says plainly which hardware paths were
tested with fakes and which were never exercised.

Only the OS touches hardware. Apps get commands, never devices.

| Hardware | Opened by | Notes |
|---|---|---|
| Display `/dev/fb0` | `kos-core screen` (`draw.s`), started by `FbdevBackend` in `kos/display.py`, whose Python is the fallback | only on a real console VT; falls back to the terminal backend |
| Mouse / keyboard `/dev/input` | `kos-core devices` (`devices.s`), started by `EvdevDevices` in `kos/devices.py`; `_Evdev` there is the fallback | opened with `EVIOCGRAB` (exclusive); mouse not opened until booted |
| Administrator keyboard | `kos/admin.py` (`open_admin_devices`, `AdminPrompter`) | grabs the keyboards; refuses if another process holds one |
| `/dev/kvm`, `/dev/vhost-vsock` | `kos/cells.py` | kernel cells |
| Device tree (read-only sysfs, no `/dev` opens) | `kos/hardware.py` (`scan`) | `kos hardware scan` maps devices and connections into `<state>/permissions/hardware/`; password action `hardware.scan`, authorized before anything is read; never reads serials or MACs |

`kos doctor` shows which of these exist on the machine.

The kernel makes every device node root's alone. `kos-init` (`give_devices` in `kos/init.py`) gives the owner
`/dev/fb0`, `/dev/kvm` and `/dev/input/event*` at each login; a new kind of device needs a line in
`OWNER_DEVICES`. A mouse is recognised by what it can do, not by a `mouse0` handler, which the KOS kernel lacks.

## Rules that apply here

- Opening a device is gated by the password (device boot) or by the booted
  administrator keyboard lease. Do not add an unprompted open.
- Always release: devices are exclusive grabs. Close them in `finally`.
- No hardware path may be reachable from inside the sandbox. If you pass an fd
  or path into an app, you have broken the pipeline.
- Storage gives the OS finished bytes: cell charge, error correction and wear levelling stay inside the
  drive's firmware (`kos-rules` rule 9). Read files with `kos/fileread.py`; do not model cells.
- A WEAK lease (`KOS_DEV_ADMIN_WEAK=1`, dev only) means the keyboard is *not*
  exclusive and the prompt falls back to the TTY. Never treat that as the
  hardware-backed path in a test or a claim.

## The guard (`kos/guard.py`): `no-device-handles`

Every attestation also lists `/proc/PID/fd` and refuses an app holding anything under `/dev/` (bar
`null`, `zero`, `urandom`, `random`), `/sys/`, or a KVM handle: the "no hardware path inside the sandbox"
rule, checked rather than assumed. It applies even under `KOS_DEV_WEAK_SANDBOX`. It sees handles open at
the moment it looks (every 2 s), not ones opened and closed between looks.
- Reading sysfs attributes is not opening a device, but it still goes through the password when it
  records anything (`hardware.scan`). `kos/hardware.py` reads a fixed list of attributes, never
  follows a symlink and never opens anything under `/dev`; keep it that way. Do not add serials,
  MAC addresses or other unique ids to that list.

## Working without hardware

This container has **no** KVM, vhost-vsock, framebuffer or evdev. `tests/fakedev.py` stands in for the last two
(`tests/test_coredevices.py`). So:

- Use `HeadlessBackend` (display), `ScriptedDevices` / `EvdevTranslator`
  (input) and `ScriptedPrompter` (passwords). The admin tests use fakes.
- Do not claim a hardware path works because a fake passed. Say what ran and
  what did not: for example "the evdev translation is tested; opening a real
  `/dev/input` device was not exercised".
- `qemu_argv` is tested as a command line only; no VM is started.
