---
name: kos-input
description: How clicks, pointer movement and keys reach a KOS app - the input layer between hardware devices and app commands, including booting the mouse and keyboard with the password. Use when changing or debugging mouse, keyboard, button clicks, evdev, device booting, Ctrl-C handling or the right-click App Library in kernal-os.
---

# KOS input (the button clicker layer)

**This does:** reads the mouse and keyboard itself and hands the app a
command (`key`, `pointer`, `button`, `scroll`), only after the owner booted
that device with the password.

**So the AI:** never passes a device or raw event into the sandbox, makes a
new input a validated command tied to a booted device, keeps Ctrl-Q and
right-click with the OS, and tests with scripted devices.

A click is never delivered to an app as a device. The OS reads the device and
sends the app a **command**: `key`, `pointer`, `button`, `scroll`.

```
mouse/keyboard --> devices.py (OS only) --> session.py route() --> app (as a command)
```

## Where things are

| Piece | File |
|---|---|
| Terminal and evdev devices, key translation | `kos/devices.py` |
| Opening and reading the real devices in assembly, used when `kos-core` is built | `store/core/native/devices.s`, `kos/coreinput.py` |
| The same key and mouse translation in assembly | `store/core/native/input.s` |
| Taking a terminal, reading it, giving it back; the key parser | `kos/term.py`, in assembly `store/core/native/tty.s` (`tests/test_coretty.py`) |
| Routing, booting, overlay, Ctrl-Q, copy and paste | `kos/session.py` |
| Command shapes the app receives | `kos/protocol.py` |

`EvdevTranslator` in `devices.py` and `KeyParser` in `term.py` are the fallback. The two versions must give the same events (`tests/test_coreinput.py`): change
both, and run `python3 store/core/native/mklayouts.py` after changing a layout or a key name.

## Booting a device

- Order is mouse, then keyboard (`BOOT_ORDER`), each needing the password,
  each asked in the trusted overlay: "Boot mouse for APP?".
- **Mouse:** until booted, the OS does not open it at all. After booting it is
  opened with `EVIOCGRAB`, so KOS is its exclusive reader; nothing else on the
  system can read it.
- **Keyboard:** the OS has to read it anyway (that is how you type the
  password). "Booting" it means *starting to forward keys to the app*. Until
  then keystrokes reach only the OS prompt.
- **Ctrl-Q is reserved by the OS in every mode** (the `interrupt` event). An app can never trap you.
- **Ctrl-C never stops anything** (zach, 2026-12-23). `Session._copy` copies from the page the app last drew
  (`kos/clip.py`), then sends the key `ctrl-c`, which an app may answer with `App.copy(text)`. Ctrl-V sends `paste`;
  the SDK types it into the field on the page, which it knows by the cursor (`▌`, or `_` after the text). Draw one of
  those in a new text field, or paste will not work there.
- **Windows key** (evdev KEY_LEFTMETA/KEY_RIGHTMETA) pressed and released alone becomes a `search` event:
  `Session.route` switches to `search_to` (the search popup) once the keyboard is booted and never forwards it.
  With another key it is the `super` of a chord. A terminal cannot send it, so it only works on the real keyboard.
- **Chords** (`kos/shortcuts.py`): with alt or super held (or ctrl and shift), a key is sent as one name, modifiers
  in the order ctrl, alt, shift, super: `ctrl-shift-escape`, `alt-tab`, `shift-super-s`. Ctrl-Q stays the interrupt. `Session(shortcuts=...)` maps a chord to a desktop move (given by the desktop, never an app); a
  mapped chord never reaches the app, an unmapped one does as a `key`.
- **Right mouse** is consumed by `Session.route` when `right_click_to` is set
  (the App Library). It is never forwarded to the app.
- While a trusted prompt is up, the app gets nothing.

## Rules that apply here

- An app never opens `/dev/input` or any device. Do not add a path that passes
  a device fd, or raw events, into the sandbox.
- New input = new command shape: validate it, document it in `protocol.py`,
  and decide which booted device it needs.
- Booting a device is an `Authority.authorize` action (`device.mouse`,
  `device.keyboard`). Carrying booted devices over (desktop `preboot`) must
  stay OS-driven, never app-driven.
- Encryption: the input channel is plain JSON today (see `kos-rules`).

## The guard (`kos/guard.py`)

`event-shape`: `Session.route` first passes every device event through `Guard.input_event`. Only a
well-formed key (one printable character or a plain name such as `up`, `f5`, `ctrl-x`), button (left,
middle, right, with `pressed` a bool) or scroll goes on, rebuilt from known fields, coordinates clamped
to the surface. A bad one is dropped and audited (the first five of a kind), the app lives. Pointer
moves and scrolls beyond 2,000 a second are dropped; a click is never dropped (a lost release leaves a
button stuck). Ctrl-Q is never judged. A layer with `has_pointer = False` (text) drops every pointer
event and is never offered the mouse to boot. There is no key-rate limit.

## Testing without hardware

`ScriptedDevices` feeds scripted events; `EvdevTranslator` can be tested with
`INPUT_EVENT` structs (see `TestDisplayAndInput`, `TestDesktopSessions`). This
container has no `/dev/input`.
