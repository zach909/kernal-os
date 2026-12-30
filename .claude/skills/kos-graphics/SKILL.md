---
name: kos-graphics
description: How KOS draws - the graphics layer between an app's draw commands and the screen. Use when changing or debugging screen output, frames, the trusted password overlay, the text/graphical/cmd surfaces, fonts, or the framebuffer/terminal/headless backends in kernal-os.
---

# KOS graphics

**This does:** turns an app's draw commands into pixels, and draws the
password overlay and pointer on top where the app can't touch them.

**So the AI:** validates every new draw op and bounds it, never lets app
pixels land after the overlay, and tests with the headless backend because
this container has no screen.

An app never draws. It sends `screen` (text page) or `frame` (shapes) commands;
the OS rasterizes them into a framebuffer **it owns**, then draws the things
only the OS may draw on top: the mouse pointer and the trusted password overlay.

```
app --screen/frame--> protocol.py (validated) --> surface --> backend --> screen
                                                   ^ OS draws pointer + overlay last
```

## Where things are

| Piece | File |
|---|---|
| Framebuffer, overlay (`Modal`), backends | `kos/display.py` |
| Pointer mark, arrow, colour, speed bend (the bend stops above the status line; neither is drawn while a password box is up) | `kos/pointer.py` |
| The same drawing in assembly, used when `kos-core` is built | `store/core/native/draw.s`, `pointer.s`, `font.s`, `kos/coredraw.py` |
| Graphical apps drawn with characters (`run chars NAME`); in assembly in `store/core/native/chars.s`: change both | `kos/textdraw.py` |
| How a window looks: title bar with the round buttons (`Canvas.window`; red ends `App.events`), round boxes, colours. Use it in every app that draws | `kos/look.py` |
| Text page surface (`run NAME`) | `kos/tui.py` |
| The bytes for a terminal: text page, picture in half blocks, password box | `kos/termtext.py` |
| The same bytes from assembly, used when `kos-core` is built: change both (`tests/test_coreterm.py`) | `store/core/native/terminal.s`, `kos/coreterm.py` |
| Raw command stream, no drawing (`run cmd NAME`) | `kos/cmdsurface.py` |
| Built-in bitmap font | `kos/font.py` |
| What an app may send | `kos/protocol.py` |

The two versions must give the same pixels (`tests/test_coredraw.py`): change the drawing, the font, the status
line, the pointer, the bend or the password box in both. `Scene` in `display.py` is the fallback; `Painter` in `coredraw.py` asks `kos-core draw`.
On a real screen (`kos-core screen`, `Screen` in `coredraw.py`) that helper opens `/dev/fb0` itself; Python never has the picture.

Backends: `FbdevBackend` (real `/dev/fb0`), `TerminalBackend` (truecolor
terminal, two pixels per cell), `HeadlessBackend` (memory; tests).

## What an app may send

`frame` ops only: `clear`, `rect`, `line`, `text`, each with a `#rrggbb` color.
Limits live in `protocol.py` (`MAX_OPS`, `MAX_COORD`, `MAX_LINES`,
`MAX_LINE_CHARS`). Text is stripped of control characters so an app cannot
inject terminal escape sequences. `cmd` mode refuses `screen`/`frame` entirely.

## GPUI-style drawing (`kos/ui.py`, app side)

Apps describe a tree (`div().flex_col().p(8).bg(..).rounded(4).child(text(..))`), `Canvas.paint(root, w, h)`
measures, lays out (whole-number flexbox: `//`, remainder to the last item) and paints it into the same
`clear/rect/line/text` ops, then `frame.hit(x, y)` names the element id under a click. It adds **no wire op**:
`protocol.py` still validates every op, the frame budget and overlay are unchanged. Over budget drops rounded
corners first, then raises. Tests: `tests/test_ui.py`.

Everything on screen is one of three leaves: a box (`div`), a run of text (`text`) or a picture
(`img(pixels).scale(n).contain().budget(n)`). A picture is cut into boxes by `kos.vectorize.from_grid` at paint
time, clipped to its box and the parent's `overflow_hidden`, and gets at most `budget` ops (default 1000) and
never more than the frame has left: a busy picture degrades (fewer colours, then blockier), it never overflows.
There is still no image op on the wire.

## Rules that apply here

- **The password overlay is the OS's.** It is drawn last, the app receives no
  input while it is up, and the app cannot draw over it. Never add a path that
  lets app pixels land after the overlay, or that lets an app read the overlay.
- Any new draw op needs schema validation in `validate_app_message`, a size
  bound, and a hostile-input test (wrong types, huge values, control chars).
- Never trust an app-supplied string on screen; run it through `clean_text`.
- Encryption: the frame channel is plain JSON today (see `kos-rules`).

## The guard (`kos/guard.py`)

`frame-budget`: more than 1,000,000 draw ops in a second (200 full frames) ends the app. It is checked
in `Session.handle_app` after the frame is validated. A budget is a guess, not a measurement. The text
layer (`kos-text`) sits just under this one: `text` mode never receives `frame`.

## Testing without hardware

Use `HeadlessBackend` and `GraphicalSurface` (see `TestDisplayAndInput` in
`tests/test_kos.py`). This container has no `/dev/fb0`.
