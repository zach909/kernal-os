"""TUI mode: the "non-graphical but kind of graphical" page.

The app sends ``screen`` commands (a title, some lines, a status). The OS lays
them out full-screen with its own title bar and status bar. The status bar
always shows which devices the app has been given, and it is drawn by the OS,
so an app cannot pretend it has no keyboard access. The bytes are made in kos/termtext.py.
"""

from __future__ import annotations

from typing import Optional

from . import termtext
from .display import Modal, modal_lines


class TUISurface:
    def __init__(self, out_fd: int, cols: int, rows: int, app_name: str):
        self.fd = out_fd
        self.cols, self.rows = cols, rows
        self.app = app_name
        self.writer = termtext.terminal(cols, rows)
        self.title = ""
        self.lines: list[str] = []
        self.app_status = ""
        self.status = ""
        self.modal: Optional[Modal] = None
        self.has_content = False
        self.pointer = None

    def hello_size(self) -> tuple[int, int]:
        return self.cols, self.rows - 2

    def present(self, msg: dict) -> None:
        self.title, self.lines, self.app_status = msg["title"], msg["lines"], msg["status"]
        self.has_content = True

    def set_pointer(self, x: int, y: int) -> None:
        self.pointer = (x, y)

    def set_modal(self, modal: Optional[Modal]) -> None:
        self.modal = modal

    def set_status(self, text: str) -> None:
        self.status = text

    def to_app_coords(self, x: int, y: int) -> tuple[int, int]:
        return x, y - 1  # row 0 is the OS title bar

    def render(self) -> None:
        termtext.write_all(self.fd, self.writer.page(self.app, self.title, self.status, self.app_status, self.lines,
                                                     modal_lines(self.modal) if self.modal else []))

    def close(self) -> None:
        self.writer.close()
