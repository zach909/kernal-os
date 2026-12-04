from __future__ import annotations
import qnum
from ui import Message, Screen, Store
KB_ROWS = ['1234567890', 'qwertyuiop', 'asdfghjkl;', 'zxcvbnm,./']

class KeyboardScreen(Screen):
    title = 'Virtual Keyboard'
    help = 'arrows move   Enter press key   Tab shift   Esc back'

    def __init__(self, host):
        self.st = Store(host)
        t = self.st.load('buffer', '')
        self.text, self.r, self.c, self.shift = (t[:2000] if isinstance(t, str) else '', 1, 0, False)
        self.keys = [('SPACE', ' '), ('DEL', None), ('NEWLINE', '\n'), ('CLEAR', '')]

    def render(self, w, h):
        out = ['', '  This composes text here. It cannot type into other apps: an app may not send keys elsewhere.', '']
        for ri, row in enumerate(KB_ROWS):
            line = ''
            for ci, ch in enumerate(row):
                s = ch.upper() if self.shift else ch
                line += f'[{s}]' if (ri, ci) == (self.r, self.c) else f' {s} '
            out.append('   ' + line)
        line = ''
        for ci, (n, _) in enumerate(self.keys):
            line += f'[{n}]' if (4, ci) == (self.r, self.c) else f' {n} '
        out += ['   ' + line, '', '  text:'] + ['    ' + l for l in self.text.split('\n')[-6:]]
        return out

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'up':
            self.r = max(0, self.r - 1)
        elif k == 'down':
            self.r = min(4, self.r + 1)
        elif k == 'left':
            self.c -= 1
        elif k == 'right':
            self.c += 1
        elif k == 'tab':
            self.shift = not self.shift
        self.c = max(0, min(self.c, (len(self.keys) if self.r == 4 else 10) - 1))
        if k == 'enter':
            if self.r == 4:
                n, v = self.keys[self.c]
                if n == 'DEL':
                    self.text = self.text[:-1]
                elif n == 'CLEAR':
                    self.text = ''
                else:
                    self.text += v
            else:
                ch = KB_ROWS[self.r][self.c]
                self.text += ch.upper() if self.shift else ch
            self.text = self.text[:2000]
            self.st.save('buffer', self.text)
