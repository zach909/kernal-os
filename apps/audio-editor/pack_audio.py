from __future__ import annotations
import qnum
import base64
import binascii
import io
import re
import struct
import wave
from dataclasses import dataclass
from ui import ListNav, Message, Prompt, Screen, wrap
MAXWAV = 290000
MAXFRAMES = (MAXWAV - 44) // 2

@dataclass
class Wav:
    rate: int
    ch: int
    data: list

    @property
    def frames(self):
        return len(self.data) // self.ch

def clip(v) -> int:
    return -32768 if v < -32768 else 32767 if v > 32767 else int(v)

def wav_bytes(w: Wav) -> bytes:
    if len(w.data) * 2 + 44 > MAXWAV:
        raise ValueError(f'too long: a WAV here holds at most {MAXFRAMES // w.ch} frames at {w.ch} channel(s)')
    buf = io.BytesIO()
    with wave.open(buf, 'wb') as f:
        f.setnchannels(w.ch)
        f.setsampwidth(2)
        f.setframerate(w.rate)
        f.writeframes(struct.pack(f'<{len(w.data)}h', *w.data))
    return buf.getvalue()

def read_wav(b: bytes) -> Wav:
    """16-bit PCM mono/stereo only; anything else (or anything huge) is refused."""
    if len(b) > MAXWAV:
        raise ValueError('file too large for this app')
    if b[:4] != b'RIFF' or b[8:12] != b'WAVE':
        raise ValueError('not a WAV file')
    try:
        with wave.open(io.BytesIO(b)) as f:
            ch, sw, rate = (f.getnchannels(), f.getsampwidth(), f.getframerate())
            if sw != 2 or ch not in (1, 2) or (not 1000 <= rate <= 96000):
                raise ValueError('only 16-bit PCM mono or stereo WAV (1-96 kHz) is supported')
            raw = f.readframes(min(f.getnframes(), MAXFRAMES))
    except (wave.Error, EOFError, struct.error) as e:
        raise ValueError(f'not a valid WAV file: {e}')
    n = len(raw) // (2 * ch) * ch
    if not n:
        raise ValueError('WAV has no audio')
    return Wav(rate, ch, list(struct.unpack(f'<{n}h', raw[:n * 2])))

def load_b64(host, key: str) -> bytes:
    v = host.get(key)
    if v is None:
        raise ValueError(f"no vault key '{key}'")
    try:
        return base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"'{key}' is not base64 data")

def save_b64(host, key: str, data: bytes) -> None:
    if not host.put(key, base64.b64encode(data).decode()):
        raise ValueError(getattr(host, 'error', '') or f"could not save '{key}'")

def num(tok, lo, hi, what):
    try:
        v = qnum.Q(tok)
    except (TypeError, ValueError):
        raise ValueError(f"{what}: '{tok}' is not a number")
    if not qnum.isfinite(v) or not lo <= v <= hi:
        raise ValueError(f'{what}: must be {lo:g} to {hi:g}')
    return v

def apply_cmd(w: Wav, line: str, load) -> Wav:
    p = line.lower().split()
    if not p:
        raise ValueError('type a command, ? for the list')
    op, a = (p[0], p[1:])
    ch, rate, N = (w.ch, w.rate, w.frames)
    if op == 'trim' and len(a) in (1, 2):
        s = round(num(a[0], 0, qnum.Q(1000000, 1), 'start') * rate)
        e = round(num(a[1], 0, qnum.Q(1000000, 1), 'end') * rate) if len(a) == 2 else N
        if not 0 <= s < e <= N:
            raise ValueError(f'trim range must be inside 0 - {qnum.qdiv(N, rate):.3f} s')
        return Wav(rate, ch, w.data[s * ch:e * ch])
    if op == 'gain' and len(a) == 1:
        k = qnum.power(10, qnum.qdiv(num(a[0], -60, 60, 'dB'), 20))
        return Wav(rate, ch, [clip(round(v * k)) for v in w.data])
    if op in ('fadein', 'fadeout') and len(a) == 1:
        n = min(N, round(num(a[0], 0, qnum.Q(1000000, 1), 'seconds') * rate))
        d = list(w.data)
        for f in range(n):
            fr, k = (f, qnum.qdiv(f, n)) if op == 'fadein' else (N - n + f, qnum.qdiv(n - 1 - f, n))
            for c in range(ch):
                d[fr * ch + c] = clip(round(d[fr * ch + c] * k))
        return Wav(rate, ch, d)
    if op == 'normalize' and (not a):
        peak = max((abs(v) for v in w.data))
        return w if not peak else Wav(rate, ch, [clip(round(qnum.qdiv(v * 32767, peak))) for v in w.data])
    if op == 'reverse' and (not a):
        fr = [w.data[i * ch:(i + 1) * ch] for i in range(N)]
        return Wav(rate, ch, [v for f in reversed(fr) for v in f])
    if op == 'mono' and (not a):
        if ch == 1:
            raise ValueError('already mono')
        return Wav(rate, 1, [(w.data[i] + w.data[i + 1]) // 2 for i in range(0, len(w.data), 2)])
    if op == 'concat' and len(a) == 1:
        o = load(line.split(None, 1)[1].strip())
        if (o.rate, o.ch) != (rate, ch):
            raise ValueError(f'format differs: need {rate} Hz / {ch} ch, got {o.rate} Hz / {o.ch} ch')
        if len(w.data) + len(o.data) > MAXFRAMES:
            raise ValueError('result would be too large')
        return Wav(rate, ch, w.data + o.data)
    raise ValueError('commands: trim S [E] | gain DB | fadein S | fadeout S | normalize | reverse | mono | concat KEY')

class AudioEditor(Screen):
    title = 'Audio Editor'

    def __init__(self, host):
        self.host, self.w, self.name, self.prev, self.msg = (host, None, '', [], '')
        self.nav = ListNav(0)
        self.help = 'Enter pick/command  u undo  w save  o open by name  Esc back'

    def files(self):
        return [k for k in self.host.keys() if k.endswith('.wav.b64')]

    def _load(self, key):
        return read_wav(load_b64(self.host, key))

    def render(self, w, h):
        if self.w is None:
            fs = self.files()
            self.nav.resize(len(fs))
            out = ['', '  WAV files in the vault (16-bit PCM, mono or stereo):']
            out += [('  > ' if i == self.nav.sel else '    ') + k for i, k in enumerate(fs[:h - 6])]
            if not fs:
                out += ['    (none: export from Music Studio or Sound Synthesizer, or put a name.wav.b64 key in the vault)']
            return out + ['', '  ' + self.msg]
        d, step = (self.w.data, max(1, len(self.w.data) // 60))
        env = ''.join((' .:-=+*#%@'[min(9, max((abs(v) for v in d[i:i + step])) * 10 // 32768)] for i in range(0, len(d), step)))[:70]
        peak = max((abs(v) for v in d))
        return ['', f'  {self.name}', f"  {self.w.rate} Hz  {('stereo' if self.w.ch == 2 else 'mono')}  {self.w.frames} frames  {qnum.qdiv(self.w.frames, self.w.rate):.3f} s  peak {peak}/32768", '', '  [' + env + ']', '', '  Enter: trim S [E] | gain DB | fadein S | fadeout S | normalize | reverse | mono | concat KEY', '  Cannot play: this device has no audio output.', '', '  ' + self.msg]

    def key(self, k):
        self.msg = ''
        if self.w is None:
            if self.nav.key(k):
                return
            if k == 'enter' and self.files():
                self._open(self.files()[self.nav.sel])
            elif k == 'o':
                return ('push', Prompt('Open', 'Vault key of a WAV (name.wav.b64):', '', self._open))
            elif k == 'escape':
                return ('quit',)
            return
        if k == 'enter':
            return ('push', Prompt('Edit', 'command:', '', self._cmd))
        if k == 'u' and self.prev:
            self.w = self.prev.pop()
            self.msg = 'undone'
        elif k == 'w':
            return ('push', Prompt('Save', 'Save as vault key:', 'edited.wav.b64', self._save))
        elif k == 'o':
            return ('push', Prompt('Open', 'Vault key of a WAV (name.wav.b64):', '', self._open))
        elif k == 'escape':
            self.w = None

    def _open(self, key):
        key = key.strip()
        for cand in (key, key + '.wav.b64'):
            if self.host.get(cand) is not None:
                key = cand
                break
        try:
            self.w, self.name, self.prev = (self._load(key), key, [])
        except ValueError as e:
            self.msg = str(e)

    def _cmd(self, line):
        try:
            new = apply_cmd(self.w, line, self._load)
        except ValueError as e:
            self.msg = str(e)
            return
        self.prev.append(self.w)
        del self.prev[:-10]
        self.w, self.msg = (new, 'done: ' + line.strip()[:40])

    def _save(self, name):
        name = re.sub('[^A-Za-z0-9._-]', '-', name.strip())[:60] or 'edited'
        if not name.endswith('.wav.b64'):
            name += '.wav.b64'
        try:
            save_b64(self.host, name, wav_bytes(self.w))
            self.name = name
            self.msg = 'saved ' + name
        except ValueError as e:
            self.msg = str(e)
