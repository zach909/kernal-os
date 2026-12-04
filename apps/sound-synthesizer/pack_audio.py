from __future__ import annotations
import qnum
import base64
import io
import random
import struct
import wave
from dataclasses import dataclass
from ui import Confirm, Editor, ListNav, Menu, Message, Screen, TextView, wrap
MAXWAV = 290000
MAXFRAMES = (MAXWAV - 44) // 2
MAXTEXT = 20000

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
WAVES = ('sine', 'square', 'saw', 'triangle')
SYNTH_EXAMPLE = 'osc saw 220 0.6\nosc square 110 0.3\nnoise 0.05\nadsr 0.05 0.2 0.6 0.3\nlfo 5 0.3\ndur 1.5\nrate 8000\n'
SYNTH_HELP = 'osc sine|square|saw|triangle HZ [LEVEL]   an oscillator (up to 8; level 0-1, default 1)\nnoise LEVEL                               white noise (fixed seed, so repeatable)\nadsr A D S R                              attack s, decay s, sustain level 0-1, release s\nlfo RATE DEPTH                            tremolo: RATE Hz (0.1-50), DEPTH 0-1\ndur SECONDS                               0.05 to 10 (also limited by the file size cap)\nrate HZ                                   4000 to 22050 (default 8000); keep tones below half of it\n; comment\n\nThe mix is scaled so it never clips. Output: synth.wav in the vault. It cannot be played here.'

def parse_patch(text: str) -> dict:
    if len(text) > MAXTEXT:
        raise ValueError('patch too long')
    P = {'osc': [], 'noise': qnum.Q(0, 1), 'adsr': (qnum.Q(1, 100), qnum.Q(1, 10), qnum.Q(4, 5), qnum.Q(1, 10)), 'lfo': None, 'dur': qnum.Q(1, 1), 'rate': 8000}
    for n, line in enumerate(text.split('\n'), 1):
        line = ''.join((c for c in line.split(';')[0] if c.isprintable())).strip()
        if not line:
            continue
        p = line.lower().split()
        try:
            if p[0] == 'osc' and len(p) in (3, 4):
                if p[1] not in WAVES or len(P['osc']) >= 8:
                    raise ValueError('osc ' + '|'.join(WAVES) + ' HZ [LEVEL], at most 8')
                P['osc'].append((p[1], num(p[2], 1, 22050, 'hz'), num(p[3], 0, 1, 'level') if len(p) == 4 else qnum.Q(1, 1)))
            elif p[0] == 'noise' and len(p) == 2:
                P['noise'] = num(p[1], 0, 1, 'noise level')
            elif p[0] == 'adsr' and len(p) == 5:
                P['adsr'] = (num(p[1], 0, 10, 'attack'), num(p[2], 0, 10, 'decay'), num(p[3], 0, 1, 'sustain'), num(p[4], 0, 10, 'release'))
            elif p[0] == 'lfo' and len(p) == 3:
                P['lfo'] = (num(p[1], qnum.Q(1, 10), 50, 'lfo rate'), num(p[2], 0, 1, 'lfo depth'))
            elif p[0] == 'dur' and len(p) == 2:
                P['dur'] = num(p[1], qnum.Q(1, 20), 10, 'dur')
            elif p[0] == 'rate' and len(p) == 2:
                P['rate'] = int(num(p[1], 4000, 22050, 'rate'))
            else:
                raise ValueError(f"unknown or incomplete '{p[0]}'")
        except ValueError as e:
            raise ValueError(f'line {n}: {e}')
    if not P['osc'] and (not P['noise']):
        raise ValueError('add at least one osc or noise line')
    if any((f > qnum.qdiv(P['rate'], 2) for _w, f, _l in P['osc'])):
        raise ValueError('an oscillator is above half the sample rate')
    if round(P['dur'] * P['rate']) > MAXFRAMES:
        raise ValueError(f"too long for the file cap: at most {qnum.qdiv(MAXFRAMES, P['rate']):.1f} s at {P['rate']} Hz")
    return P

def _osc(kind: str, p: qnum.Q) -> qnum.Q:
    if kind == 'sine':
        return qnum.sin(2 * qnum.pi * p)
    if kind == 'square':
        return qnum.Q(1, 1) if p < qnum.Q(1, 2) else -qnum.Q(1, 1)
    if kind == 'saw':
        return 2 * p - 1
    return 4 * abs((p - qnum.Q(1, 4)) % 1 - qnum.Q(1, 2)) - 1

def envelope(t: qnum.Q, D: qnum.Q, a: qnum.Q, d: qnum.Q, s: qnum.Q, r: qnum.Q) -> qnum.Q:

    def gate(x):
        if a and x < a:
            return qnum.qdiv(x, a)
        if d and x < a + d:
            return 1 - qnum.qdiv((1 - s) * (x - a), d)
        return s if (a or d) or x >= 0 else qnum.Q(1, 1)
    hold = D - r
    if t < hold or not r:
        return gate(t)
    return gate(hold) * max(qnum.Q(0, 1), qnum.qdiv(D - t, r))

def synth(P: dict) -> Wav:
    rate, D = (P['rate'], P['dur'])
    n, rng = (round(D * rate), random.Random(1))
    a, d, s, r = P['adsr']
    norm = max(qnum.Q(1, 1), sum((l for _w, _f, l in P['osc'])) + P['noise'])
    out = []
    for i in range(n):
        t = qnum.qdiv(i, rate)
        v = sum((l * _osc(k, f * t % qnum.Q(1, 1)) for k, f, l in P['osc'])) + P['noise'] * rng.uniform(-1, 1)
        g = envelope(t, D, a, d, s, r)
        if P['lfo']:
            f, depth = P['lfo']
            g *= 1 - depth * (qnum.Q(1, 2) - qnum.Q(1, 2) * qnum.cos(2 * qnum.pi * f * t))
        out.append(clip(round(qnum.qdiv(qnum.Q(9, 10) * 32767 * g * v, norm))))
    return Wav(rate, 1, out)

def build_patch(text: str):
    w = synth(parse_patch(text))
    return ({'synth.wav.b64': wav_bytes(w)}, [f'{qnum.qdiv(w.frames, w.rate):.2f} s at {w.rate} Hz, 16-bit mono.', 'synth.wav in the vault'])

def workshop(host, title: str, key: str, example: str, help_text: str, build, ext: str, register=None) -> Screen:
    """Edit a text document, then turn it into audio files in the vault."""

    def text():
        return host.get(key) or example

    def edit():
        return ('push', Editor(title + ' - ' + key, text(), on_save=lambda t: host.put(key, t), hint='(Ctrl-S saves)'))

    def export():
        try:
            files, info = build(text())
            for name, data in files.items():
                save_b64(host, name, data)
        except ValueError as e:
            return ('push', Message('Cannot export', [str(e)]))
        if register:
            info = info + [register(files)]
        return ('push', Message('Exported', info + ['Stored as base64 text in the vault (' + ext + ').', 'This device cannot play sound; copy the files to a player.']))
    return Menu(title, [(f'Edit the {key}', edit), ('Export to the vault', export), ('Syntax help', lambda: ('push', TextView('Help', help_text.split('\n'))))], intro=['  Compose or design as text, export real audio files. No playback here.'])
