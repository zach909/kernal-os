from __future__ import annotations
import qnum
import base64
import io
import re
import struct
import time
import wave
from dataclasses import dataclass
from packkit import shared_add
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
TPQ = 480
DURS = {'w': 4 * TPQ, 'h': 2 * TPQ, 'q': TPQ, 'e': TPQ // 2, 's': TPQ // 4, 't': TPQ // 8}
SEMI = {'C': 0, 'D': 2, 'E': 4, 'F': 5, 'G': 7, 'A': 9, 'B': 11}
_NOTE = re.compile('^([A-Ga-g])([#b]?)(-?\\d)$')
SCORE_RATE = 8000
SCORE_HELP = 'tempo 120            beats (quarter notes) per minute, 20-300\ntrack Lead           start a new track (up to 8); lines before it are track 1\nprogram 24           MIDI instrument 0-127 for this track (MIDI file only)\nC4 q E4 q G4 h       note then length, in pairs: w whole h half q quarter e eighth\n                     s sixteenth t thirty-second; add . to dot it (q.)\nBb3 e  F#5 s         flat b, sharp #, octave -1..9 (C4 = middle C, MIDI 60)\nR q                  a rest\n; comment\n\nEach track plays one note at a time; tracks play together. The WAV is a plain sine\nmix at 8 kHz; the MIDI file is type 1 (one tempo track + one track per part).\nNothing can be played here: export, then use a player on another machine.'
SCORE_EXAMPLE = 'tempo 120\ntrack Melody\nC4 q E4 q G4 q C5 h\ntrack Bass\nC3 h G2 h\n'

@dataclass
class Score:
    tempo: int
    tracks: list

    @property
    def ticks(self):
        return max([e[0] + e[1] for t in self.tracks for e in t['ev']] or [0])

def parse_score(text: str) -> Score:
    if len(text) > MAXTEXT:
        raise ValueError('score too long')
    tempo, tracks, cur, count = (120, [], None, 0)

    def new(name):
        if len(tracks) >= 8:
            raise ValueError('at most 8 tracks')
        t = {'name': name[:40] or f'Track {len(tracks) + 1}', 'program': None, 'ev': [], 'at': 0}
        tracks.append(t)
        return t
    for n, line in enumerate(text.split('\n'), 1):
        line = ''.join((c for c in line.split(';')[0] if c.isprintable())).strip()
        if not line:
            continue
        p = line.split()
        try:
            if p[0].lower() == 'tempo' and len(p) == 2:
                tempo = int(num(p[1], 20, 300, 'tempo'))
            elif p[0].lower() == 'track':
                cur = new(' '.join(p[1:]))
            elif p[0].lower() == 'program' and len(p) == 2:
                cur = cur or new('')
                cur['program'] = int(num(p[1], 0, 127, 'program'))
            else:
                if len(p) % 2:
                    raise ValueError('notes come in pairs: NOTE LENGTH')
                cur = cur or new('')
                for a, b in zip(p[::2], p[1::2]):
                    d = DURS.get(b[:1].lower())
                    if d is None or b[1:] not in ('', '.'):
                        raise ValueError(f"bad length '{b}'")
                    if b.endswith('.'):
                        d = d * 3 // 2
                    if a.lower() == 'r':
                        pitch = None
                    else:
                        m = _NOTE.match(a)
                        if not m:
                            raise ValueError(f"bad note '{a}'")
                        pitch = 12 * (int(m[3]) + 1) + SEMI[m[1].upper()] + {'#': 1, 'b': -1, '': 0}[m[2]]
                        if not 0 <= pitch <= 127:
                            raise ValueError(f"note '{a}' out of range")
                    count += 1
                    if count > 2000:
                        raise ValueError('at most 2000 notes')
                    cur['ev'].append((cur['at'], d, pitch))
                    cur['at'] += d
        except ValueError as e:
            raise ValueError(f'line {n}: {e}')
    if not any((e[2] is not None for t in tracks for e in t['ev'])):
        raise ValueError('the score has no notes')
    return Score(tempo, tracks)

def vlq(n: int) -> bytes:
    out = [n & 127]
    n >>= 7
    while n:
        out.append(n & 127 | 128)
        n >>= 7
    return bytes(reversed(out))

def midi_bytes(sc: Score) -> bytes:

    def chunk(tag, body):
        return tag + struct.pack('>I', len(body)) + body
    tempo = chunk(b'MTrk', vlq(0) + b'\xffQ\x03' + (60000000 // sc.tempo).to_bytes(3, 'big') + vlq(0) + b'\xffX\x04\x04\x02\x18\x08' + vlq(0) + b'\xff/\x00')
    parts = [tempo]
    chans = [c for c in range(16) if c != 9]
    for i, t in enumerate(sc.tracks):
        ch, name = (chans[i % 15], t['name'].encode('utf-8')[:60])
        evs = [(0, 0, b'\xff\x03' + vlq(len(name)) + name)]
        if t['program'] is not None:
            evs.append((0, 1, bytes([192 | ch, t['program']])))
        for s, d, p in t['ev']:
            if p is not None:
                evs.append((s, 3, bytes([144 | ch, p, 80])))
                evs.append((s + d, 2, bytes([128 | ch, p, 0])))
        evs.sort(key=lambda e: (e[0], e[1]))
        body, last = (b'', 0)
        for tick, _o, data in evs:
            body += vlq(tick - last) + data
            last = tick
        parts.append(chunk(b'MTrk', body + vlq(0) + b'\xff/\x00'))
    return chunk(b'MThd', struct.pack('>HHH', 1, len(parts), TPQ)) + b''.join(parts)

def render_score(sc: Score, rate: int=SCORE_RATE) -> Wav:

    def frame(tick):
        return round(qnum.qdiv(qnum.qdiv(tick * 60, sc.tempo), TPQ) * rate)
    n = frame(sc.ticks)
    if n > MAXFRAMES:
        raise ValueError(f'too long for a WAV here: {qnum.qdiv(n, rate):.1f} s, the limit is {qnum.qdiv(MAXFRAMES, rate):.1f} s')
    mix, amp = ([qnum.Q(0, 1)] * n, qnum.qdiv(qnum.Q(9, 10), len(sc.tracks)))
    for t in sc.tracks:
        for s, d, p in t['ev']:
            if p is None:
                continue
            a, b = (frame(s), frame(s + d))
            w, edge = (qnum.qdiv(2 * qnum.pi * 440 * qnum.power(2, qnum.qdiv(p - 69, 12)), rate), max(1, min(40, (b - a) // 4)))
            for i in range(b - a):
                mix[a + i] += amp * min(qnum.Q(1, 1), qnum.qdiv(i, edge), qnum.qdiv(b - a - i, edge)) * qnum.sin(w * i)
    return Wav(rate, 1, [clip(round(v * 32767)) for v in mix])

def build_score(text: str):
    sc = parse_score(text)
    w = render_score(sc)
    return ({'song.wav.b64': wav_bytes(w), 'song.mid.b64': midi_bytes(sc)}, [f'{len(sc.tracks)} track(s), tempo {sc.tempo}, {qnum.qdiv(w.frames, w.rate):.2f} s.', 'song.wav (8 kHz mono sine mix) and song.mid (type 1)'])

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

def register_song(host):
    """Add the exported composition to the Music Library's shared 'music' folder (needs a write grant)."""

    def reg(files):
        w = read_wav(files['song.wav.b64'])
        ok = shared_add(host, 'music', {'title': 'Studio song ' + time.strftime('%Y-%m-%d %H:%M'), 'artist': 'Music Studio', 'album': '', 'seconds': str(round(qnum.qdiv(w.frames, w.rate))), 'file': 'song.wav.b64'})
        return 'Registered in the Music Library.' if ok else "Not registered in the Music Library: no write access to the shared 'music' folder (grant it with kos grant)."
    return reg
