from kos.sdk import App
from ui import AppHost, run
from pack_audio import SCORE_EXAMPLE, SCORE_HELP, build_score, register_song, workshop

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Music Studio', kind='pack', scope='partial', note='Writes a text score and exports a real WAV (sine mix) and a type 1 MIDI file. Monophonic tracks, no chords or dynamics. Cannot play or record sound: KOS has no audio device.', name='music-studio', network=False, graphical=False, owns=[], uses=['music'], services=[], system=False, args={})
    root = (lambda h, e: workshop(h, 'Music Studio', 'score', SCORE_EXAMPLE, SCORE_HELP, build_score, 'song.wav.b64, song.mid.b64', register_song(h)))(host, e)
    run(host, root)
