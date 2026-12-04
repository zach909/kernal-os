from kos.sdk import App
from ui import AppHost, run
from pack_audio import AudioEditor

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Audio Editor', kind='pack', scope='partial', note='Edits 16-bit PCM WAV files already in the vault: trim, gain, fades, normalize, reverse, mono, concat. Whole-file commands only, size capped (about 18 s at 8 kHz); cannot play audio (no audio device).', name='audio-editor', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda h, e: AudioEditor(h))(host, e)
    run(host, root)
