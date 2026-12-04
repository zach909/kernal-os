from kos.sdk import App
from ui import AppHost, run
from pack_audio import SYNTH_EXAMPLE, SYNTH_HELP, build_patch, workshop

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Sound Synthesizer', kind='pack', scope='partial', note='Oscillators, noise, ADSR and tremolo mixed to a short mono WAV (max 10 s, 4-22 kHz, size capped). No filters or keyboard, and it cannot play the result: KOS has no audio device.', name='sound-synthesizer', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda h, e: workshop(h, 'Sound Synthesizer', 'patch', SYNTH_EXAMPLE, SYNTH_HELP, build_patch, 'synth.wav.b64'))(host, e)
    run(host, root)
