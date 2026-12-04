import extras
from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Transcription Tool', kind='wb', scope='partial', note='Edits timestamped transcripts and converts to SRT/WebVTT. It does not transcribe audio.', name='transcription-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['srt']})
    root = _wb(host, e)
    run(host, root)
