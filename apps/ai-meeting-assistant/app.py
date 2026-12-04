import extras
from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Meeting Assistant', kind='assistant', scope='partial', note='Offline: pulls action items, decisions and questions out of notes; transcript→SRT. It does not listen to meetings.', name='ai-meeting-assistant', network=True, graphical=False, owns=[], uses=[], args={'system': 'meeting', 'tools': ['meeting', 'summarize', 'srt']})
    root = _assistant(host, e)
    run(host, root)
