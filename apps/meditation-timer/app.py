from kos.sdk import App
from ui import AppHost, run
from pack_health import make_meditation

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Meditation Timer', kind='pack', scope='partial', note='Text breathing guide (box, 4-7-8, coherent), stepped by key or by the wall clock when a key is pressed, with a session log and streak. No audio or chimes, and it cannot run or alert in the background. Not medical advice.', name='meditation-timer', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_meditation(host, e)
    run(host, root)
