from kos.sdk import App
from ui import AppHost, run
from catalog import QuizApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Survey Builder', kind='survey', scope='full', note='', name='survey-builder', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: QuizApp(h, e.title, 'survey'))(host, e)
    run(host, root)
