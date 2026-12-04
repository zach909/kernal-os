from kos.sdk import App
from ui import AppHost, run
from catalog import QuizApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Educational Assessment Tool', kind='quiz', scope='full', note='Multiple-choice (single/multi-answer), scored, with per-question statistics.', name='educational-assessment-tool', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: QuizApp(h, e.title, 'quiz'))(host, e)
    run(host, root)
