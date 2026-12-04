from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Meeting Summarization Tool', kind='wb', scope='partial', note='Extractive summary plus action items/decisions/questions found by pattern.', name='meeting-summarization-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['meeting', 'summarize']})
    root = _wb(host, e)
    run(host, root)
