from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Text Summarization Tool', kind='wb', scope='partial', note='Extractive: selects the key sentences; it does not paraphrase.', name='text-summarization-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['summarize']})
    root = _wb(host, e)
    run(host, root)
