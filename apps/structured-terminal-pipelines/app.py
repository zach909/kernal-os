from kos.sdk import App
from ui import AppHost, run
from pack_org import make_pipelines

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Structured Terminal Pipelines', kind='pack', scope='partial', note='Tables of records and pipelines of stages joined by | (from, where, sort, select, head, count, sum, group) that pass rows, not text. Works on tables you type in; it cannot pipe OS commands, which still print text.', name='structured-terminal-pipelines', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_pipelines(host, e)
    run(host, root)
