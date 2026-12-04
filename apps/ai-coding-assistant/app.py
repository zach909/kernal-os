import extras
from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Coding Assistant', kind='assistant', scope='partial', note='Offline: syntax check, complexity, unused imports, TODOs. Code generation/explanation needs a connected model. It does not run code.', name='ai-coding-assistant', network=True, graphical=False, owns=[], uses=[], args={'system': 'coding', 'tools': ['code']})
    root = _assistant(host, e)
    run(host, root)
