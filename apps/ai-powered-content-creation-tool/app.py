import extras
from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI-Powered Content Creation Tool', kind='assistant', scope='partial', note='Offline: outline→slides, writing checks. Drafting needs a connected model.', name='ai-powered-content-creation-tool', network=True, graphical=False, owns=[], uses=[], args={'system': 'content', 'docs': 'writing', 'tools': ['outline', 'writing', 'summarize']})
    root = _assistant(host, e)
    run(host, root)
