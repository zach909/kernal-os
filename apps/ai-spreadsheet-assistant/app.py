import extras
from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Spreadsheet Assistant', kind='assistant', scope='partial', note='Offline: describe a calculation, get the formula; column statistics and charts. Open-ended analysis needs a model.', name='ai-spreadsheet-assistant', network=True, graphical=False, owns=[], uses=[], args={'system': 'spreadsheet', 'sheets': True, 'tools': ['formula', 'analyze', 'chart', 'transform']})
    root = _assistant(host, e)
    run(host, root)
