from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Visualization Tool', kind='wb', scope='partial', note='Text charts (bars, histograms, sparklines). No graphical chart types.', name='data-visualization-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['chart', 'analyze']})
    root = _wb(host, e)
    run(host, root)
