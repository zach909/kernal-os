from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI-Powered Data Analysis Tool', kind='assistant', scope='partial', note='Statistics, outliers, correlations, charts offline; model Q&A about the data when connected.', name='ai-powered-data-analysis-tool', network=True, graphical=False, owns=[], uses=[], args={'system': 'data', 'tools': ['analyze', 'chart', 'transform', 'import']})
    root = _assistant(host, e)
    run(host, root)
