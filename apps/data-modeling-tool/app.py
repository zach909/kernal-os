import extras
from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Modeling Tool', kind='wb', scope='full', note='Entity DSL to SQL DDL, with checks for missing keys and dangling references.', name='data-modeling-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['model']})
    root = _wb(host, e)
    run(host, root)
