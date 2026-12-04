from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Plugin Manager', kind='records', scope='partial', note='A plugin register: versions, permissions, enabled state. It does not install plugins.', name='plugin-manager', network=False, graphical=False, owns=[], uses=[], args={'spec': 'plugins'})
    root = _records(host, e)
    run(host, root)
