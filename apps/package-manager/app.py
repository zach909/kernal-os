from kos.sdk import App
from ui import AppHost, run
from pack_devvc import _pm_app

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Package Manager', kind='pack', scope='partial', note='Semver, ranges and a resolver over an index you paste. Cannot download or install anything (no network); one version per package.', name='package-manager', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: _pm_app(host, e))(host, e)
    run(host, root)
