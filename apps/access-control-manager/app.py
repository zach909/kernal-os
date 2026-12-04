from kos.sdk import App
from ui import AppHost, run
from catalog import RbacApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Access Control Manager', kind='rbac', scope='partial', note="Roles, inheritance, deny-overrides; answers 'can X do Y' with the reason. It decides, it does not enforce.", name='access-control-manager', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: RbacApp(h, e.title))(host, e)
    run(host, root)
