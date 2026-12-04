from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Organization Administration Console', kind='hub', scope='partial', note='Accounts, groups and access policy in one console (registers and decisions; no directory enforcement).', name='org-admin-console', network=False, graphical=False, owns=[], uses=[], args={'parts': [('User accounts', 'records', 'accounts'), ('Groups', 'records', 'groups'), ('Access policy', 'rbac', None)]})
    root = _hub(host, e)
    run(host, root)
