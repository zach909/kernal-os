from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Subscription Management Tool', kind='records', scope='full', note='', name='subscription-management-tool', network=False, graphical=False, owns=[], uses=[], args={'spec': 'subscriptions'})
    root = _records(host, e)
    run(host, root)
