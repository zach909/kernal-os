from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Application Integration Platform', kind='hub', scope='partial', note='Request builder plus flows. No hosted connectors or scheduler.', name='application-integration-platform', network=True, graphical=False, owns=[], uses=[], args={'parts': [('API requests', 'api', None), ('Flows', 'flow', None), ('Integration register', 'records', 'integrations')]})
    root = _hub(host, e)
    run(host, root)
