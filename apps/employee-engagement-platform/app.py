from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Employee Engagement Platform', kind='records', scope='partial', note='Pulse, recognition and feedback register with actions; it does not send surveys to people.', name='employee-engagement-platform', network=False, graphical=False, owns=[], uses=[], args={'spec': 'engagement'})
    root = _records(host, e)
    run(host, root)
