from kos.sdk import App
from ui import AppHost, run
from catalog import FlowApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Macro Recorder', kind='flow', scope='full', note='Record text/table steps with a live preview, save as a replayable macro. Records steps typed here, not keystrokes in other apps.', name='macro-recorder', network=False, graphical=False, owns=[], uses=[], args={'role': 'recorder'})
    root = (lambda h, e: FlowApp(h, e.title, e.args.get('role', 'builder'), e.args.get('sample', ''), e.args.get('input', '')))(host, e)
    run(host, root)
