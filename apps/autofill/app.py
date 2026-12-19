from kos.sdk import App
from ui import AppHost, run
from pack_system import make_autofill

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Autofill', kind='pack', scope='full', note='Your autofill card: names, emails, phones, addresses and dates any app may be offered for a field, plus what apps showed you. Sealed, local. `kos autofill`.', name='autofill', network=False, graphical=False, owns=[], uses=[], services=['fillcard', 'autofill'], system=False, args={})
    root = make_autofill(host, e)
    run(host, root)
