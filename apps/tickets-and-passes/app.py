from kos.sdk import App
from ui import AppHost, run
from pack_personal import make_tickets

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Tickets and Passes', kind='pack', scope='partial', note='Stores ticket, boarding pass, event pass and ID-card details as plain text with an expiring-soon list. It does not pay, scan, show QR codes or act as a digital identity; do not store card or secret numbers.', name='tickets-and-passes', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_tickets(host, e)
    run(host, root)
