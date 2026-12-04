from kos.sdk import App
from ui import AppHost, run
from pack_biz1 import _support

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Support Desk', kind='pack', scope='partial', note='Tickets, priorities, status workflow, SLA breaches, aging and agent load. Does not receive email or chat, or answer customers; single user.', name='support-desk', network=False, graphical=False, owns=[], uses=['contacts', 'employees'], services=[], system=False, args={})
    root = _support(host, e)
    run(host, root)
