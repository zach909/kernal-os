from kos.sdk import App
from ui import AppHost, run
from pack_personal import make_pim

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Personal Information Manager', kind='pack', scope='partial', note='Read-only agenda over the calendar, tasks and contacts folders you have granted it (empty and explained if not), plus its own quick notes. Edit calendar, tasks and contacts in their own apps.', name='personal-information-manager', network=False, graphical=False, owns=[], uses=['calendar', 'tasks', 'contacts'], services=[], system=False, args={})
    root = make_pim(host, e)
    run(host, root)
