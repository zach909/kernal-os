from kos.sdk import App
from ui import AppHost, run
from pack_biz1 import _crm

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='CRM', kind='pack', scope='partial', note='Accounts, contacts, deals with stages and values, activities and follow-ups; pipeline, forecast, stale-deal and overdue reports. Does not send email, place calls or sync with anything.', name='crm', network=False, graphical=False, owns=['deals'], uses=['contacts', 'employees'], services=[], system=False, args={})
    root = _crm(host, e)
    run(host, root)
