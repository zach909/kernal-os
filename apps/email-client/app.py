from kos.sdk import App
from ui import AppHost, run
from catalog import MailClient, contacts_lookup

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Email Client', kind='mail', scope='partial', note='Local accounts, folders, compose/reply/forward, search, rules and a relay queue. SMTP/IMAP to other servers only via an optional relay with network access; it does not fetch mail from other providers.', name='email-client', network=True, graphical=False, owns=[], uses=['contacts'], args={})
    root = (lambda h, e: MailClient(h, e.title, contacts_lookup(h) if 'contacts' in e.uses else None))(host, e)
    run(host, root)
