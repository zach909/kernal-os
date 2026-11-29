from kos.sdk import App
from ui import AppHost, run
from catalog import MailAdmin

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Email Server', kind='mailadmin', scope='partial', note='The mail system without sockets: mailboxes, aliases, routing rules, quotas, bounces, relay queue, mbox export. It does not listen on SMTP/IMAP ports (KOS apps cannot), and does not exchange mail with the Email Client app.', name='email-server', network=True, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: MailAdmin(h, e.title))(host, e)
    run(host, root)
