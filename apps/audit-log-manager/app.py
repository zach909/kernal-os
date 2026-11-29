from kos.sdk import App
from ui import AppHost, run
from catalog import AuditLog

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Audit Log Manager', kind='audit', scope='full', note='Append-only, hash-chained log; verification pinpoints the first tampered entry.', name='audit-log-manager', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: AuditLog(h, e.title))(host, e)
    run(host, root)
