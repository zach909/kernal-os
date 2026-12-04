from kos.sdk import App
from ui import AppHost, run
from pack_devutil import LOG_TOOLS, NOTE_LOG, _suite

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Log Viewer', kind='pack', scope='partial', note='Parses syslog, ISO-timestamp, JSON-lines and access-log text you paste; it cannot read /var/log, the console or crash reports by itself. Keeps saved logs in the shared folder logs.', name='log-viewer', network=False, graphical=False, owns=['logs'], uses=[], services=[], system=False, args={})
    root = _suite('Log Viewer', 'logview', LOG_TOOLS, [NOTE_LOG], 'owner')(host, e)
    run(host, root)
