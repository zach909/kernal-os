from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Endpoint Protection System', kind='wb', scope='partial', note="Scans pasted content for sensitive data (cards, keys, personal ids). The malware scan stays in the OS's Scanner app because it needs the OS's scanner rules. It cannot see or protect a computer's files or processes.", name='endpoint-protection-system', network=False, graphical=False, owns=[], uses=[], args={'tools': ['dlp']})
    root = _wb(host, e)
    run(host, root)
