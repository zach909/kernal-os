from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Threat Detection System', kind='wb', scope='partial', note='Rule-based detection on pasted logs: brute force, port scans, SQLi/XSS/traversal/command injection, scanner UAs. Heuristic; no live feed.', name='threat-detection-system', network=False, graphical=False, owns=[], uses=[], args={'tools': ['threats']})
    root = _wb(host, e)
    run(host, root)
