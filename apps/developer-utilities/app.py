from kos.sdk import App
from ui import AppHost, run
from pack_devutil import DEV_TOOLS, _suite

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Developer Utilities', kind='pack', scope='full', note='Regex (conservative guard: nested repeats refused), base64/hex/URL, hashes, UUID4, timestamps, JSON, diff, bases, JWT decode (never verifies), line tools. Text only.', name='developer-utilities', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = _suite('Developer Utilities', 'devutil', DEV_TOOLS, ['Type or paste text, press Ctrl-R to run, Ctrl-S to keep it in the vault.'])(host, e)
    run(host, root)
