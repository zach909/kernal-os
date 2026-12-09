from kos.sdk import App
from ui import AppHost, run
from pack_system import make_files

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Files', kind='pack', scope='partial', note='Browse folders and zip files (never extracted), read text, scan what is selected. Replaces `kos ls`, `cat`, `explore`, `view`. Writing a file stays `kos write`: it needs the exclusive administrator keyboard.', name='files', network=False, graphical=False, owns=[], uses=[], services=['files', 'scan'], system=False, args={})
    root = make_files(host, e)
    run(host, root)
