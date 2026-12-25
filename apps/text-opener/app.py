from kos.sdk import App
from ui import AppHost, run
from pack_system import make_text_opener

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Text Opener', kind='pack', scope='full', note='Opens any Unix text file by its path: scripts, logs, settings, files with no ending, any size. Line numbers, find, wrap, end of file. Reads only. Replaces `kos view`.', name='text-opener', network=False, graphical=False, owns=[], uses=[], services=['files'], system=False, args={})
    root = make_text_opener(host, e)
    run(host, root)
