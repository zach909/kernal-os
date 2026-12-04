from kos.sdk import App
from ui import AppHost, run
from catalog import _docs

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Desktop Publishing Tool', kind='docs', scope='partial', note='Writes Markdown and exports a two-column A4 print layout as HTML (Ctrl-L). No WYSIWYG page designer, fonts or images.', name='desktop-publishing-tool', network=False, graphical=False, owns=[], uses=[], args={'layout': True, 'template': '# Headline\n\nBody text flows into two justified columns when exported.\n'})
    root = _docs(host, e)
    run(host, root)
