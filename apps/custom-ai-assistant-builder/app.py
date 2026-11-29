from kos.sdk import App
from ui import AppHost, run
from catalog import _persona

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Custom AI Assistant Builder', kind='persona', scope='partial', note='Persona + searchable knowledge + chat. Offline it answers from your knowledge; a connected model makes it conversational.', name='custom-ai-assistant-builder', network=True, graphical=False, owns=[], uses=[], args={})
    root = _persona(host, e)
    run(host, root)
