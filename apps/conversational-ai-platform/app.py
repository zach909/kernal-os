from kos.sdk import App
from ui import AppHost, run
from catalog import BotConsole

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Conversational AI Platform', kind='bot', scope='partial', note='Intent matching with multi-turn slot filling and analytics. Rule-based; not a generative model.', name='conversational-ai-platform', network=False, graphical=False, owns=[], uses=[], args={'slots': True})
    root = (lambda h, e: BotConsole(h, e.title, e.args.get('slots', True)))(host, e)
    run(host, root)
