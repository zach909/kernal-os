from kos.sdk import App
from ui import AppHost, run
from catalog import BotConsole

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Chatbot Builder', kind='bot', scope='full', note='Intents with patterns and replies, a test console, unhandled-question log.', name='chatbot-builder', network=False, graphical=False, owns=[], uses=[], args={'slots': False})
    root = (lambda h, e: BotConsole(h, e.title, e.args.get('slots', True)))(host, e)
    run(host, root)
