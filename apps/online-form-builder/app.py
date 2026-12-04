from kos.sdk import App
from ui import AppHost, run
from catalog import AppBuilder

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Online Form Builder', kind='builder', scope='full', note='Define fields, then fill in the form and review/export responses. Forms are not published to a web address.', name='online-form-builder', network=False, graphical=False, owns=[], uses=[], args={'guided': True})
    root = (lambda h, e: AppBuilder(h, e.title, guided=e.args.get('guided', False)))(host, e)
    run(host, root)
