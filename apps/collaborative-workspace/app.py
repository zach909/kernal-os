from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Collaborative Workspace', kind='hub', scope='partial', note='Notes, tasks, documents and a calendar in one workspace. Single device; no live co-editing.', name='collaborative-workspace', network=False, graphical=False, owns=[], uses=['tasks', 'calendar'], args={'parts': [('Notes', 'notes', None), ('Tasks', 'tasks', None), ('Documents', 'docs', None), ('Calendar', 'calendar', None)]})
    root = _hub(host, e)
    run(host, root)
