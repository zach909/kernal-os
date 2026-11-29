from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Team Collaboration Tool', kind='hub', scope='partial', note='Tasks, notes, calendar and channels in one place. Single device: no shared real-time editing with other people.', name='team-collaboration-tool', network=False, graphical=False, owns=[], uses=['tasks', 'calendar'], args={'parts': [('Tasks', 'tasks', None), ('Channels', 'channels', None), ('Notes', 'notes', None), ('Calendar', 'calendar', None)]})
    root = _hub(host, e)
    run(host, root)
