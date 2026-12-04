import extras
from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Calendar Automation Tool', kind='wb', scope='partial', note="Expands recurrence rules ('every weekday 09:00 …') into dated events. It does not yet write to the shared `calendar` folder.", name='calendar-automation-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['recur']})
    root = _wb(host, e)
    run(host, root)
