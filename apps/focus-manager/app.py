from kos.sdk import App
from ui import AppHost, run
from pack_time import Focus

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Focus Manager', kind='pack', scope='partial', note='Pomodoro sessions (25/5, long break after 4), self-logged distractions and daily/weekly totals. Screen time and wellbeing numbers are SELF-REPORTED: an app cannot measure other apps or the device. Phases are computed from the start time when you look; there is no sound or background timer. A session can be tied to a task from the shared tasks folder (once granted) and time per task is totalled.', name='focus-manager', network=False, graphical=False, owns=[], uses=['tasks'], services=[], system=False, args={})
    root = (lambda host, e: Focus(host, e))(host, e)
    run(host, root)
