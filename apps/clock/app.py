from kos.sdk import App
from ui import AppHost, run
from pack_time import Clock

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Clock', kind='pack', scope='partial', note='Alarms, stopwatch with laps, countdown timers and a world clock, stored as timestamps so they stay correct between key presses and restarts. KOS apps have no background tasks and no audio: nothing rings or notifies; an alarm or timer is shown as DUE only when this app is open. World clock uses the system zoneinfo data when readable (daylight saving applied), otherwise a built-in table of fixed standard-time offsets (no daylight saving).', name='clock', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: Clock(host, e))(host, e)
    run(host, root)
