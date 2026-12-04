from kos.sdk import App
from ui import AppHost, run
from pack_time import Habits

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Habit Tracker', kind='pack', scope='full', note='Habits with daily check-off (today or yesterday), current and longest streak, 7-day completion percentage and a bar summary.', name='habit-tracker', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: Habits(host, e))(host, e)
    run(host, root)
