from kos.sdk import App
from ui import AppHost, run
from pack_time import Reminders

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Reminders', kind='pack', scope='partial', note='Due list (overdue / today / upcoming), repeat rules (daily, weekly, weekdays, monthly), snooze, done and search. No notifications: KOS apps cannot run in the background, so reminders are only shown when you open the app. Dates only, no time of day. Also lists due tasks from the shared tasks folder once it is granted to this app.', name='reminders', network=False, graphical=False, owns=[], uses=['tasks'], services=[], system=False, args={})
    root = (lambda host, e: Reminders(host, e))(host, e)
    run(host, root)
