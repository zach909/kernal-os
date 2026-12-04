from kos.sdk import App
from ui import AppHost, run
from catalog import CalendarView, _shared

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Calendar Manager', kind='calendar', scope='full', note='Creates the shared folder `calendar`; the Appointment Scheduler can put bookings on it once you grant write access.', name='calendar-manager', network=False, graphical=False, owns=['calendar'], uses=[], args={})
    root = (lambda h, e: CalendarView(_shared(h, e, 'calendar'), e.title))(host, e)
    run(host, root)
