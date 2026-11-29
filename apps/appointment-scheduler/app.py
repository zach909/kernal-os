from kos.sdk import App
from ui import AppHost, run
from catalog import SlotScheduler, SpaceHost, contacts_lookup

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Appointment Scheduler', kind='scheduler', scope='full', note='Working hours, slots, double-booking prevention. If granted, offers names from `contacts` and puts bookings on the shared `calendar`. No public booking page.', name='appointment-scheduler', network=False, graphical=False, owns=[], uses=['calendar', 'contacts'], args={})
    root = (lambda h, e: SlotScheduler(h, e.title, SpaceHost(h, 'calendar') if 'calendar' in e.uses else None, contacts_lookup(h) if 'contacts' in e.uses else None))(host, e)
    run(host, root)
