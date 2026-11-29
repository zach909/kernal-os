from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Classroom Management System', kind='hub', scope='partial', note='Roster, attendance and assignments for one teacher on one device. No student logins or messaging.', name='classroom-management-system', network=False, graphical=False, owns=[], uses=[], args={'parts': [('Students', 'records', 'students'), ('Attendance', 'records', 'attendance'), ('Assignments', 'records', 'homework')]})
    root = _hub(host, e)
    run(host, root)
