from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Contact Manager', kind='records', scope='full', note='Creates the shared folder `contacts`; the Email Client and Appointment Scheduler can look people up in it once you grant them access.', name='contact-manager', network=False, graphical=False, owns=['contacts'], uses=[], args={'spec': 'contacts'})
    root = _records(host, e)
    run(host, root)
