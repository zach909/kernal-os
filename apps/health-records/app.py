from kos.sdk import App
from ui import AppHost, run
from pack_health import make_health

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Health Records', kind='pack', scope='partial', note="Manual-entry records: profile, allergies, conditions, measurements with editable ranges and flags, BMI, medications, adherence log, emergency card. No devices, labs or cloud sync, no reminders. Measurements are kept in the shared 'health' folder for Fitness Tracker. Sensitive: health data is stored UNENCRYPTED in this app's private vault because KOS has no encryption yet. Manual entry only: no devices, sensors or cloud. Reference ranges are generic and editable. This is not medical advice.", name='health-records', network=False, graphical=False, owns=['health'], uses=[], services=[], system=False, args={})
    root = make_health(host, e)
    run(host, root)
