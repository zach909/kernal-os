from kos.sdk import App
from ui import AppHost, run
from pack_health import make_fitness

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Fitness Tracker', kind='pack', scope='partial', note="Manual activity and sleep logs, goals with progress, weekly totals and streak. Connected health devices and wearables are NOT supported (no device access); no heart-rate or step import, no maps. Data is stored unencrypted in this app's private vault. Reads latest weight/heart rate from Health Records only if you grant it.", name='fitness-tracker', network=False, graphical=False, owns=[], uses=['health'], services=[], system=False, args={})
    root = make_fitness(host, e)
    run(host, root)
