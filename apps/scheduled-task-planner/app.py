from kos.sdk import App
from ui import AppHost, run
from pack_devutil import CRON_TOOLS, _suite

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Scheduled Task Planner', kind='pack', scope='partial', note='Parses and explains cron, lists next runs, finds overlaps and exports crontab text; KOS has no scheduler, so nothing is ever run for you.', name='scheduled-task-planner', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = _suite('Scheduled Task Planner', 'cronplan', CRON_TOOLS, ['Plans cron schedules. KOS has no background services: nothing here runs.'])(host, e)
    run(host, root)
