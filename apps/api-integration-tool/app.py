from kos.sdk import App
from ui import AppHost, run
from extras import ApiTool

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='API Integration Tool', kind='api', scope='partial', note='Build, send and inspect HTTP requests; pick fields from JSON; generate curl/Python. It does not run integrations on a schedule.', name='api-integration-tool', network=True, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: ApiTool(h, e.title))(host, e)
    run(host, root)
