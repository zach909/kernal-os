from kos.sdk import App
from ui import AppHost, run
from extras import ApiTool

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Developer API', kind='api', scope='partial', note='API request workspace with code snippets for curl/Python. It is not an API provider.', name='developer-api', network=True, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: ApiTool(h, e.title))(host, e)
    run(host, root)
