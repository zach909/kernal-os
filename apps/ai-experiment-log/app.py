from kos.sdk import App
from ui import AppHost, run
from pack_more import EXPERIMENTS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('AI Experiment Log', EXPERIMENTS, 'partial', 'Logs model runs you did elsewhere with params, ratings and results. It runs no model; for a local model see the AI Assistant.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
