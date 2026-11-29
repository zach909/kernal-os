from kos.sdk import App
from ui import AppHost, run
from catalog import FlowApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Form Automation Tool', kind='flow', scope='full', note='Routes form submissions (a table) by rules, e.g. by amount.', name='form-automation-tool', network=False, graphical=False, owns=[], uses=[], args={'sample': 'flow Route submissions\nenabled: yes\ngoal: tag each submission by its amount\nstep: input\nstep: pipeline addcol route = IF(amount>1000,"finance","auto-approve") | sort amount desc\nstep: save routed\n', 'input': 'name,amount\nAnn,250\nBob,5200\nCy,980\n'})
    root = (lambda h, e: FlowApp(h, e.title, e.args.get('role', 'builder'), e.args.get('sample', ''), e.args.get('input', '')))(host, e)
    run(host, root)
