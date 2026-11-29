from kos.sdk import App
from ui import AppHost, run
from catalog import FlowApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Agent Builder', kind='flow', scope='partial', note='Agents are deterministic step pipelines (summarize, extract, redact, tables, recall, ask-a-model, save). Not autonomous: they run when you run them.', name='ai-agent-builder', network=True, graphical=False, owns=[], uses=[], args={'sample': 'flow Brief the team\nenabled: yes\ngoal: turn a long update into a short email (needs a model for the last step)\nstep: input\nstep: summarize 3\nstep: ask Rewrite as a friendly two-paragraph email to the team\nstep: save brief\n'})
    root = (lambda h, e: FlowApp(h, e.title, e.args.get('role', 'builder'), e.args.get('sample', ''), e.args.get('input', '')))(host, e)
    run(host, root)
