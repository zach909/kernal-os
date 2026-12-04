from kos.sdk import App
from ui import AppHost, run
from catalog import FlowApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Email Automation Tool', kind='flow', scope='partial', note='Generates personalised email text per row. It does not send; paste into the Email Client.', name='email-automation-tool', network=False, graphical=False, owns=[], uses=[], args={'sample': 'flow Reminder drafts\nenabled: yes\ngoal: one reminder email body per overdue row\nstep: input\nstep: pipeline filter days_late>0\nstep: template To: {email}\\nSubject: Invoice {invoice} is {days_late} days late\\n\\nHi {name}, ...\nstep: save reminders\n', 'input': 'name,item,total,email,invoice,days_late\nAnn,Widget,25,ann@x.io,INV-1,3\nBob,Gadget,40,bob@x.io,INV-2,0\n'})
    root = (lambda h, e: FlowApp(h, e.title, e.args.get('role', 'builder'), e.args.get('sample', ''), e.args.get('input', '')))(host, e)
    run(host, root)
