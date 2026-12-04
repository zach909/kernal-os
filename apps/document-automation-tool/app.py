from kos.sdk import App
from ui import AppHost, run
from catalog import FlowApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Document Automation Tool', kind='flow', scope='full', note='Mail-merge: one document per row from a template.', name='document-automation-tool', network=False, graphical=False, owns=[], uses=[], args={'sample': 'flow Letters\nenabled: yes\ngoal: one letter per row\nstep: input\nstep: template Dear {name}, thank you for your {item} order of ${total}. Regards, Ops\nstep: save letters\n', 'input': 'name,item,total,email,invoice,days_late\nAnn,Widget,25,ann@x.io,INV-1,3\nBob,Gadget,40,bob@x.io,INV-2,0\n'})
    root = (lambda h, e: FlowApp(h, e.title, e.args.get('role', 'builder'), e.args.get('sample', ''), e.args.get('input', '')))(host, e)
    run(host, root)
