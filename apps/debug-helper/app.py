from kos.sdk import App
from ui import AppHost, run
from pack_devutil import DEBUG_TOOLS, _suite

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Debug Helper', kind='pack', scope='partial', note='Explains pasted Python tracebacks and JavaScript stacks and summarises pasted pstats text; it does not run code, attach a debugger or profile anything. Can read saved logs.', name='debug-helper', network=False, graphical=False, owns=[], uses=['logs'], services=[], system=False, args={})
    root = _suite('Debug Helper', 'debughelp', DEBUG_TOOLS, ['Reads pasted text. It does not run or profile your code.'], 'user')(host, e)
    run(host, root)
