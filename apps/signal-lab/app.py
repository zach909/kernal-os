from kos.sdk import App
from ui import AppHost, run
from pack_neuro import make_lab

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Signal Lab', kind='pack', scope='partial', note='Offline analysis of a RECORDED signal you paste (CSV, one column per channel; empty or nan cells are dropped samples). It does not acquire signals, decode intent or control anything. Limits: 8 channels, 4096 samples.', name='signal-lab', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_lab(host, e)
    run(host, root)
