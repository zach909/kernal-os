from kos.sdk import App
from ui import AppHost, run
from pack_neuro import make_ndm

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Neural Data Manager', kind='pack', scope='partial', note="Register of recording sessions: subject pseudonym only (never real names), consent yes/no/date, device, rate, channels, duration, tags, storage location, retention expiry, notes; reports on expired retention, missing consent and totals. It lists recordings, it does not hold or read them. Neural recordings are sensitive personal data: the register is stored UNENCRYPTED in this app's private vault because KOS has no encryption yet.", name='neural-data-manager', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_ndm(host, e)
    run(host, root)
