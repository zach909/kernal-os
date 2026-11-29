from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Device Management System', kind='records', scope='partial', note='An inventory and compliance register for devices. It does not manage or control any device.', name='device-management-system', network=False, graphical=False, owns=[], uses=[], args={'spec': 'devices'})
    root = _records(host, e)
    run(host, root)
