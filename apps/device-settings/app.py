from kos.sdk import App
from ui import AppHost, run
from pack_os import make_device_settings

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Device Settings', kind='pack', scope='partial', note='One read-only view of what is switched on: permitted apps, extensions and mods, shared-folder grants, the security chip, the admin password, stored credentials, free memory. It does not change anything; each setting is changed where it lives.', name='device-settings', network=False, graphical=False, owns=[], uses=[], services=['system'], system=False, args={})
    root = make_device_settings(host, e)
    run(host, root)
