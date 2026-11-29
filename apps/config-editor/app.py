from kos.sdk import App
from ui import AppHost, run
from pack_devvc import _cfg_app

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Config Editor', kind='pack', scope='partial', note='Parse, validate, convert and diff JSON, TOML, INI, .env and .properties with line-numbered errors and light schema rules. No YAML (not in the standard library).', name='config-editor', network=False, graphical=False, owns=[], uses=['repos'], services=[], system=False, args={})
    root = (lambda host, e: _cfg_app(host, e))(host, e)
    run(host, root)
