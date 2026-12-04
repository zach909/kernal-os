from kos.sdk import App
from ui import AppHost, run
from pack_personal import make_pw

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Password Generator', kind='pack', scope='partial', note='Random passwords and passphrases (secrets module), exact entropy, and an offline strength check. It never stores or shows saved passwords: a vault needs encryption KOS does not have yet.', name='password-generator', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_pw(host, e)
    run(host, root)
