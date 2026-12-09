from kos.sdk import App
from ui import AppHost, run
from pack_system import make_skills

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Skill Maker', kind='pack', scope='partial', note='Shows agent skills made from the installed apps and the commands. Replaces `kos skills` without `--out`; writing them to disk is still `kos skills --out` (it needs the administrator keyboard).', name='skill-maker', network=False, graphical=False, owns=[], uses=[], services=['skills'], system=False, args={})
    root = make_skills(host, e)
    run(host, root)
