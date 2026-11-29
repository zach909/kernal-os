from kos.sdk import App
from ui import AppHost, run
from pack_more import BLOG, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Blog Manager', BLOG, 'partial', 'Drafts, schedules and a published index. It does not host or publish a blog; the Website Builder turns text into static pages.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
