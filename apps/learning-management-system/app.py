from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Learning Management System', kind='hub', scope='partial', note='Courses, learners and quizzes. Single device; learners do not log in.', name='learning-management-system', network=False, graphical=False, owns=[], uses=[], args={'parts': [('Courses', 'records', 'courses'), ('Learners', 'records', 'learners'), ('Quizzes', 'quiz', None)]})
    root = _hub(host, e)
    run(host, root)
