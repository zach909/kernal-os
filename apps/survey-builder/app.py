from kos.sdk import App

from ui import AppHost, run
from quiz import QuizApp


def main():
    host = AppHost(App())
    run(host, QuizApp(host, 'Survey Builder', 'survey'))
