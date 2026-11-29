from kos.sdk import App
from ui import AppHost, run
from pack_ml import make

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Machine Learning Lab', kind='pack', scope='partial', note='Classical machine learning on small pasted CSV tables: linear and logistic regression, k-NN, k-means, decision tree, naive Bayes and a small neural network, with metrics and JSON export. It does NOT train or run language models or images, use a GPU, train distributed, fine-tune, or deploy models.', name='machine-learning-lab', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make(host, e)
    run(host, root)
