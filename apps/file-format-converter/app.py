from kos.sdk import App
from ui import AppHost, run
from pack_media import make_converter

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='File Format Converter', kind='pack', scope='partial', note='Converts text and small images only: CSV, TSV, JSON, JSON lines, a simple XML table, Markdown to HTML (escaped, no raw HTML), base64, hex, PPM(P3 text) and PNG(base64). Not audio, video or documents such as DOCX or PDF.', name='file-format-converter', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_converter(host, e)
    run(host, root)
