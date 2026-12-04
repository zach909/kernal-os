from kos.sdk import App
from ui import AppHost, run
from pack_media import Viewer

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='3D Model Viewer', kind='pack', scope='partial', note='Wireframe only: reads OBJ vertices and faces (no materials, textures or normals), four built-in shapes, bounding box, area, volume of closed meshes, STL and OBJ export. No shading or file import from disk.', name='model-viewer-3d', network=False, graphical=True, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda h, e: Viewer(h))(host, e)
    run(host, root)
