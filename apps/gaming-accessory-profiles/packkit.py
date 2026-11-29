from __future__ import annotations
import qnum
import re
from dataclasses import dataclass, field

@dataclass
class PackEntry:
    title: str
    kind: str = 'pack'
    scope: str = 'full'
    note: str = ''
    name: str = ''
    args: dict = field(default_factory=dict)
    network: bool = False
    graphical: bool = False
    owns: list = field(default_factory=list)
    uses: list = field(default_factory=list)
    services: list = field(default_factory=list)
    system: bool = False
    pack: str = ''

    def __post_init__(self):
        if not self.name:
            self.name = re.sub('[^a-z0-9]+', '-', self.title.lower()).strip('-')

def app(title, make, scope='full', note='', *, name='', network=False, graphical=False, owns=(), uses=(), services=(), system=False) -> PackEntry:
    """make(host, entry) -> a ui.Screen. `host` is the app's vault/screen (ui.Host). `services` are the OS
    service groups the app asks for ('audit', 'files', ...): each becomes a 'service:GROUP' permission."""
    assert scope in ('full', 'partial'), scope
    return PackEntry(title, 'pack', scope, note, name, {'make': make}, network, graphical, list(owns), list(uses), list(services), system)
