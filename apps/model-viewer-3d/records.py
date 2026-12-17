from __future__ import annotations
import qnum
from dataclasses import dataclass, field
KINDS = ('text', 'long', 'number', 'money', 'percent', 'date', 'choice', 'bool', 'email', 'phone', 'url', 'tags')

@dataclass
class Field:
    key: str
    label: str
    kind: str = 'text'
    choices: tuple = ()
    default: str = ''
    required: bool = False

    def __post_init__(self):
        assert self.kind in KINDS, self.kind
        if self.kind == 'choice':
            assert self.choices, f'{self.key}: choice field needs choices'

@dataclass
class Spec:
    id: str
    title: str
    item: str
    fields: list
    list_cols: tuple = ()
    status: str = ''
    done: tuple = ()
    amount: str = ''
    due: str = ''
    group: str = ''
    blurb: str = ''
    seed: tuple = ()
    calc: tuple = ()
    start: str = ''
    report: object = None
    report_label: str = 'Report'
    scope: str = ''
    profile: object = None
    profile_label: str = 'Profile'
    badge: object = None
    forget: object = None

    def field(self, key: str) -> Field:
        return next((f for f in self.fields if f.key == key))

    def cols(self) -> tuple:
        return self.list_cols or tuple((f.key for f in self.fields[:3]))
