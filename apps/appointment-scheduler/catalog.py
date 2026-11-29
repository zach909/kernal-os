from __future__ import annotations
import qnum
import json
from calendar_ import SlotScheduler
from records import Data
from specs import S
from ui import Screen, SpaceHost

def contacts_lookup(host):
    """Addresses from the shared 'contacts' space (empty if this app was not let in)."""
    sh = SpaceHost(host, 'contacts')

    def look(prefix):
        p = prefix.lower()
        return [r['email'] for r in Data(sh, S['contacts']).items if r.get('email') and (r.get('name', '').lower().startswith(p) or r['email'].lower().startswith(p))]
    return look
