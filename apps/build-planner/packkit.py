from __future__ import annotations
import qnum
MAX_SHARED = 2000

def shared_items(host, space: str) -> list:
    """The records other apps put in `space`; [] if you have no grant, it is empty or it is malformed."""
    import json
    try:
        d = qnum.jloads(host.get('records', space) or 'null')
    except (ValueError, TypeError):
        return []
    items = d.get('items') if isinstance(d, dict) else None
    return [r for r in items if isinstance(r, dict)][:MAX_SHARED] if isinstance(items, list) else []
