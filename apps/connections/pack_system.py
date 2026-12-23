from __future__ import annotations
import qnum
from ui import Confirm, ListNav, Message, Screen, wrap

class Refused(Exception):
    """The OS said no (wrong password, no such file, not allowed): the reason is the message."""

def ask(_host, _service, /, **args) -> dict:
    """Call a service. The parameters are positional-only because services have arguments of their own
    called 'host' and 'name'."""
    r = _host.call(_service, **args)
    if not r.get('ok'):
        raise Refused(r.get('detail') or 'the OS did not say why')
    return r.get('data') or {}

def _s(v, n=200) -> str:
    return str(v)[:n]

def message(title, lines):
    return ('push', Message(title, [str(l) for l in lines]))

def run_service(host, title, name, args, show):
    """Call a service now (the OS asks for the password first); show the outcome in a Message."""
    try:
        data = ask(host, name, **args)
    except Refused as e:
        return message(title, [f'Refused: {e}', '', 'Nothing was changed.'])
    return message(title, show(data))

class Manager(Screen):
    """A cursor list of things the OS holds (rules, apps, cells ...), with one-key actions on the selected one."""

    def __init__(self, host, title, intro, fetch, keys, hint, empty='(nothing - press r to read)'):
        self.host, self.title, self.intro, self.fetch, self.extra = (host, title, list(intro), fetch, dict(keys))
        self.rows, self.items, self.nav, self.msg, self.empty = ([], [], ListNav(0), '', empty)
        self.help = hint

    def load(self):
        try:
            self.rows, self.items = self.fetch(self.host)
            self.msg = ''
        except Refused as e:
            self.msg = 'refused: ' + _s(e, 160)
        self.nav.resize(len(self.rows))

    def current(self):
        return self.items[self.nav.sel] if self.items and 0 <= self.nav.sel < len(self.items) else None

    def render(self, w, h):
        out = [('  ' + l)[:w] for l in self.intro] + ([''] if self.intro else [])
        top, end = self.nav.window(max(1, h - len(out)))
        if not self.rows:
            return out + ['  ' + self.empty]
        return out + [(('> ' if i == self.nav.sel else '  ') + self.rows[i])[:w - 2] for i in range(top, end)]

    def status(self):
        return self.msg or self.help

    def key(self, k):
        if self.nav.key(k):
            return None
        if k == 'r':
            self.load()
        elif k == 'escape':
            return None
        elif k in self.extra:
            return self.extra[k](self)
PORT_NAMES = {22: 'remote terminal (SSH)', 53: 'name lookup (DNS)', 80: 'web, not encrypted', 443: 'web', 465: 'mail', 587: 'mail', 631: 'printing', 853: 'name lookup (DNS)', 993: 'mail', 995: 'mail'}
RADIO_NAMES = {'wifi': 'Wi-Fi', 'bluetooth': 'Bluetooth'}
NET_NAMES = {'wired': 'Cable', 'wifi': 'Wi-Fi', 'usb': 'USB network', 'virtual': 'Made by software'}

def _port(n) -> str:
    return f'port {n}' + (f', {PORT_NAMES[n]}' if n in PORT_NAMES else '')

def connection_rows(d) -> tuple[list, list]:
    """The OS's answer as (lines, items), one item per line: None for a line that is only text."""
    rows, items = ([], [])

    def put(line, item=None):
        rows.append(line)
        items.append(item)

    def head(text):
        if rows:
            put('')
        put(text)
    for p in d.get('problems', []):
        put('PROBLEM: ' + _s(p, 160))
    nets = d.get('networks', [])
    head('NETWORKS')
    for n in nets:
        more = [f"{n['mbit']} Mbit/s"] if n.get('mbit') else []
        more += [f"signal {n['dbm']} dBm"] if n.get('dbm') else []
        more += ['way to other networks'] if n.get('way_out') else []
        put(f"  {NET_NAMES.get(n.get('kind'), '?'):<17} {_s(n.get('name') or '-', 15):<15} {('connected' if n.get('connected') else 'not connected'):<14}{', '.join(more)}", ('network', n))
    if not nets:
        put('  No network card that KOS has a driver for.')
    elif not any((n.get('way_out') for n in nets)):
        put('  No way out to other networks: this computer is not online.')
    head('RADIOS')
    radios = d.get('radios', [])
    for r in radios:
        state = 'locked off by a switch on the computer' if r.get('locked') else 'on' if r.get('on') else 'off'
        put(f"  {RADIO_NAMES.get(r.get('kind'), '?'):<17} {state}", ('radio', r))
    if not radios:
        put('  No Wi-Fi or Bluetooth radio that KOS can switch.')
    blue = d.get('bluetooth') or {}
    if blue.get('adapters'):
        put(f"  Bluetooth devices connected: {blue.get('connected', 0)}")
    head('LINKED DEVICES')
    for p in d.get('peers', []):
        put(f"  {_s(p.get('name'), 40)}  ({_s(p.get('platform'), 10)})  {('paused' if p.get('scope') == 'paused' else 'may ask')}  since {_s(p.get('since'), 10)}", ('peer', p))
    if not d.get('peers'):
        put('  None. Link one with the devices.pair app.')
    folders = d.get('folders', [])
    put('  Folders they can reach: ' + (', '.join((_s(f, 40) for f in folders)) if folders else 'none'))
    head('PLUGGED IN BY USB')
    for u in d.get('usb', []):
        put(f"  {_s(u.get('name') or 'no name given', 60)}" + (f"  ({_s(u['use'], 60)})" if u.get('use') else ''))
    if not d.get('usb'):
        put('  Nothing.')
    head('OPEN RIGHT NOW')
    t = d.get('traffic') or {}
    for c in t.get('out', []):
        put(f"  {c['count']} to other computers  ({_port(c['port'])})")
    for c in t.get('in', []):
        put(f"  {c['count']} from other computers  ({_port(c['port'])})")
    if not t.get('out') and (not t.get('in')):
        put('  No connection with another computer.')
    if t.get('waiting'):
        put('  Waiting for others to connect: port ' + ', '.join((str(p) for p in t['waiting'])))
    if t.get('cut'):
        put('  The list was too long to read whole: there are more than shown.')
    return (rows, items)

def make_connections(host, entry=None):
    """What this computer is connected to (kos/connections.py), on one screen. w and b switch the radios; z pauses
    or resumes the linked device under the cursor, k unlinks it. The OS asks the password for each."""
    seen: dict = {}

    def fetch(h):
        seen.clear()
        seen.update(ask(h, 'connections.list'))
        return connection_rows(seen)

    def redraw(screen, said):
        screen.rows, screen.items = connection_rows(seen)
        screen.msg = said + ' Press r to read everything again.'

    def radio(kind):

        def go(screen):
            label = RADIO_NAMES[kind]
            row = next((r for r in seen.get('radios', []) if r.get('kind') == kind), None)
            if row is None:
                return message(label, [f'No {label} radio to switch.' if seen else 'Press r first.'])
            try:
                row.update(ask(screen.host, 'connections.radio', kind=kind, on=not row.get('on')))
            except Refused as e:
                return message(label, [f'Refused: {e}'])
            redraw(screen, f"{label} is {('on' if row.get('on') else 'off')}.")
            return None
        return go

    def peer(screen):
        item = screen.current()
        return item[1] if item and item[0] == 'peer' else None

    def pause(screen):
        p = peer(screen)
        if p is None:
            return message('Pause', ['Move to a linked device first.'])
        scope = 'all' if p.get('scope') == 'paused' else 'paused'
        try:
            ask(screen.host, 'link.scope', device=p['id'], scope=scope)
        except Refused as e:
            return message('Pause', [f'Refused: {e}', '', 'Nothing was changed.'])
        p['scope'] = scope
        redraw(screen, f"{_s(p.get('name'), 40)} {('is paused' if scope == 'paused' else 'may ask again')}.")
        return None

    def unlink(screen):
        p = peer(screen)
        if p is None:
            return message('Unlink', ['Move to a linked device first.'])

        def yes():
            return run_service(screen.host, 'Unlink', 'link.unlink', {'device': p['id']}, lambda d: [f"{_s(d.get('unlinked'), 40)} is unlinked.", '', 'Press r to read the list again.'])
        return ('push', Confirm(f"Unlink {_s(p.get('name'), 40)}? Linking it again needs both devices.", yes, 'Unlink'))
    return Manager(host, 'Connections', ['What this computer is connected to. KOS cannot join a Wi-Fi network or pair a Bluetooth', 'device yet; it can switch those radios on and off.', 'r read   w Wi-Fi   b Bluetooth   z pause a linked device   k unlink it'], fetch, {'w': radio('wifi'), 'b': radio('bluetooth'), 'z': pause, 'k': unlink}, 'r read   w Wi-Fi on/off   b Bluetooth on/off   z pause device   k unlink   Esc quit', empty='(press r to read; it asks your password once)')
