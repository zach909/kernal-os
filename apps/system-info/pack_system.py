from __future__ import annotations
import qnum
from ui import ListNav, Message, Screen, wrap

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

class Report(Screen):
    """A read-only report the OS fills in when you press r (and asks your password for, each time)."""

    def __init__(self, host, title, intro, fetch, keys=None, hint='', root=True):
        self.host, self.title, self.fetch, self.intro, self.root = (host, title, fetch, list(intro), root)
        self.lines, self.top, self.msg, self.extra = (list(intro), 0, '', dict(keys or {}))
        self.help = hint or 'r read (asks your password)   up/down scroll   Esc back'

    def load(self):
        try:
            self.lines, self.msg = ([str(l) for l in self.fetch(self.host)], '')
        except Refused as e:
            self.msg = 'refused: ' + _s(e, 160)
        self.top = 0

    def render(self, w, h):
        self.top = max(0, min(self.top, max(0, len(self.lines) - h)))
        return [('  ' + l)[:w] for l in self.lines[self.top:self.top + h]]

    def status(self):
        return self.msg or self.help

    def key(self, k):
        if k == 'r':
            self.load()
        elif k == 'up':
            self.top -= 1
        elif k == 'down':
            self.top += 1
        elif k == 'pageup':
            self.top -= 15
        elif k == 'pagedown':
            self.top += 15
        elif k == 'home':
            self.top = 0
        elif k == 'end':
            self.top = 10 ** 6
        elif k == 'escape':
            return None if self.root else ('pop', None)
        elif k in self.extra:
            return self.extra[k](self)

def make_system(host, entry=None):

    def report(h):
        d = ask(h, 'system.report')
        k = d['kos_kernel']
        yn = lambda b: 'yes' if b else 'NO'
        lines = [f"Landlock ABI          : {d['landlock_abi'] or 'NOT AVAILABLE (apps will refuse to run)'}", f"seccomp filter (apps) : {yn(d['seccomp_filter'])}", f"user namespaces       : {yn(d['user_namespaces'])}", f"KVM (kernel cells)    : {yn(d['kvm'])}", f"vhost-vsock (cells)   : {yn(d['vhost_vsock'])}", f"framebuffer /dev/fb0  : {yn(d['framebuffer'])}", f"evdev /dev/input      : {yn(d['evdev'])}", f'firmware control      : ' + ('yes' if d['firmware']['ok'] and (not d['firmware']['blocking']) else 'NO - ' + ', '.join(d['firmware']['blocking'] or [d['firmware']['reason']])), f"password configured   : {yn(d['password_configured'])}", '']
        if not k['present']:
            lines += ['KOS kernel           : NOT PRESENT - this is a stock kernel.', '                       Apps run in the sandbox only: no firewall, no device gate.']
        else:
            lines += ['KOS kernel           : present', f"  this process       : {k['role']}", f"  core               : {k.get('core', '?')}", f"  firewall rules     : {k.get('rules', '?')} live", f"  connections logged : {k.get('logged', '?')} (lost before read: {k.get('dropped', '?')})"]
        lines.append(f"  this boot requires it: {yn(k['required'])}")
        return lines

    def firmware(plan):

        def go(screen):

            def fetch(h):
                d = ask(h, 'system.firmware', plan=plan)
                lines = [f"policy: kos.firmware={d['policy']}", *d['lines'], 'boot: ' + ('allowed' if d['ok'] else 'REFUSED - ' + d['reason']), '']
                if plan:
                    lines += [d.get('platform', ''), '']
                    for i in d.get('plan', []):
                        lines += [f"- {i['name']} [{i['state']}] open replacement: {i['open']}", f"    {i['advice']}"]
                    lines += ['', d.get('summary', ''), '', 'This plan is read-only. KOS never writes to a chip.']
                else:
                    lines += ['what the chips we cannot remove can still see:']
                    for p in d['protections']:
                        lines += [f"  {p['name']:24} {p['status']}", f"      {p['note']}"]
                return lines
            rep = Report(screen.host, 'Firmware', ['', 'r  read'], fetch, root=False)
            rep.load()
            return ('push', rep)
        return go
    return Report(host, 'System Information and Diagnostics', ['', 'What this machine and this kernel can enforce.', '', 'r  read   f  firmware   p  firmware plan'], report, {'f': firmware(False), 'p': firmware(True)}, 'r read   f firmware   p plan   Esc quit')
