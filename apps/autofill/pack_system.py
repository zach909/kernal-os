from __future__ import annotations
import qnum
from ui import ListNav, Message, Prompt, Screen, TextInput, wrap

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

def ask_chain(title, questions, done, values=()):
    """Prompts one after another; ``done(values)`` runs after the last answer and returns an Action."""
    label, initial = questions[0]

    def got(text):
        vals = (*values, text.strip())
        return done(vals) if len(questions) == 1 else ask_chain(title, questions[1:], done, vals)
    return ('push', Prompt(title, label, initial, got))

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
FILL_KINDS = ('name', 'given-name', 'family-name', 'nickname', 'email', 'phone', 'address', 'street', 'city', 'region', 'postal-code', 'country', 'birthday', 'date', 'time', 'organization', 'job-title', 'url', 'username')

def make_autofill(host, entry=None):
    """Your autofill card (kos/autofill.py): what the OS may suggest when any app asks for a name, email, phone,
    address or date. Also shows what was found in apps, and lets you try a field the way an app would."""

    def fetch(h):
        rows = ask(h, 'fillcard.list').get('entries', [])
        lines = []
        for r in rows:
            src = f"found in {_s(r.get('app'), 32)}" if r.get('source') == 'found' else _s(r.get('who') or 'me', 40)
            lines.append(f"{_s(r.get('kind'), 14):<14} {_s(r.get('value'), 60)}   ({src})")
        return (lines, rows)

    def shown(d):
        return [f"{len(d.get('entries', []))} entries on the card now"]

    def add(screen):

        def done(vals):
            kind, value, who = vals
            if kind not in FILL_KINDS:
                return message('Add', [f'Unknown kind {kind!r}.', '', 'Kinds: ' + ', '.join(FILL_KINDS)])
            out = run_service(screen.host, 'Add', 'fillcard.add', {'kind': kind, 'value': value, 'who': who or 'me'}, shown)
            screen.load()
            return out
        return ask_chain('Add to your card', [('kind (email, phone, address, name ...): ', ''), ('value: ', ''), ("whose (Enter for you, or a person's name): ", '')], done)

    def forget(screen):
        r = screen.current()
        if not r:
            return None
        args = {'kind': 'found', 'value': r.get('value', '')} if r.get('source') == 'found' else {'kind': r.get('kind'), 'value': r.get('value', ''), 'who': r.get('who', '')}
        out = run_service(screen.host, 'Forget', 'fillcard.forget', args, lambda d: [f"{d.get('forgotten', 0)} forgotten"])
        screen.load()
        return out

    def forget_found(screen):
        out = run_service(screen.host, 'Forget found', 'fillcard.forget', {'kind': 'found'}, lambda d: [f"{d.get('forgotten', 0)} things found in apps forgotten"])
        screen.load()
        return out

    def try_field(screen):

        def done(vals):
            label, typed = vals

            def show(d):
                rows = d.get('suggestions', [])
                head = [f"An app asking for {label!r} (a {d.get('kind')} field) would be offered:", '']
                return head + ([f"  {_s(r.get('value'), 80)}   ({_s(r.get('from'), 40)})" for r in rows] or ['  nothing yet: add it with a'])
            return run_service(screen.host, 'Try a field', 'autofill.suggest', {'field': label, 'typed': typed, 'kind': None, 'n': 10}, show)
        return ask_chain('Try a field', [("the field's label, as an app shows it: ", 'Email'), ('what was typed so far (may be empty): ', '')], done)
    return Manager(host, 'Autofill', ['What any app may be offered when you fill in a field: your name, email, phone,', 'address, dates, people you add, and what apps showed you. On this computer, sealed.', 'Never passwords, PINs or card numbers. Every fill asks your password.', 'r read   a add   f forget it   F forget all found   t try a field'], fetch, {'a': add, 'f': forget, 'F': forget_found, 't': try_field}, 'r read   a add   f forget   F forget found   t try   Esc quit', empty='(press r to read; add your email, phone and address with a)')
