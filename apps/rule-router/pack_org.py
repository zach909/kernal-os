from __future__ import annotations
import qnum
import hashlib
import re
from ui import ListNav, Confirm, Editor, Menu, Message, Prompt, Screen, Store, TextView, now_stamp
SHA_RE = re.compile('^[0-9a-f]{64}$')
STAMP_RE = re.compile('^\\d{4}-\\d{2}-\\d{2}( \\d{2}:\\d{2})?$')

def sha(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()
RULE_RE = re.compile('^rule\\s+([a-z0-9_-]{1,24})\\s*:\\s*on\\s+(\\S+)(?:\\s+if\\s+(.+?))?\\s+then\\s+(.+)$')
COND_RE = re.compile('^(not\\s+)?([a-z][a-z0-9_-]{0,23})\\s*(?:(>=|<=|!=|=|>|<)\\s*(.{1,40}))?$')
EVENT_RE = re.compile('^[a-z0-9][a-z0-9:_.-]{0,39}$')
KEY_RE = re.compile('^[a-z][a-z0-9_-]{0,23}$')
MAX_RULES, MAX_ACTIONS, MAX_CONFIG, MAX_LINES = (40, 8, 4000, 100)
MAX_STATE, MAX_DEPTH, MAX_STEPS, MAX_RUNLOG, MAX_VERSIONS = (30, 4, 60, 100, 30)

class ConfigError(ValueError):
    pass

def parse_rules(text: str) -> list:
    """The declarative config -> a list of rules. All or nothing: the first bad line raises ConfigError("line N: ...").
    One rule per line:   rule NAME: on EVENT [if COND [and COND ...]] then ACTION [; ACTION ...]
    COND:   key | not key | key=v | key!=v | key>n | key<n | key>=n | key<=n
    ACTION: set key=value | unset key | log text | fire EVENT          (nothing else exists)"""
    if not isinstance(text, str) or len(text) > MAX_CONFIG:
        raise ConfigError(f'the config is at most {MAX_CONFIG} characters')
    lines = text.split('\n')
    if len(lines) > MAX_LINES:
        raise ConfigError(f'at most {MAX_LINES} lines')
    rules, seen = ([], set())
    for no, raw in enumerate(lines, 1):
        if any((ord(c) < 32 and c != '\t' for c in raw.rstrip('\r'))):
            raise ConfigError(f'line {no}: control characters are not allowed')
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        m = RULE_RE.match(line)
        if not m:
            raise ConfigError(f'line {no}: expected  rule NAME: on EVENT [if COND] then ACTION')
        name, event, conds, acts = m.groups()
        if name in seen:
            raise ConfigError(f"line {no}: rule '{name}' is defined twice")
        if not EVENT_RE.match(event):
            raise ConfigError(f"line {no}: bad event name '{event[:40]}'")
        if len(rules) >= MAX_RULES:
            raise ConfigError(f'line {no}: at most {MAX_RULES} rules')
        parsed_conds = []
        for c in re.split('\\s+and\\s+', conds.strip()) if conds else []:
            cm = COND_RE.match(c.strip())
            if not cm:
                raise ConfigError(f"line {no}: cannot read the condition '{c.strip()[:40]}'")
            neg, key, op, val = cm.groups()
            if neg and op:
                raise ConfigError(f"line {no}: 'not' goes with a bare key only")
            parsed_conds.append((bool(neg), key, op, val.strip() if val else None))
        actions = []
        for a in [x.strip() for x in acts.split(';') if x.strip()]:
            verb, _, rest = a.partition(' ')
            rest = rest.strip()
            if verb == 'set':
                k, eq, v = rest.partition('=')
                if not (eq and KEY_RE.match(k.strip()) and (0 < len(v.strip()) <= 40)):
                    raise ConfigError(f"line {no}: 'set' is  set key=value")
                actions.append(('set', k.strip(), v.strip()))
            elif verb == 'unset' and KEY_RE.match(rest):
                actions.append(('unset', rest, ''))
            elif verb == 'log' and 0 < len(rest) <= 100:
                actions.append(('log', rest, ''))
            elif verb == 'fire' and EVENT_RE.match(rest):
                actions.append(('fire', rest, ''))
            else:
                raise ConfigError(f"line {no}: unknown action '{a[:30]}'. Actions: set, unset, log, fire")
        if not actions or len(actions) > MAX_ACTIONS:
            raise ConfigError(f'line {no}: 1 to {MAX_ACTIONS} actions')
        seen.add(name)
        rules.append({'name': name, 'event': event, 'conds': parsed_conds, 'actions': actions})
    return rules

def _num(x):
    try:
        v = qnum.Q(x)
    except (TypeError, ValueError):
        return None
    return v if v == v and abs(v) != qnum.Q('inf') else None

def holds(cond, state: dict) -> bool:
    neg, key, op, val = cond
    have = state.get(key)
    if op is None:
        present = have not in (None, '')
        return not present if neg else present
    if have is None:
        return False
    a, b = (_num(have), _num(val))
    if op in ('=', '!='):
        same = a == b if a is not None and b is not None else have == val
        return same if op == '=' else not same
    if a is None or b is None:
        return False
    return {'>': a > b, '<': a < b, '>=': a >= b, '<=': a <= b}[op]

def fire(rules: list, state: dict, event: str) -> tuple:
    """Run the rules for `event` against a copy of `state` -> (new_state, trace).
    trace is a list of (kind, text) with kind match | skip | set | log | stop. The chain of `fire` actions is cut at
    MAX_DEPTH and the number of actions at MAX_STEPS, so no rule set can loop."""
    st = {k: v for k, v in state.items() if isinstance(k, str) and isinstance(v, str)}
    trace, budget = ([], [MAX_STEPS])
    if not EVENT_RE.match(event or ''):
        return (st, [('stop', 'that is not an event name')])

    def go(ev, depth):
        if depth > MAX_DEPTH:
            trace.append(('stop', f'chain of fire actions deeper than {MAX_DEPTH}: stopped at {ev}'))
            return
        for r in rules:
            if r['event'] != ev:
                continue
            bad = [c for c in r['conds'] if not holds(c, st)]
            if bad:
                trace.append(('skip', f"{r['name']}: condition not met ({bad[0][1]})"))
                continue
            trace.append(('match', f"{r['name']} on {ev}"))
            for verb, a, b in r['actions']:
                if budget[0] <= 0:
                    trace.append(('stop', f'more than {MAX_STEPS} actions: stopped'))
                    return
                budget[0] -= 1
                if verb == 'set':
                    if a not in st and len(st) >= MAX_STATE:
                        trace.append(('stop', f'state is full ({MAX_STATE} keys): {a} not set'))
                        continue
                    st[a] = b
                    trace.append(('set', f'{a} = {b}'))
                elif verb == 'unset':
                    st.pop(a, None)
                    trace.append(('set', f'{a} removed'))
                elif verb == 'log':
                    trace.append(('log', a))
                else:
                    trace.append(('log', f'fire {a}'))
                    go(a, depth + 1)
    go(event, 1)
    if not any((k in ('match', 'skip') for k, _ in trace)):
        trace.append(('skip', f'no rule listens for {event}'))
    return (st, trace)

def version_hash(parent: str, text: str) -> str:
    return sha(parent + '\n' + text)

class Versions:
    """An append-only list of config texts, each hashed with its parent. Nothing is overwritten: a rollback is a new
    version that copies an old one. The oldest versions are dropped past MAX_VERSIONS, keeping the chain checkable."""

    def __init__(self, raw=None):
        self.base, self.items, self.next = ('', [], 1)
        if isinstance(raw, dict):
            if isinstance(raw.get('base'), str) and (SHA_RE.match(raw['base']) or raw['base'] == ''):
                self.base = raw['base']
            for v in raw.get('items', [])[:MAX_VERSIONS] if isinstance(raw.get('items'), list) else []:
                if isinstance(v, dict) and isinstance(v.get('n'), int) and isinstance(v.get('text'), str) and (len(v['text']) <= MAX_CONFIG) and isinstance(v.get('at'), str) and STAMP_RE.match(v['at']) and isinstance(v.get('h'), str) and SHA_RE.match(v['h']):
                    self.items.append({'n': v['n'], 'at': v['at'], 'text': v['text'], 'h': v['h']})
        self.next = self.items[-1]['n'] + 1 if self.items else 1

    def latest(self) -> str:
        return self.items[-1]['text'] if self.items else ''

    def save(self, text: str, now: str) -> int:
        """Validate then append. Returns the version number, or 0 if it is the same as the latest. Raises ConfigError."""
        text = text.replace('\r\n', '\n').rstrip('\n') if isinstance(text, str) else ''
        parse_rules(text)
        if self.items and text == self.items[-1]['text']:
            return 0
        parent = self.items[-1]['h'] if self.items else self.base
        self.items.append({'n': self.next, 'at': now, 'text': text, 'h': version_hash(parent, text)})
        self.next += 1
        while len(self.items) > MAX_VERSIONS:
            self.base = self.items.pop(0)['h']
        return self.items[-1]['n']

    def rollback(self, n: int, now: str) -> int:
        for v in self.items:
            if v['n'] == n:
                return self.save(v['text'], now)
        raise ConfigError(f'no version {n}')

    def verify(self) -> bool:
        prev = self.base
        for v in self.items:
            if v['h'] != version_hash(prev, v['text']):
                return False
            prev = v['h']
        return True

    def dump(self) -> dict:
        return {'base': self.base, 'items': self.items}
EXAMPLE_RULES = '# One rule per line:  rule NAME: on EVENT [if COND and COND] then ACTION ; ACTION\nrule deep-work: on enter:deep-work then set alerts=muted ; set view=pivot ; log entered deep work\nrule leave-deep: on leave:deep-work then set alerts=on ; unset view ; log back to normal\nrule late-ping: on enter:review if alerts=muted and hour>=18 then log skipped ping, it is late\n'
RULES_HELP = ['A rule is one line:   rule NAME: on EVENT [if COND and COND] then ACTION ; ACTION', '  EVENT   a name you choose, such as enter:deep-work. You fire it from this app.', '  COND    key   not key   key=v   key!=v   key>n   key<n   key>=n   key<=n', '  ACTION  set key=value   unset key   log text   fire EVENT', '', "Rules run in the order written. 'fire' chains events (at most 4 deep, 60 actions in all).", 'Every save is a new numbered version with a hash of its parent. Nothing is overwritten;', 'a rollback is a new version that copies an old one.', '', "What this is not: the actions change this app's own state and log. A sandboxed app cannot mute", 'alerts, commit code or switch a view, and nothing here watches the system for events.']

class RuleEditor(Editor):
    """Ctrl-S checks the whole config and saves a new version, or says which line is wrong and saves nothing."""

    def __init__(self, router):
        super().__init__('Rules', router.versions.latest() or EXAMPLE_RULES, None, numbers=True, hint='one rule per line')
        self.router = router

    def save(self):
        try:
            n = self.router.versions.save(self.area.text, now_stamp())
            if n and (not self.router.persist()):
                self.flash = 'could not save'
                return
        except ConfigError as e:
            self.flash = str(e)[:70]
            return
        self.area.dirty = False
        self.flash = f'saved as version {n}' if n else 'same as the latest version'

class Router:

    def __init__(self, host):
        self.store = Store(host)
        raw = self.store.load('rules', {})
        raw = raw if isinstance(raw, dict) else {}
        self.versions = Versions(raw.get('versions'))
        st = raw.get('state')
        self.state = {k: v for k, v in (st if isinstance(st, dict) else {}).items() if isinstance(k, str) and KEY_RE.match(k) and isinstance(v, str) and (len(v) <= 40)}
        self.runlog = [x for x in (raw.get('runlog') if isinstance(raw.get('runlog'), list) else []) if isinstance(x, str)][-MAX_RUNLOG:]

    def persist(self) -> bool:
        return self.store.save('rules', {'versions': self.versions.dump(), 'state': self.state, 'runlog': self.runlog[-MAX_RUNLOG:]})

    def rules(self):
        try:
            return parse_rules(self.versions.latest())
        except ConfigError:
            return []

    def fire(self, event: str) -> list:
        self.state, trace = fire(self.rules(), self.state, event.strip().lower())
        self.runlog.append(f'{now_stamp()}  {event.strip().lower()[:40]}  ->  ' + '; '.join((t for k, t in trace if k in ('match', 'log')))[:120])
        self.runlog = self.runlog[-MAX_RUNLOG:]
        self.persist()
        return trace

def make_router(host, entry):
    r = Router(host)

    def fire_screen():

        def done(text):
            ev = text.strip().lower()
            if not EVENT_RE.match(ev):
                return ('push', Message('Not an event', ['Use letters, digits and : _ . - , for example enter:deep-work']))
            trace = r.fire(ev)
            lines = [f'{k:<6} {t}' for k, t in trace] + ['', 'State now:'] + [f'  {k} = {v}' for k, v in sorted(r.state.items())]
            return ('push', TextView(f'Fired {ev}', lines))
        return ('push', Prompt('Fire an event', 'Event name:', '', done))

    def versions_screen():
        v = r.versions
        lines = ['chain ok' if v.verify() else 'CHAIN BROKEN: a version was changed after it was saved', '']
        lines += [f"v{x['n']:<3} {x['at']}  {x['h'][:10]}  {len(x['text'])} chars" for x in reversed(v.items)] or ['(no versions yet)']

        def pick(text):
            if not re.fullmatch('\\d{1,6}', text.strip()):
                return ('push', Message('Not a version', ['Type a version number such as 2']))
            try:
                n = v.rollback(int(text), now_stamp())
                r.persist()
            except ConfigError as e:
                return ('push', Message('Not rolled back', [str(e)]))
            return ('push', Message('Rolled back', [f'Saved as version {n}.' if n else 'That is already the latest version.']))
        return ('push', Menu('Versions', [('Roll back to a version (saves a new one)', lambda: ('push', Prompt('Roll back', 'Version number:', '', pick))), ('Show the list', lambda: ('push', TextView('Versions', lines)))], [f"  {len(v.items)} version{('s' if len(v.items) != 1 else '')}"]))

    def state_screen():
        lines = [f'{k} = {v}' for k, v in sorted(r.state.items())] or ['(empty)']
        return ('push', TextView('State', lines))

    def reset():
        r.state = {}
        r.persist()
        return ('push', Message('State cleared', ['The rules and their versions are untouched.']))
    return Menu('Rule Router', [('Edit the rules (Ctrl-S saves a version)', lambda: ('push', RuleEditor(r))), ('Fire an event', fire_screen), ('Show the state', state_screen), ('Run log', lambda: ('push', TextView('Run log', list(reversed(r.runlog)) or ['(nothing yet)']))), ('Versions and rollback', versions_screen), ('Clear the state', lambda: ('push', Confirm('Clear all state keys?', reset, 'Clear'))), ('Rule syntax', lambda: ('push', TextView('Rule syntax', RULES_HELP)))], ["  Event, condition, action rules over this app's own state."])
