from __future__ import annotations
import qnum
import re
from ui import ListNav, Message, Prompt, Screen, TextInput, TextView, wrap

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
PLAN_STEPS = {'system.report': {}, 'security.check': {}, 'packages.list': {}, 'audit.verify': {}, 'norestart.status': {}, 'activity.feed': {'n': (1, 200)}}
PLAN_MAX_STEPS = 8
PLAN_MAX_BYTES = 20000
_PLAN_TEXT = re.compile('^[^\\x00-\\x1f\\x7f\\u200e\\u200f\\u202a-\\u202e\\u2066-\\u2069]{1,80}$')

class PlanRefused(Exception):
    pass

def _no_decimal(text):
    raise PlanRefused('a plan holds whole numbers only')

def check_plan(raw: str) -> dict:
    """An outside agent's plan, checked: {"agent", "title", "steps": [{"service", "args"}]}. Raises PlanRefused."""
    if not isinstance(raw, str) or len(raw.encode('utf-8', 'replace')) > PLAN_MAX_BYTES:
        raise PlanRefused(f'a plan is text of at most {PLAN_MAX_BYTES} bytes')
    try:
        doc = qnum.jloads(raw, parse_float=_no_decimal, parse_constant=_no_decimal)
    except PlanRefused:
        raise
    except ValueError:
        raise PlanRefused('not valid JSON') from None
    if not isinstance(doc, dict) or set(doc) - {'agent', 'title', 'steps'}:
        raise PlanRefused('a plan is an object with agent, title and steps only')
    title, agent = (doc.get('title'), doc.get('agent', 'an agent'))
    if not isinstance(title, str) or not _PLAN_TEXT.match(title):
        raise PlanRefused('title: 1 to 80 plain characters')
    if not isinstance(agent, str) or not _PLAN_TEXT.match(agent):
        raise PlanRefused('agent: 1 to 80 plain characters')
    steps = doc.get('steps')
    if not isinstance(steps, list) or not 1 <= len(steps) <= PLAN_MAX_STEPS:
        raise PlanRefused(f'steps: 1 to {PLAN_MAX_STEPS}')
    out = []
    for i, st in enumerate(steps, 1):
        if not isinstance(st, dict) or set(st) - {'service', 'args'}:
            raise PlanRefused(f'step {i}: an object with service and args only')
        name, args = (st.get('service'), st.get('args', {}))
        if name not in PLAN_STEPS:
            raise PlanRefused(f'step {i}: {str(name)[:40]!r} is not a read-only service a plan may use')
        if not isinstance(args, dict) or set(args) - set(PLAN_STEPS[name]):
            raise PlanRefused(f'step {i}: arguments not allowed for {name}')
        for k, v in args.items():
            lo, hi = PLAN_STEPS[name][k]
            if type(v) is not int or not lo <= v <= hi:
                raise PlanRefused(f'step {i}: {k} must be a whole number from {lo} to {hi}')
        out.append({'service': name, 'args': dict(args)})
    return {'agent': agent, 'title': title, 'steps': out}

def _flat(v, prefix='', out=None, limit=60):
    """Any answer as short "key: value" lines, at most ``limit`` of them."""
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if isinstance(v, dict):
        for k, x in v.items():
            _flat(x, f'{prefix}{k}.', out, limit)
    elif isinstance(v, list):
        if not v:
            out.append(f"{prefix.rstrip('.')}: (none)")
        for i, x in enumerate(v[:20]):
            _flat(x, f'{prefix}{i}.', out, limit)
    else:
        out.append(f"{prefix.rstrip('.')}: {_s(v, 120)}")
    return out[:limit]

def _step_line(st) -> str:
    return st['service'] + ''.join((f' {k}={v}' for k, v in st['args'].items()))

class PlanView(Screen):
    """One checked plan: nothing has run. Enter runs it step by step; each step asks your password in the OS's prompt."""

    def __init__(self, host, plan, source):
        self.host, self.plan, self.source = (host, plan, source)
        self.title = 'Agent Bridge  plan'
        self.help = 'Enter run it, step by step (password each step)   Esc discard'

    def render(self, w, h):
        p = self.plan
        lines = [f"From  : {p['agent']} (what it calls itself; KOS cannot check that)", f"Plan  : {p['title']}", f'File  : {self.source}', '', 'Steps (read-only; nothing has run yet):']
        lines += [f'  {i}. {_step_line(st)}' for i, st in enumerate(p['steps'], 1)]
        lines += ['', "Each step asks for your password in the OS's own prompt. Say no to any step and the rest", 'does not run. The agent gets nothing back from KOS: the answers are shown here, to you.']
        return lines[:h]

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'enter':
            return ('push', TextView('Agent Bridge  results', self.run()))
        return None

    def run(self):
        """The answers, with the outcome on the first line so it is seen before any scrolling."""
        body, n = ([], len(self.plan['steps']))
        for i, st in enumerate(self.plan['steps'], 1):
            body.append(f'{i}. {_step_line(st)}')
            try:
                data = ask(self.host, st['service'], **st['args'])
            except Refused as e:
                return [f'Stopped: steps {i + 1} to {n} did not run.' if i < n else 'Stopped at the last step.', f"{self.plan['agent']}: {self.plan['title']}", ''] + body + [f'   refused: {e}']
            body += ['   ' + l for l in _flat(data, limit=24)] + ['']
        return ['Done: every step ran with your password.', f"{self.plan['agent']}: {self.plan['title']}", ''] + body

def make_agent_bridge(host, entry=None):

    def opened(path):
        path = path.strip()
        if not path:
            return None
        try:
            d = ask(host, 'files.read', path=path, limit=PLAN_MAX_BYTES)
        except Refused as e:
            return message('Agent Bridge', [f'Could not read the plan: {e}'])
        if d.get('binary') or d.get('shown', 0) < d.get('size', 0):
            return message('Agent Bridge', ['Refused: a plan is a text file of at most 20,000 bytes.', 'Nothing ran.'])
        try:
            plan = check_plan('\n'.join(d.get('lines', [])))
        except PlanRefused as e:
            return message('Agent Bridge', [f'Refused: {e}', '', 'Nothing ran. The plan was not kept.'])
        return ('push', PlanView(host, plan, path))
    intro = ['', 'An AI agent outside KOS (a program you run, such as a coding agent) cannot act in KOS. It can', 'only write a plan: a JSON file of at most eight read-only steps, for example', '  {"agent": "my-agent", "title": "Check the machine",', '   "steps": [{"service": "security.check"}, {"service": "activity.feed", "args": {"n": 10}}]}', '', 'Allowed steps: ' + ', '.join(sorted(PLAN_STEPS)) + '.', '', 'o  open a plan file (reading it asks your password)']

    class Bridge(Screen):
        title = 'Agent Bridge'
        help = 'o open a plan file   Esc quit'

        def render(self, w, h):
            out = []
            for l in intro:
                out += wrap(l, w - 2) if l else ['']
            return out[:h]

        def key(self, k):
            if k == 'o':
                return ('push', Prompt('Agent Bridge', 'Plan file:', '', opened))
            if k == 'escape':
                return ('quit', None)
            return None
    return Bridge()
