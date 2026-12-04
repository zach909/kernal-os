from __future__ import annotations
import qnum
import re
from search import tokens
from ui import Editor, ListNav, Message, Screen, Store, TextInput, TextView, wrap
BOT_SAMPLE = 'intent greet\npatterns: hello | hi | good morning\nreply: Hello! How can I help?\n\nintent hours\npatterns: opening hours | when are you open | what time do you close\nreply: We are open 9:00-17:00, Monday to Friday.\n\nintent order\npatterns: i want to order | place an order | buy\nslots: name | item\nreply: Thanks {name}, one {item} is on its way.\n\nfallback: Sorry, I did not understand. Try asking about hours or placing an order.\n'

def parse_bot(text: str) -> dict:
    intents, fallback, cur = ([], 'Sorry, I did not understand.', None)
    for raw in text.split('\n'):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        k, _, v = line.partition(' ') if line.startswith('intent ') else line.partition(':')
        k, v = (k.strip().lower(), v.strip())
        if k == 'intent':
            cur = {'name': v, 'patterns': [], 'reply': '', 'slots': []}
            intents.append(cur)
        elif k == 'fallback':
            fallback = v
        elif cur is not None and k == 'patterns':
            cur['patterns'] = [p.strip() for p in v.split('|') if p.strip()]
        elif cur is not None and k == 'reply':
            cur['reply'] = v
        elif cur is not None and k == 'slots':
            cur['slots'] = [p.strip() for p in v.split('|') if p.strip()]
    return {'intents': intents, 'fallback': fallback}

def match_intent(bot: dict, utterance: str) -> tuple[dict | None, qnum.Q]:
    ut = set(tokens(utterance))
    low = utterance.lower()
    best, score = (None, qnum.Q(0, 1))
    for it in bot['intents']:
        for p in it['patterns']:
            pt = set(tokens(p))
            if not pt:
                continue
            s = qnum.Q(1, 1) if p.lower() in low else qnum.qdiv(len(pt & ut), len(pt | ut)) * (qnum.Q(1, 1) if len(pt & ut) >= min(2, len(pt)) else qnum.Q(2, 5))
            if s > score:
                best, score = (it, s)
    return (best, score) if score >= qnum.Q(1, 2) else (None, score)

class BotConsole(Screen):
    """Edit the bot (Ctrl-E), talk to it, see what it could not answer."""

    def __init__(self, host, title: str, slots: bool=True):
        self.host, self.title, self.st = (host, title, Store(host))
        self.src = self.st.load('bot', BOT_SAMPLE)
        self.log = [('bot', 'Say something. Ctrl-E edits the bot, Ctrl-A shows analytics.')]
        self.inp = TextInput()
        self.state: dict | None = None
        self.stats = self.st.load('stats', {'hits': {}, 'unhandled': []})
        self.slots_on = slots
        self.help = 'Enter send   ^E edit bot   ^A analytics   ^X reset chat'

    def render(self, w, h):
        out = []
        for who, t in self.log[-40:]:
            ls = wrap(t, w - 8)
            out += [f'{who:>4}: {ls[0]}'] + ['      ' + x for x in ls[1:]]
        return out[-(h - 3):] + ['', 'you> ' + self.inp.render()]

    def reply(self, text: str) -> str:
        bot = parse_bot(self.src)
        if self.state:
            st = self.state
            st['vals'][st['slots'][st['i']]] = text
            st['i'] += 1
            if st['i'] < len(st['slots']):
                return f"What is the {st['slots'][st['i']]}?"
            self.state = None
            return re.sub('\\{(\\w+)\\}', lambda m: st['vals'].get(m.group(1), m.group(0)), st['it']['reply'])
        it, score = match_intent(bot, text)
        if not it:
            self.stats['unhandled'] = (self.stats['unhandled'] + [text])[-100:]
            self.st.save('stats', self.stats)
            return bot['fallback']
        self.stats['hits'][it['name']] = self.stats['hits'].get(it['name'], 0) + 1
        self.st.save('stats', self.stats)
        if self.slots_on and it['slots']:
            self.state = {'it': it, 'slots': it['slots'], 'i': 0, 'vals': {}}
            return f"What is the {it['slots'][0]}?"
        return re.sub('\\{(\\w+)\\}', '\\1', it['reply'])

    def key(self, k):
        if k == 'enter' and self.inp.value.strip():
            t = self.inp.value.strip()
            self.inp = TextInput()
            self.log += [('you', t), ('bot', self.reply(t))]
        elif k == 'ctrl-e':
            return ('push', Editor('Bot definition', self.src, on_save=self.save, hint='intent/patterns/reply/slots/fallback'))
        elif k == 'ctrl-a':
            hits = self.stats['hits']
            return ('push', TextView('Analytics', ['Intent hits:'] + [f'  {n}: {c}' for n, c in sorted(hits.items(), key=lambda x: -x[1])] + ['', 'Not understood (add patterns for these):'] + [f'  - {u}' for u in self.stats['unhandled'][-20:]]))
        elif k == 'ctrl-x':
            self.log, self.state = ([('bot', 'reset')], None)
        elif k == 'escape':
            return ('quit',)
        else:
            self.inp.key(k)

    def save(self, t):
        self.src = t
        self.st.save('bot', t)
