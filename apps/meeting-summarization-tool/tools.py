from __future__ import annotations
import qnum
import re
from collections import Counter, defaultdict
from search import STOP, tokens

def sentences(text: str) -> list:
    return [s.strip() for s in re.split('(?<=[.!?])\\s+|\\n{2,}', text) if s.strip()]

def summarize(text: str, n: int=3) -> list:
    """Extractive: score sentences by the frequency of their content words."""
    ss = sentences(text)
    if len(ss) <= n:
        return ss
    freq = Counter(tokens(text))
    top = max(freq.values(), default=1)
    scored = []
    for i, s in enumerate(ss):
        ts = tokens(s)
        if not ts:
            continue
        sc = qnum.qdiv(sum((qnum.qdiv(freq[t], top) for t in ts)), qnum.power(len(ts), qnum.Q(3, 5))) + (qnum.Q(3, 10) if i == 0 else 0)
        scored.append((sc, i))
    keep = sorted((i for _s, i in sorted(scored, reverse=True)[:n]))
    return [ss[i] for i in keep]

def keywords(text: str, n: int=10) -> list:
    ts = tokens(text)
    c = Counter(ts)
    bi = Counter((f'{a} {b}' for a, b in zip(ts, ts[1:])))
    out = [(k, v * qnum.Q(3, 2)) for k, v in bi.items() if v > 1] + list(c.items())
    return [k for k, _v in sorted(out, key=lambda kv: -kv[1])[:n]]

def meeting(text: str) -> list:
    acts, decs, qs = ([], [], [])
    for raw in text.split('\n'):
        l = raw.strip(' -*\t')
        if not l:
            continue
        if re.search('(?i)\\b(action|todo|to-do|follow[- ]up)\\b\\s*[:\\-]?', l) or (re.search('(?i)\\b\\w+ (?:will|to|needs to|should)\\b.{4,}', l) and re.match('^[@A-Z]', l)):
            acts.append(l)
        elif re.search('(?i)\\b(decided|decision|agreed|approved|we will)\\b', l):
            decs.append(l)
        elif l.endswith('?'):
            qs.append(l)
    return ['ACTION ITEMS'] + [f'  [ ] {a}' for a in acts or ['(none found)']] + ['', 'DECISIONS'] + [f'  - {d}' for d in decs or ['(none found)']] + ['', 'OPEN QUESTIONS'] + [f'  ? {q}' for q in qs or ['(none found)']]
