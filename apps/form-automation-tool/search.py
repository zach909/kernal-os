from __future__ import annotations
import qnum
import re
from collections import Counter
_WORD = re.compile("[\\w'-]+", re.U)
STOP = set('a an and are as at be by for from has have in is it its of on or that the this to was were will with'.split())

def tokens(text: str) -> list:
    return [w for w in (m.group(0).lower().strip("'-") for m in _WORD.finditer(text)) if w and w not in STOP]

class Index:

    def __init__(self, docs: dict[str, str] | None=None):
        self.docs: dict[str, str] = {}
        self.tf: dict[str, Counter] = {}
        self.df: Counter = Counter()
        self.len: dict[str, int] = {}
        for k, v in (docs or {}).items():
            self.add(k, v)

    def add(self, key: str, text: str) -> None:
        if key in self.docs:
            self.remove(key)
        t = tokens(text)
        self.docs[key], self.tf[key], self.len[key] = (text, Counter(t), len(t))
        for w in self.tf[key]:
            self.df[w] += 1

    def remove(self, key: str) -> None:
        for w in self.tf.pop(key, {}):
            self.df[w] -= 1
            if self.df[w] <= 0:
                del self.df[w]
        self.docs.pop(key, None)
        self.len.pop(key, None)

    def search(self, query: str, limit: int=20) -> list:
        """-> [(key, score, snippet)] best first. Prefix match on the last term."""
        q = tokens(query)
        if not q or not self.docs:
            return []
        n = len(self.docs)
        avg = qnum.qdiv(sum(self.len.values()), n) or qnum.Q(1, 1)
        out = []
        for key, tf in self.tf.items():
            score = qnum.Q(0, 1)
            for i, term in enumerate(q):
                terms = [term]
                if i == len(q) - 1:
                    terms += [w for w in tf if w.startswith(term) and w != term]
                for t in terms:
                    f = tf.get(t, 0)
                    if not f:
                        continue
                    idf = qnum.log(1 + qnum.qdiv(n - self.df[t] + qnum.Q(1, 2), self.df[t] + qnum.Q(1, 2)))
                    score += qnum.qdiv(idf * f * qnum.Q(11, 5), f + qnum.Q(6, 5) * (qnum.Q(1, 4) + qnum.qdiv(qnum.Q(3, 4) * self.len[key], avg)))
            if score > 0:
                out.append((key, score, snippet(self.docs[key], q)))
        out.sort(key=lambda x: -x[1])
        return out[:limit]

def snippet(text: str, q: list, width: int=70) -> str:
    low = text.lower()
    best = min((low.find(t) for t in q if low.find(t) >= 0), default=0)
    s = max(0, best - width // 3)
    return ('…' if s else '') + ' '.join(text[s:s + width].split())
