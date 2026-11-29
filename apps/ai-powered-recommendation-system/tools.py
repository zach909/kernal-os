from __future__ import annotations
import qnum
import csv
import io
from collections import Counter, defaultdict

def num(v):
    try:
        return qnum.Q(str(v).replace(',', '').strip())
    except ValueError:
        return None

def recommend(text: str, user: str='', k: int=5) -> list:
    """Item-based collaborative filtering over lines 'user,item,rating'."""
    R: dict = defaultdict(dict)
    for row in csv.reader(io.StringIO(text.strip())):
        if len(row) >= 3 and num(row[2]) is not None:
            R[row[0].strip()][row[1].strip()] = num(row[2])
    if not R:
        return ['enter ratings as lines: user,item,rating']
    users = sorted(R)
    user = user or users[0]
    if user not in R:
        return [f"unknown user; users: {', '.join(users)}"]
    items = sorted({i for r in R.values() for i in r})

    def sim(a, b):
        both = [(R[u][a], R[u][b]) for u in R if a in R[u] and b in R[u]]
        if not both:
            return qnum.Q(0, 1)
        na = qnum.sqrt(sum((x * x for x, _ in both)))
        nb = qnum.sqrt(sum((y * y for _, y in both)))
        return qnum.qdiv(sum((x * y for x, y in both)), na * nb) if na and nb else qnum.Q(0, 1)
    scores = {}
    for it in items:
        if it in R[user]:
            continue
        num_, den = (qnum.Q(0, 1), qnum.Q(0, 1))
        for seen, r in R[user].items():
            s = sim(it, seen)
            num_ += s * r
            den += abs(s)
        if den:
            scores[it] = qnum.qdiv(num_, den)
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])[:k]
    return [f'recommendations for {user}:'] + [f'  {i}  (predicted {s:.2f})' for i, s in ranked] if ranked else [f'nothing to recommend for {user} yet']
