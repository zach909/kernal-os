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
_PATTERNS = [('email', '[\\w.+-]+@[\\w-]+(?:\\.[\\w-]+)+'), ('url', 'https?://[^\\s<>\\"\')]+'), ('phone', '(?<!\\d)(?:\\+?\\d{1,3}[ .-]?)?\\(?\\d{3}\\)?[ .-]?\\d{3}[ .-]?\\d{4}(?!\\d)'), ('date', '\\b\\d{4}-\\d{2}-\\d{2}\\b|\\b\\d{1,2}/\\d{1,2}/\\d{2,4}\\b'), ('money', '[$€£]\\s?\\d[\\d,]*(?:\\.\\d{1,2})?'), ('ipv4', '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b'), ('hashtag', '(?<!\\w)#[A-Za-z]\\w+'), ('mention', '(?<!\\w)@[A-Za-z]\\w+')]

def extract(text: str) -> list:
    out = []
    for name, rx in _PATTERNS:
        found = sorted(set((m.group(0).strip() for m in re.finditer(rx, text))))
        if found:
            out.append(f'{name} ({len(found)}): ' + '; '.join(found[:15]))
    return out or ['nothing recognised']
_WEASEL = 'very really quite basically actually just maybe perhaps somewhat fairly literally simply'.split()

def writing_check(text: str) -> list:
    out = []
    for i, s in enumerate(sentences(text), 1):
        n = len(s.split())
        if n > 30:
            out.append(f'sentence {i}: long ({n} words) - consider splitting')
        if re.search('(?i)\\b(?:is|are|was|were|been|being|be)\\s+\\w+ed\\b(?:\\s+by\\b)?', s):
            out.append(f'sentence {i}: possible passive voice')
    ws = re.findall("[A-Za-z']+", text.lower())
    for a, b in zip(ws, ws[1:]):
        if a == b and a not in ('that', 'had'):
            out.append(f"repeated word: '{a} {b}'")
    weasel = Counter((w for w in ws if w in _WEASEL))
    if weasel:
        out.append('filler words: ' + ', '.join((f'{k}×{v}' for k, v in weasel.most_common())))
    adv = [w for w in ws if w.endswith('ly') and len(w) > 5 and (w not in _WEASEL)]
    if len(adv) > max(3, len(ws) // 40):
        out.append(f'many adverbs ({len(adv)}): ' + ', '.join(sorted(set(adv))[:6]))
    return out or ['no issues found by these (simple) checks']
SEED_GLOSSARY = {'es': {'hello': 'hola', 'goodbye': 'adiós', 'thank you': 'gracias', 'please': 'por favor', 'yes': 'sí', 'no': 'no', 'good morning': 'buenos días', 'good night': 'buenas noches', 'water': 'agua', 'food': 'comida', 'house': 'casa', 'friend': 'amigo', 'where is': 'dónde está', 'how much': 'cuánto cuesta'}, 'fr': {'hello': 'bonjour', 'goodbye': 'au revoir', 'thank you': 'merci', 'please': "s'il vous plaît", 'yes': 'oui', 'no': 'non', 'good morning': 'bonjour', 'good night': 'bonne nuit', 'water': 'eau', 'food': 'nourriture', 'house': 'maison', 'friend': 'ami', 'where is': 'où est', 'how much': 'combien'}, 'de': {'hello': 'hallo', 'goodbye': 'auf wiedersehen', 'thank you': 'danke', 'please': 'bitte', 'yes': 'ja', 'no': 'nein', 'good morning': 'guten morgen', 'good night': 'gute nacht', 'water': 'wasser', 'food': 'essen', 'house': 'haus', 'friend': 'freund', 'where is': 'wo ist', 'how much': 'wie viel kostet'}}

def glossary_translate(text: str, glossary: dict) -> tuple[str, list]:
    """Longest-match phrase substitution, case-preserving. This is a glossary
    lookup, not machine translation; unknown words are listed, not guessed."""
    keys = sorted(glossary, key=len, reverse=True)
    if not keys:
        return (text, [])
    rx = re.compile('\\b(' + '|'.join((re.escape(k) for k in keys)) + ')\\b', re.I)

    def sub(m):
        t = glossary[m.group(0).lower()]
        return t.capitalize() if m.group(0)[:1].isupper() else t
    out = rx.sub(sub, text)
    unknown = sorted({w for w in re.findall("[A-Za-z']+", rx.sub(' ', text).lower()) if w not in STOP})
    return (out, unknown)
