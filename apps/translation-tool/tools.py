from __future__ import annotations
import qnum
import re
from search import STOP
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
