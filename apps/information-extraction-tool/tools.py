from __future__ import annotations
import qnum
import re
_PATTERNS = [('email', '[\\w.+-]+@[\\w-]+(?:\\.[\\w-]+)+'), ('url', 'https?://[^\\s<>\\"\')]+'), ('phone', '(?<!\\d)(?:\\+?\\d{1,3}[ .-]?)?\\(?\\d{3}\\)?[ .-]?\\d{3}[ .-]?\\d{4}(?!\\d)'), ('date', '\\b\\d{4}-\\d{2}-\\d{2}\\b|\\b\\d{1,2}/\\d{1,2}/\\d{2,4}\\b'), ('money', '[$€£]\\s?\\d[\\d,]*(?:\\.\\d{1,2})?'), ('ipv4', '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b'), ('hashtag', '(?<!\\w)#[A-Za-z]\\w+'), ('mention', '(?<!\\w)@[A-Za-z]\\w+')]

def extract(text: str) -> list:
    out = []
    for name, rx in _PATTERNS:
        found = sorted(set((m.group(0).strip() for m in re.finditer(rx, text))))
        if found:
            out.append(f'{name} ({len(found)}): ' + '; '.join(found[:15]))
    return out or ['nothing recognised']
