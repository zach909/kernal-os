from __future__ import annotations
import qnum
import re
from qnum import qdiv as div
from ui import Editor, Message, Screen, Store, TextView
MAX_TEXT = 200
BIG = 10 ** 12

def clean(s, n: int=MAX_TEXT) -> str:
    """Printable text only (control characters dropped), bounded."""
    return ''.join((c for c in s if c.isprintable()))[:n].strip() if isinstance(s, str) else ''

def fr(v, default=qnum.Q(0)) -> qnum.Q:
    """A stored number as an exact Fraction; anything odd (empty, text, NaN, huge) is `default`."""
    try:
        x = qnum.Q(str(v).strip().replace(',', ''))
    except (ValueError, ZeroDivisionError, TypeError):
        return default
    return x if abs(x) <= BIG else default

def rnd(x: qnum.Q) -> int:
    """Round half up to a whole number (exact)."""
    return (x * 2 + 1) // 2 if x >= 0 else -((-x * 2 + 1) // 2)

def parse_series(text: str) -> list:
    """Whole or fractional numbers separated by spaces, commas or newlines; 'label value' lines use the last token."""
    out = []
    if not isinstance(text, str) or len(text) > 20000:
        raise ValueError('too much text: give at most 500 numbers')
    for line in clean_lines(text):
        tok = re.split('[,\\s]+', line.strip())
        for t in [tok[-1]] if len(tok) > 1 and (not re.fullmatch('[-\\d./]+', tok[0])) else tok:
            if t:
                v = fr(t, None)
                if v is None:
                    raise ValueError(f'not a number: {t[:20]}')
                out.append(v)
    if not 1 <= len(out) <= 500:
        raise ValueError('give between 1 and 500 numbers')
    return out

def clean_lines(text):
    return [clean(l, 20000) for l in (text or '').splitlines()[:600] if clean(l, 20000)]

def trend_report(xs, window: int=3) -> list:
    n = len(xs)
    window = max(1, min(window, n))
    ma = [div(sum(xs[i - window + 1:i + 1]), window) for i in range(window - 1, n)]
    hi, lo = (max(xs), min(xs))
    out = [f'points {n}   first {xs[0]}   last {xs[-1]}   high {hi} (#{xs.index(hi) + 1})   low {lo} (#{xs.index(lo) + 1})', f'mean {div(sum(xs), n)}   total change {xs[-1] - xs[0]}' + (f'   growth {rnd(div((xs[-1] - xs[0]) * 100, xs[0]))}%' if xs[0] != 0 else '')]
    out.append(f'direction: ' + ('rising' if xs[-1] > xs[0] else 'falling' if xs[-1] < xs[0] else 'flat') + f'   up steps {sum((b > a for a, b in zip(xs, xs[1:])))}  down steps {sum((b < a for a, b in zip(xs, xs[1:])))}')
    out += ['', f'index (first point = 100) and {window}-point moving average:']
    span = hi - lo
    for i, x in enumerate(xs[:60]):
        idx = rnd(div(x * 100, xs[0])) if xs[0] != 0 else 0
        bar = '#' * (1 + (rnd(div((x - lo) * 30, span)) if span else 15))
        out.append(f'  {i + 1:>3} {str(x):>10} idx {idx:>5} {bar}')
    if len(xs) > 60:
        out.append(f'  ... {len(xs) - 60} more point(s) not drawn')
    out += ['', 'moving average: ' + ', '.join((str(m) for m in ma[:30]))]
    return out

def _trend(host, e):
    st = Store(host)

    def run(ed):
        try:
            return ('push', TextView('Trend report', trend_report(parse_series(ed.area.text))))
        except ValueError as err:
            return ('push', Message('Trend Analyzer', [str(err)]))

    def saved(text):
        st.save('series', text[:20000])
    text = st.load('series', '')
    return Editor('Trend Analyzer', text if isinstance(text, str) else '', saved, extra_keys={'ctrl-r': run}, hint='Ctrl-R analyse   one number per line or comma separated')
