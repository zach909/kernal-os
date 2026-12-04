from __future__ import annotations
import qnum
from records import Data, RecordList
from specs import R
from ui import Editor, Message, Prompt, Store, TextView, bar, table, today

def num(s, lo=-qnum.Q(1000000000, 1), hi=qnum.Q(1000000000, 1)):
    """Text -> finite float in [lo, hi], else None."""
    try:
        v = qnum.Q(str(s).strip())
    except (TypeError, ValueError):
        return None
    return v if qnum.isfinite(v) and lo <= v <= hi else None

def ndm_report(items):
    """Expired retention, missing consent and totals. Tolerates missing or odd fields."""
    now = today()
    exp = [r for r in items if str(r.get('retention_until') or '') and str(r['retention_until']) < now]
    nocon = [r for r in items if r.get('consent') != 'yes']

    def n(r, k):
        v = num(r.get(k), 0, qnum.Q(1000000000, 1))
        return v or qnum.Q(0, 1)
    hrs = qnum.qdiv(sum((n(r, 'duration_min') for r in items)), 60)
    return ['EXPIRED RETENTION (delete or review):'] + [f"  {r.get('session', '?')}  {r.get('subject', '?')}  until {r['retention_until']}  at {r.get('location') or '?'}" for r in exp[:200]] + (['  none'] if not exp else []) + ['', 'CONSENT NOT RECORDED AS YES:'] + [f"  {r.get('session', '?')}  {r.get('subject', '?')}  consent={r.get('consent') or 'unset'}" for r in nocon[:200]] + (['  none'] if not nocon else []) + ['', f"Totals: {len(items)} session(s), {hrs:.1f} h, {len({r.get('subject') for r in items})} subject(s)", 'Pseudonyms only. Stored unencrypted: KOS has no encryption yet.']
SPEC_NDM = R('neural', 'Neural Data Manager', 'session', 'session*; subject*; consent: choice(yes|no|unknown)=unknown; consent_date: date; device; sample_rate_hz: number; channels: number; duration_min: number; tags: tags; location; retention_until: date; notes: long', list_cols=('session', 'subject', 'consent', 'retention_until'), due='retention_until', blurb="Pseudonym only, never a real name. Stored unencrypted in this app's vault.", report=ndm_report, report_label='Retention, consent, totals')

def make_ndm(host, entry):
    return RecordList(Data(host, SPEC_NDM))
