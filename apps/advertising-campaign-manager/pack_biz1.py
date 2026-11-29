from __future__ import annotations
import qnum
from collections import defaultdict
from records import Data, RecordList, RecordForm
from specs import R

def _n(v) -> qnum.Q:
    try:
        return qnum.Q(v)
    except (TypeError, ValueError):
        return qnum.Q(0, 1)

def _money(x) -> str:
    return f'{x:,.2f}'

def ads_report(items) -> list:
    ch = defaultdict(lambda: defaultdict(qnum.Q))
    for r in items:
        c = ch[str(r.get('channel') or 'other')]
        for k in ('budget', 'spend', 'impressions', 'clicks', 'conversions', 'revenue'):
            c[k] += _n(r.get(k))
    rows = []
    for name, c in ch.items():
        roas = qnum.qdiv(c['revenue'], c['spend']) if c['spend'] else qnum.Q(0, 1)
        rows.append((roas, name, c))
    out = ['CHANNELS RANKED BY ROAS', f"  {'channel':<10} {'spend':>11} {'revenue':>11} {'ROAS':>6} {'CTR%':>6} {'CPC':>7} {'CPA':>8}"]
    for roas, name, c in sorted(rows, key=lambda x: (-x[0], x[1])):
        ctr = qnum.qdiv(100 * c['clicks'], c['impressions']) if c['impressions'] else 0
        cpc = qnum.qdiv(c['spend'], c['clicks']) if c['clicks'] else 0
        cpa = qnum.qdiv(c['spend'], c['conversions']) if c['conversions'] else 0
        out.append(f"  {name:<10} {_money(c['spend']):>11} {_money(c['revenue']):>11} {roas:>6.2f} {ctr:>6.2f} {cpc:>7.2f} {cpa:>8.2f}")
    over = [r for r in items if _n(r.get('spend')) > _n(r.get('budget'))]
    return out + ['', f'OVER BUDGET: {len(over)}'] + [f"  {r.get('campaign')}: spent {_money(_n(r.get('spend')))} of {_money(_n(r.get('budget')))}" for r in over]
ADS = R('ads', 'Campaigns', 'campaign', 'campaign*; channel: choice(search|social|display|video|email|affiliate|other)=other; status: choice(planned|active|paused|done)=planned; budget: money*=0; spend: money*=0; impressions: number*=0; clicks: number*=0; conversions: number*=0; revenue: money*=0; ctr: number; cpc: money; cpa: money; roas: number; flag', calc=('ctr=IF(impressions>0,ROUND(clicks/MAX(impressions,0.000001)*100,2),0)', 'cpc=IF(clicks>0,ROUND(spend/MAX(clicks,0.000001),2),0)', 'cpa=IF(conversions>0,ROUND(spend/MAX(conversions,0.000001),2),0)', 'roas=IF(spend>0,ROUND(revenue/MAX(spend,0.000001),2),0)', 'flag=IF(spend>budget,"OVER BUDGET","ok")'), status='status', done=('done',), amount='spend', group='channel', list_cols=('campaign', 'channel', 'spend', 'roas', 'flag'), report=ads_report, report_label='Channel ranking')

def _single(spec):
    return lambda host, e: _titled(RecordList(Data(host, spec)), e.title)

def _titled(r, title):
    r.title = title
    return r
