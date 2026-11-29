from __future__ import annotations
import qnum
import re
from collections import Counter, defaultdict

def threats(log: str) -> list:
    lines = log.split('\n')
    out = []
    fails = Counter((m.group(1) for l in lines if (m := re.search('(?i)failed (?:password|login|auth)\\w*.*?(\\d+\\.\\d+\\.\\d+\\.\\d+)', l))))
    for ip, n in fails.items():
        if n >= 5:
            out.append(('HIGH', f'brute force: {n} failed logins from {ip}'))
    ports: dict = defaultdict(set)
    for l in lines:
        m = re.search('SRC=(\\d+\\.\\d+\\.\\d+\\.\\d+).*?DPT=(\\d+)', l) or re.search('(\\d+\\.\\d+\\.\\d+\\.\\d+).*?(?:port|dpt)[= ](\\d+)', l, re.I)
        if m:
            ports[m.group(1)].add(m.group(2))
    for ip, ps in ports.items():
        if len(ps) >= 10:
            out.append(('HIGH', f'port scan: {ip} touched {len(ps)} ports'))
    web = [("(?i)(union\\s+select|or\\s+1=1|'--|sleep\\(\\d+\\))", 'SQL injection attempt'), ('(?i)<script|javascript:|onerror=', 'XSS attempt'), ('\\.\\./\\.\\./|%2e%2e%2f', 'path traversal'), ('(?i)(;|\\|)\\s*(cat|wget|curl|nc|bash)\\s', 'command injection'), ('(?i)sqlmap|nikto|nmap|masscan', 'scanner user-agent')]
    for rx, label in web:
        hits = [i + 1 for i, l in enumerate(lines) if re.search(rx, l)]
        if hits:
            out.append(('MEDIUM' if label == 'scanner user-agent' else 'HIGH', f'{label}: {len(hits)} line(s), first at line {hits[0]}'))
    su = [i + 1 for i, l in enumerate(lines) if re.search('(?i)sudo:.*COMMAND=|session opened for user root', l)]
    if su:
        out.append(('LOW', f'privileged commands: {len(su)} line(s), first at line {su[0]}'))
    order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
    return [f'[{s}] {m}' for s, m in sorted(out, key=lambda x: order[x[0]])] or ['no rule matched']
