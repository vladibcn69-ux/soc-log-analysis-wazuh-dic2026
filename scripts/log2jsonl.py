#!/usr/bin/env python3
"""Convierte el log de practica (prefijo propio + varios formatos) en JSON Lines
para que Wazuh lo ingiera con su decodificador JSON integrado.

- Conserva la hora original en `log_time` (Wazuh usa la hora de ingesta por defecto).
- Conserva la linea original en `raw` (trazabilidad).
- Rechaza (exit 1) cualquier linea que no reconozca: nada se descarta en silencio.
- Solo libreria estandar. No modifica el fichero de entrada.

Uso:  python3 scripts/log2jsonl.py datos/<log>.txt -o soc.jsonl
"""
import argparse, collections, json, re, sys
from urllib.parse import unquote

PREFIX = re.compile(r'^(?P<t>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) (?P<svc>apache|nginx|app|sshd|firewall) (?P<rest>.*)$')
WEB = re.compile(r'^(?P<sip>[\d.]+):(?P<sport>\d+) (?P<src>[\d.]+) "(?P<m>\S+) (?P<url>\S+) (?P<proto>[^"]+)" '
                 r'(?P<st>\d{3}) (?P<b>\d+) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"$')
SSHD = re.compile(r'^(?P<sip>[\d.]+):(?P<sport>\d+) (?P<res>Failed|Accepted) password for (?P<inv>invalid user )?'
                  r'(?P<user>\S+) from (?P<src>[\d.]+) port (?P<port>\d+) ssh2$')
FW = re.compile(r'^(?P<act>DROP|ALLOW) src=(?P<src>[\d.]+) dst=(?P<dst>[\d.]+) proto=(?P<proto>\w+) dport=(?P<dport>\d+)$')
APP = re.compile(r'^(?P<cat>AUTH|SECURITY|ALERT|ADMIN) (?P<kv>.*)$')
KV = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')


# Campos que Wazuh trata como "estaticos" (srcip, dstip, action, user...) no se pueden usar en <field> de una regla.
# Se renombran los que chocan y se anade el ambito (internal/external) como campo dinamico propio.
RENAME = {'source': 'srcip', 'action': 'admin_action', 'user': 'username'}
PRIVATE = re.compile(r'^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)')


def scope(ip):
    return 'internal' if PRIVATE.match(ip) else 'external'


def decode_twice(s):
    return unquote(unquote(s))


def parse(line):
    m = PREFIX.match(line)
    if not m:
        return None
    t, svc, rest = m['t'], m['svc'], m['rest']
    d = {'log_time': t, 'service': svc}
    if svc in ('apache', 'nginx'):
        w = WEB.match(rest)
        if not w:
            return None
        d.update(srv_ip=w['sip'], srv_port=int(w['sport']), srcip=w['src'], http_method=w['m'], url=w['url'],
                 url_decoded=decode_twice(w['url']), http_proto=w['proto'], http_status=int(w['st']),
                 bytes=int(w['b']), referer=w['ref'], user_agent=w['ua'], category='WEB')
    elif svc == 'sshd':
        s = SSHD.match(rest)
        if not s:
            return None
        d.update(srv_ip=s['sip'], srv_port=int(s['sport']), category='SSH',
                 event='ssh_failed_password' if s['res'] == 'Failed' else 'ssh_accepted_password',
                 invalid_user=bool(s['inv']), username=s['user'], srcip=s['src'], srcport=int(s['port']))
    elif svc == 'firewall':
        f = FW.match(rest)
        if not f:
            return None
        d.update(category='FIREWALL', fw_action=f['act'], srcip=f['src'], dstip=f['dst'], proto=f['proto'], dport=int(f['dport']))
    else:  # app
        a = APP.match(rest)
        if not a:
            return None
        d['category'] = a['cat']
        for k, v in KV.findall(a['kv']):
            if v.startswith('"') and v.endswith('"'):
                v = v[1:-1].replace('\\"', '"')
            d[RENAME.get(k, k)] = v
        # el residuo (si lo hubiera) delataria un formato no previsto
        if KV.sub('', a['kv']).strip():
            return None
    if 'srcip' in d:
        d['src_scope'] = scope(d['srcip'])
    if 'dstip' in d:
        d['dst_scope'] = scope(d['dstip'])
    d['raw'] = line
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('entrada')
    ap.add_argument('-o', '--salida', default='soc.jsonl')
    a = ap.parse_args()
    ok, bad, stats = [], [], collections.Counter()
    with open(a.entrada, encoding='utf-8', newline='') as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip('\r\n')
            if not line.strip():
                continue
            d = parse(line)
            if d is None:
                bad.append((n, line))
            else:
                ok.append(d)
                stats[(d['service'], d['category'])] += 1
    if bad:
        for n, l in bad:
            print(f'LINEA NO RECONOCIDA {n}: {l}', file=sys.stderr)
        sys.exit(1)
    times = [d['log_time'] for d in ok]
    if times != sorted(times):
        print('AVISO: el log no esta en orden cronologico', file=sys.stderr)
    with open(a.salida, 'w', encoding='utf-8', newline='\n') as out:
        for d in ok:
            out.write(json.dumps(d, ensure_ascii=False, separators=(',', ':')) + '\n')
    print(f'{len(ok)} lineas -> {a.salida}  ({times[0]} .. {times[-1]})')
    for (svc, cat), c in sorted(stats.items()):
        print(f'  {svc:9s} {cat:9s} {c}')


if __name__ == '__main__':
    main()
