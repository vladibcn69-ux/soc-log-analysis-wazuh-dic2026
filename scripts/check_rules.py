#!/usr/bin/env python3
"""Evalua wazuh/local_rules.xml contra el JSONL SIN Wazuh (comprobacion previa de regex y jerarquia).

Limitaciones (honestas): implementa solo `if_sid`, `field` (pcre2, negate) y el orden de Wazuh entre reglas
hermanas (primero las de nivel mas alto; a igual nivel, orden del fichero).
Las reglas de correlacion (frequency/if_matched_sid) NO se evaluan: se listan aparte.
No sustituye a wazuh-logtest: es una red de seguridad para detectar regex rotas.

Uso: python3 scripts/check_rules.py soc.jsonl [wazuh/local_rules.xml] [--detalle]
"""
import collections, json, re, sys
import xml.etree.ElementTree as ET

args = [a for a in sys.argv[1:] if not a.startswith('--')]
detalle = '--detalle' in sys.argv
jsonl = args[0]
rules_xml = args[1] if len(args) > 1 else 'wazuh/local_rules.xml'

rules, order = {}, []
for r in ET.parse(rules_xml).getroot().iter('rule'):
    rid = r.get('id')
    d = dict(id=rid, level=int(r.get('level')), corr=r.get('frequency') is not None or r.find('if_matched_sid') is not None,
             parent=(r.findtext('if_sid') or '').strip() or None, decoded=r.findtext('decoded_as'),
             desc=(r.findtext('description') or '').strip(),
             fields=[(f.get('name'), re.compile(f.text), f.get('negate') == 'yes') for f in r.findall('field')])
    rules[rid] = d
    order.append(rid)


def match(rule, ev):
    for name, rx, neg in rule['fields']:
        v = ev.get(name)
        hit = v is not None and rx.search(str(v)) is not None
        if hit == neg:
            return False
    return True


def walk(parent, ev):
    for rid in sorted(order, key=lambda i: -rules[i]['level']):  # sorted es estable
        r = rules[rid]
        if r['corr'] or r['parent'] != parent:
            continue
        if match(r, ev):
            return walk(rid, ev) or r
    return None


events = [json.loads(l) for l in open(jsonl, encoding='utf-8')]
res = collections.defaultdict(list)
sin = []
for ev in events:
    root = next((r for r in (rules[i] for i in order) if r['decoded'] and match(r, ev)), None)
    hit = walk(root['id'], ev) if root else None
    if hit is None:
        sin.append(ev)
    else:
        res[hit['id']].append(ev)

print(f'{len(events)} eventos; {len(rules)} reglas ({sum(r["corr"] for r in rules.values())} de correlacion no evaluadas)\n')
print(f'{"ID":7} {"Niv":>3} {"N":>4}  Descripcion')
for rid in sorted(res, key=lambda i: (-rules[i]['level'], i)):
    print(f'{rid:7} {rules[rid]["level"]:>3} {len(res[rid]):>4}  {rules[rid]["desc"][:95]}')
    if detalle:
        for ev in res[rid]:
            print('          ', ev['log_time'][11:19], ev.get('srcip', ''), (ev.get('url') or ev.get('raw', ''))[:90])
if sin:
    print(f'\nSIN REGLA ({len(sin)}):')
    for ev in sin[:10]:
        print('  ', ev['raw'][:120])
unused = [i for i in order if not rules[i]['corr'] and i not in res and rules[i]['level'] > 0]
print('\nReglas hoja sin ningun acierto:', ', '.join(unused) or 'ninguna')
