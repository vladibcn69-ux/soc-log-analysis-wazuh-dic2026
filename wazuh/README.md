# Wazuh: reglas y configuración

| Fichero | Para qué |
|---|---|
| `local_rules.xml` | Reglas propias (IDs 100100–100399) sobre el decodificador JSON integrado |
| `ossec-localfile.xml` | Bloque `<localfile>` para leer `/var/log/soc/soc.jsonl` |

De las 59 reglas, **51 generan alerta** y 8 son estructurales (nivel 0): no alertan, sirven de padre a las demás y hacen posible la correlación.

Estado: comprobadas con `scripts/check_rules.py` (regex y jerarquía), validadas en el servidor con `wazuh-analysisd -t` y probadas una a una con `wazuh-logtest`. La ingesta completa del log produjo 301 alertas del grupo `soc_lab`; evidencias en `evidencias/wazuh/`.
