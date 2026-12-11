# Wazuh: reglas y configuración

| Fichero | Para qué |
|---|---|
| `local_rules.xml` | Reglas propias (IDs 100100–100399) sobre el decodificador JSON integrado |
| `ossec-localfile.xml` | Bloque `<localfile>` para leer `/var/log/soc/soc.jsonl` |

Estado: escritas y comprobadas **solo con `scripts/check_rules.py`** (regex y jerarquía). Pendiente de probar en Wazuh con `wazuh-logtest`.
