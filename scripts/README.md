# Scripts

| Script | Función |
|---|---|
| `log2jsonl.py` | Convierte el log original a JSON Lines (hora original en `log_time`, línea original en `raw`). Se detiene si una línea no se reconoce. Solo librería estándar. |
| `check_rules.py` | Evalúa `wazuh/local_rules.xml` contra el JSONL sin Wazuh (regex y jerarquía; no evalúa correlación). No sustituye a `wazuh-logtest`. |
| `replay.sh` | En Ubuntu: añade el JSONL a `/var/log/soc/soc.jsonl` poco a poco para que Wazuh lo lea. |

```bash
python3 scripts/log2jsonl.py datos/2026-12-10T080001Zlog25458841.txt -o soc.jsonl
python3 scripts/check_rules.py soc.jsonl wazuh/local_rules.xml --detalle
```
