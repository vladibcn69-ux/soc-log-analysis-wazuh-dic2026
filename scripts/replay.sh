#!/usr/bin/env bash
# Anade soc.jsonl a /var/log/soc/soc.jsonl poco a poco, para que el logcollector de Wazuh lo lea.
# Uso (en el servidor Wazuh): sudo bash scripts/replay.sh soc.jsonl [segundos_entre_lineas]
set -euo pipefail
src="${1:?uso: replay.sh soc.jsonl [pausa]}"
pause="${2:-0.05}"
dst=/var/log/soc/soc.jsonl
[ -f "$src" ] || { echo "no existe $src" >&2; exit 1; }
[ -f "$dst" ] || { echo "falta $dst: crealo antes y reinicia wazuh-manager (docs/entorno.md)" >&2; exit 1; }
n=0
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$dst"
  n=$((n+1))
  sleep "$pause"
done < "$src"
echo "$n lineas anadidas a $dst"
