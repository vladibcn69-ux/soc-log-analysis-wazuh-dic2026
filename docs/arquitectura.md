# Arquitectura del laboratorio

## Componentes
| Máquina | Rol | Software |
|---|---|---|
| `wazuh-server` (VirtualBox, OVA oficial) | Servidor de seguridad | Wazuh 4.14.11 (Amazon Linux 2023, `dnf`): manager + indexer + dashboard; 192.168.56.105, 8 GB RAM, 4 CPU |
| Kali Linux (VirtualBox) | Estación del analista | Navegador → `https://192.168.56.105`; SSH hacia `wazuh-server` |
| Anfitrión Windows 11 | Hipervisor y control de versiones | VirtualBox, Git |

Red: `wazuh-server` con dos adaptadores — Host-only (`eth1`, 192.168.56.105) para el laboratorio y NAT (`eth0`) para Internet. La VM Ubuntu 192.168.56.104 es de la práctica anterior (crAPI) y no pertenece a este proyecto.

## Flujo de datos
```
log original (datos/)
   └─ scripts/log2jsonl.py (normaliza a JSON Lines, conserva la hora original en log_time)
        └─ /var/log/soc/soc.jsonl en Ubuntu (scripts/replay.sh lo rellena)
             └─ Wazuh manager (decodificador JSON integrado + reglas propias, wazuh/local_rules.xml)
                  └─ indexer ─ dashboard ◄── navegador en Kali (analista)
```

## Por qué este diseño
- **Wazuh mediante la OVA oficial y no instalado a mano:** Ubuntu 26.04 no está en la lista de sistemas soportados de Wazuh 4.14; la OVA evita depender del instalador asistido sobre un SO no soportado. Detalle en `docs/decisiones.md`.
- **Kali solo como puesto de análisis:** mantiene la separación servidor/analista de un SOC real y reutiliza la VM ya existente.
- **Script de preparación (`log2jsonl.py`):** el log usa un prefijo propio (hora + servicio) delante de formatos mixtos (acceso web, sshd, `clave=valor` de la aplicación, cortafuegos). Los decodificadores integrados de Wazuh no lo reconocen directamente. El script lo convierte a JSON (una línea = un evento) para usar el decodificador JSON integrado, conserva la hora original en `log_time` (Wazuh usa por defecto la hora de ingesta) y la línea original en `raw`. Se detiene si encuentra una línea que no reconoce. Detalle en `docs/decisiones.md`.
- **Reglas propias (`wazuh/local_rules.xml`):** detección por tipo de ataque, distinción intento/éxito (por código de respuesta) y correlación (fallos seguidos de éxito, fatiga de MFA, password spraying, escaneo de puertos).

## Recursos
Recomendación oficial para 1–25 agentes: 4 vCPU, 8 GiB RAM, 50 GB. `wazuh-server` se importó con 8 GB RAM y 4 CPU, conforme a esa recomendación.
