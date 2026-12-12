# Evidencias de pruebas y carga en Wazuh

| Fichero | Qué muestra |
|---|---|
| `2026-12-11_volodymyr_wazuh-reglas-config-ok.png` | `git pull` trae el conversor y las reglas corregidos; `wazuh-analysisd -t` acepta las 58 reglas sin error. |
| `2026-12-11_volodymyr_wazuh-error-campo-estatico.png` | Error inicial de `wazuh-analysisd -t`: «Failure to read rule 100126. Field 'srcip' is static» (campos estáticos usados en `<field>`). |
| `2026-12-11_volodymyr_wazuh-ossec-log-error-y-correccion.png` | `ossec.log`: la carga fallida por el campo estático (17:05) y, tras la corrección, la carga correcta de las reglas (17:15). |
| `2026-12-11_volodymyr_wazuh-logtest-log4shell.png` | `wazuh-logtest` sobre una línea de prueba: decodificador `json`, `srcip` relleno, regla 100111 (Log4Shell/JNDI), MITRE T1190. |
| `2026-12-11_volodymyr_wazuh-logtest-4-reglas.png` | `wazuh-logtest` sobre 4 líneas más: 100110 (web normal), 100302 (SSH, contraseña fallida), 100322 (firewall, conexión saliente a puerto 4444), 100252 (`purge_logs`). |
| `2026-12-11_volodymyr_wazuh-logcollector-soc-jsonl.png` | Bloque `localfile` añadido a `ossec.conf`; `wazuh-logcollector -t` correcto; el log confirma `Analyzing file: '/var/log/soc/soc.jsonl'`. |
| `2026-12-11_volodymyr_wazuh-replay-599-alertas-291.png` | Primera reproducción del log (599 líneas) con las reglas sin corregir: 291 alertas del grupo `soc_lab`. |
| `2026-12-11_volodymyr_wazuh-git-clone-hash-lf.png` | Primer `git clone` en `wazuh-server`: el SHA-256 del log no coincide con el original (`bb1efd6f…` vs `fa321238…`) por la conversión de fin de línea CRLF→LF de git; corregido después con `.gitattributes`. |
| `2026-12-11_volodymyr_wazuh-log-hash-jsonl-599.png` | Tras la corrección: SHA-256 del log en el servidor = `fa321238…` (idéntico al original); conversión a 599 líneas JSON Lines. |
| `2026-12-11_volodymyr_wazuh-logtest-correlacion-ok.png` | `wazuh-logtest` tras corregir los fallos de correlación: 100210 (éxito tras fuerza bruta) en dos IP, 100217 (fatiga de MFA) y 3 alertas XSS (100120), incluida la variante `<script>` que antes no se detectaba. |
| `2026-12-11_volodymyr_wazuh-replay2-301-alertas.png` | Segunda reproducción (reglas ya corregidas): 599 líneas, 301 alertas del grupo `soc_lab` (291 + 7 XSS + 2 toma de cuenta + 1 fatiga de MFA). |
| `indexador-count-soc_lab-0.png` | Tras cambiar la contraseña de `admin`: el indexador devuelve `count: 0` para `rule.groups: soc_lab` pese a que `alerts.json` ya tenía las alertas; síntoma del 401 de Filebeat (keystore con la contraseña antigua). |
| `filebeat-401-log-1.png` | `filebeat` log (08:36Z–08:45Z): reintentos fallidos con `401 Unauthorized` al conectar con el indexador (intentos 8 a 19), tras el cambio de contraseña de `admin`. |
| `filebeat-401-log-2.png` | `filebeat` log (08:45Z–08:55Z): mismos errores `401 Unauthorized` (intentos 19 a 31); el cosechador de `alerts.json` se cierra por `close_inactive` y se reabre, pero la publicación sigue fallando. |
| `filebeat-401-log-3.png` | `filebeat` log (08:56Z–09:04Z): los `401 Unauthorized` continúan (intentos 32 a 43); filebeat sigue activo pero sin poder publicar, antes de actualizar el keystore. |
| `replay3-599-lineas-filebeat-activo.png` | Tercer replay (2026-12-12, 08:49:09Z–08:49:42Z) con Filebeat ya activo tras la corrección del keystore: 599 líneas reenviadas. |
| `alerts-json-301-soc_lab.png` | `alerts.json` en el manager: las 301 alertas del grupo `soc_lab` están presentes (no se habían perdido; el problema era solo de ingesta al indexador). |
| `indexador-count-soc_lab-301.png` | Tras la corrección del keystore y el tercer replay: el indexador devuelve `count: 301` para `rule.groups: soc_lab`, igualando `alerts.json`. |
| `discover-301-soc_lab.png` | Discover con `rule.groups: soc_lab` tras corregir el keystore de Filebeat: 301 eventos indexados, concentrados en el replay de las 09:49 (hora de Madrid). |
| `overview-threat-hunting-301.png` | Threat Hunting (Dashboard), ventana 09:49:00-09:50:00: 301 alertas totales, 24 de nivel 12 o superior, evolución por nivel y top 10 de técnicas MITRE. |
| `cadena-a-discover-28-alertas.png` | Cadena A en Discover (`data.srcip`: 203.0.113.250 o 198.51.100.250): 28 alertas; purga de logs (100252), creación de usuario administrador (100253), auditoría desactivada (100251) y acción administrativa desde IP externa (100254). |
| `cadena-a-discover-28-alertas-scroll.png` | Continuación de la cadena A: el resto de las 28 alertas, en su mayoría escaneo web con user-agent de herramienta de ataque (100127) desde 203.0.113.250. |
| `cadena-b-discover-16-alertas.png` | Cadena B en Discover (`data.srcip`: 198.51.100.77, 203.0.113.77 o 10.10.20.15): 16 alertas; webshell subida (100231), path traversal con respuesta 200 (100122), conexión saliente a puerto de shell inversa / C2 (100322) e inicio de sesión correcto tras fuerza bruta (100210). |
| `cadena-b-discover-16-alertas-scroll.png` | Continuación de la cadena B: intentos fallidos de inicio de sesión (100211) y alerta de credential stuffing (100212) desde 198.51.100.77. |
| `mitre-attack-dashboard.png` | Módulo MITRE ATT&CK (Dashboard), misma ventana: tácticas principales (Discovery, Initial Access, Credential Access, Persistence, Defense Evasion) y técnicas (Network Service Discovery, Exploit Public-Facing Application, Brute Force, File and Directory Discovery, Password Guessing). |

Reglas corregidas tras estas pruebas: campos estáticos de Wazuh (`srcip`, `dstip`, `action`, `user`), entidades XML no decodificadas por el parser (`&lt;` → `\x3c`), regla 100217 sin `if_sid` y regla 100210 rediseñada. Detalle completo en `Bitacora.md` (2026-12-11) y `docs/decisiones.md`.

Las 301 alertas de la segunda pasada están exportadas en `evidencias/wazuh/alertas_replay2.jsonl` y son la base de `clasificacion.md`.
