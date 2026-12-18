# Bitácora

Formato: fecha · qué se hizo · decisiones · bloqueos.

## 2026-12-10
- Tras la llamada con David se reciben dos tareas, a elegir y en formato individual: (1) pentest de caja blanca de PayESW, (2) análisis de un log de varios servicios en un sistema a elegir.
- Se recibe el fichero de log `2026-12-10T080001Zlog25458841.txt` (686 líneas, ventana 08:00–09:57 UTC).
- Decisión: empezar por la tarea del log (rol SOC); PayESW solo si queda tiempo. Entrega y forma: igual que la práctica anterior; fecha por confirmar con David.
- Decisión: SIEM = Wazuh (gratuito, interfaz clara). Servidor en Ubuntu Server, estación de análisis en Kali (ver `docs/arquitectura.md`).
- Se crea este repositorio con la estructura, la arquitectura y el registro de decisiones.
- Pendiente: instalar Wazuh, preparar el log (`scripts/`), decodificadores y reglas (`wazuh/`).
- Repositorio publicado en GitHub (rama `main`); `Las tareas/` (material PayESW bajo NDA) excluida mediante `.gitignore`.
- Preparación (sin Wazuh todavía): `scripts/log2jsonl.py` convierte las 599 líneas del log a JSON Lines sin descartar ninguna (hora original en `log_time`); `wazuh/local_rules.xml` con 58 reglas (7 de correlación); `scripts/check_rules.py` evalúa las reglas no correlacionadas contra el log como comprobación previa de regex.
- Pendiente: instalar Wazuh en Ubuntu, probar las reglas con `wazuh-logtest`, ingerir con `scripts/replay.sh`, ajustar la correlación y clasificar en `clasificacion.md`.
- Primer intento de instalación de Wazuh 4.14 (`wazuh-install.sh -a`) en Ubuntu 26.04.1 (SO fuera de la lista oficial): **falló** al instalar `wazuh-dashboard` (error de dpkg con aviso de disco lleno) y el instalador revirtió manager, indexer y Filebeat. Estado verificado: sin paquetes de Wazuh, servicios `inactive`. Evidencias en `evidencias/preparacion/`.
- Diagnóstico: 12 GB libres tras el fallo, inodos al 17 %, sin errores de I/O ni OOM en el kernel; la cadena "No space left" aparece una vez en `/var/log/wazuh-install.log`. Causa exacta todavía por confirmar. Antes de reintentar: `apt clean`, vigilar `df -h /` durante la instalación y usar `-o` (sobrescribir restos).
- Preparación previa a Wazuh ya hecha: Nessus no estaba en el servidor Ubuntu (estaba en Kali; se retira de allí); Docker deshabilitado en el arranque con contenedores de crAPI detenidos pero intactos.
- Segundo intento (`wazuh-install.sh -a -o`, en `tmux`): mismo fallo en `wazuh-dashboard` (`cannot copy extracted data ... failed to write`) y nuevo rollback completo. Pruebas de descarte: escritura de 6,3 GB (`/dev/zero`) y 3 GB (`/dev/urandom`) sin errores, 12 GB libres, inodos al 17 %, sin errores de I/O ni OOM en el kernel. Instalación manual del paquete `wazuh-dashboard` 4.14.11 con `apt` (repositorio oficial): **correcta** (1,1 GB desempaquetados). Conclusión provisional: no es falta de espacio real; el fallo aparece solo dentro del instalador asistido sobre Ubuntu 26.04 (SO no soportado oficialmente).
- Opciones para continuar (decisión pendiente): (a) instalación por componentes en la VM actual; (b) VM nueva con Ubuntu Server 24.04 LTS (SO soportado por Wazuh 4.14). Debian y Fedora tampoco figuran en la lista oficial.
- Decisión: probar primero la **VM oficial de Wazuh (OVA 4.14.11, Amazon Linux 2023)** en VirtualBox; si no funciona, Ubuntu Server 24.04 LTS. Imagen descargada y verificada (SHA-512 correcto; evidencia en `evidencias/preparacion/`). Importación y configuración (VMSVGA, red Host-only, cambio de contraseñas por defecto) previstas para 2026-12-11.

## 2026-12-11
- Verificada la suma SHA-512 de `wazuh-4.14.11.ova`: `True`.
- Importada la OVA en VirtualBox como VM `wazuh-server` (8 GB RAM, 4 CPU, gráficos VMSVGA con 32 MB y sin aceleración 3D); adaptador Host-only (192.168.56.105) + NAT para acceso a Internet.
- Acceso por SSH desde Kali y cambio de la contraseña del usuario del sistema operativo.
- Comprobados los tres servicios (`wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`: `active`) y las versiones (`4.14.11-1` en los tres).
- Sistema actualizado con `sudo dnf upgrade --exclude='wazuh*' -y` y reiniciado.
- Acceso al panel con las credenciales por defecto; la cuenta del panel (`admin`) es independiente de la cuenta del sistema operativo.
- Cambio de la contraseña de `admin` del panel con `wazuh-passwords-tool.sh`, tras rechazos iniciales por la política de caracteres (solo se admiten `. * + ? -` como símbolo); reinicio de `wazuh-dashboard` y comprobación de acceso con la nueva contraseña.
- Overview antes/después del cambio: `0 / 0 / 5 / 56` y `0 / 0 / 5 / 70` (critical/high/medium/low). El recuento es una ventana móvil de 24 h con eventos del propio servidor (agente `000`); el análisis del log se filtrará siempre por el grupo `soc_lab`.
- Siguiente paso: instalar `git` en `wazuh-server`, clonar este repositorio, generar el JSONL, instalar las reglas, probar con `wazuh-logtest` y reproducir el log con `scripts/replay.sh`.
- `wazuh-analysisd -t` rechazó `soc_lab_rules.xml`: «Failure to read rule 100126. Field 'srcip' is static».
- Causa: `srcip`, `dstip`, `action` y `user` son campos estáticos de Wazuh y no se pueden usar en `<field>`.
- Corrección: el conversor añade `src_scope`/`dst_scope`, renombra `action`→`admin_action` y `user`→`username`; las reglas usan esos campos y `<same_srcip />` para la correlación.
- Comprobado con `check_rules.py`: los aciertos no cambian.
- Pendiente: repetir `wazuh-analysisd -t` y `wazuh-logtest` en `wazuh-server`.
- `wazuh-logtest`: 5 líneas de prueba (web, Log4Shell, SSH, firewall `:4444`, `purge_logs`) disparan las reglas esperadas (100110, 100111, 100302, 100322, 100252); `-q` suprime toda la salida al usarlo con tubería.
- Bloque `localfile` añadido y `logcollector` analizando `/var/log/soc/soc.jsonl`.
- Replay: 599 líneas → 291 alertas `soc_lab`; correlación que funcionó: 100212, 100214, 100301, 100303, 100324.
- Discrepancias encontradas y corregidas: XSS con `<script` no detectado (entidad `&lt;` no decodificada por Wazuh → `\x3c`; mismo caso `&amp;` en 100123 → `\x26`); 100217 (fatiga MFA) nunca se evaluaba sobre APPROVED (sin `if_sid`) → nueva regla 100222 como padre; 100210 no disparó → rediseñada según la regla 40112 de Wazuh (éxito desde una IP con alerta previa de fuerza bruta 100212, sin `frequency`); `check_rules.py` ahora ordena hermanas por nivel como Wazuh y coincide con los recuentos reales.
- Pendiente: verificar con `wazuh-logtest` y repetir la ingesta.
- Verificado con `wazuh-logtest` tras la corrección: 100210 dispara en dos IP (172.16.50.21 y 198.51.100.77, éxito tras fuerza bruta), 100217 dispara en 203.0.113.199 (fatiga de MFA) y las 3 variantes de XSS (incluida `<script>`) disparan 100120. Confirmado también en `git pull`+`sha256sum` que el log en el servidor ya coincide con el original (`fa321238…`) tras el `.gitattributes`.
- Segunda reproducción del log (reglas corregidas), desde las 17:56:40 UTC: 599 líneas → **301 alertas** `soc_lab` (291 de la primera pasada + 7 XSS que antes se perdían + 2 de toma de cuenta 100210 + 1 de fatiga de MFA 100217). Correlación: 100212 ×3, 100214 ×2, 100210 ×2, 100217, 100301, 100303, 100324 ×2 (100214 y 100324 saltaron dos veces porque Wazuh correla por hora de ingesta, no por `log_time`; no afecta al total).
- Alertas de la segunda pasada exportadas a `evidencias/wazuh/alertas_replay2.jsonl` (301 líneas) y usadas como base de `clasificacion.md`: clasificación completa de las 301 alertas en **16 ataques reales, 17 intentos sin daño y 6 falsos positivos**, con dos cadenas de ataque identificadas (fuerza bruta de `admin` → exportación de usuarios → cuenta `support_svc` → purga de logs; credential stuffing de `marta` → webshell `avatar.php.jpg` → conexión saliente al puerto 4444).
- Pendiente: capturas del panel (Threat Hunting, MITRE ATT&CK, niveles) para el informe; redacción del informe técnico y administrativo; presentación y glosario. Fecha de entrega confirmada: viernes 18 de diciembre. Se descarta por ahora la tarea 1 (PayESW); posible trabajo posterior de autoestudio/portfolio.

## 2026-12-12
- Incidente de ingesta: tras cambiar la contraseña de `admin`, Filebeat se quedó con la contraseña antigua en su keystore y recibía `401 Unauthorized` del indexador; último documento indexado antes del fallo: 2026-12-11T13:44Z. Consecuencia: las alertas de `soc_lab` no llegaban a Discover aunque `alerts.json` sí las tenía (confirmado; no se habían perdido).
- Corrección: `filebeat keystore add password --stdin --force` con la contraseña correcta y reinicio del servicio.
- Tercer replay (2026-12-12, 08:49:09Z–08:49:42Z): el indexador devolvió `count: 301` para `rule.groups: soc_lab`, igualando el recuento de `alerts.json` de la segunda pasada.
- Evidencias en `evidencias/wazuh/`: `indexador-count-soc_lab-0.png`, `filebeat-401-log-1.png`, `filebeat-401-log-2.png`, `filebeat-401-log-3.png`, `replay3-599-lineas-filebeat-activo.png`, `alerts-json-301-soc_lab.png`, `indexador-count-soc_lab-301.png`.
- Capturas del panel para el informe, todas con la ventana del tercer replay (09:49:00-09:50:00, hora de Madrid): Discover con las 301 alertas, Threat Hunting (301 totales, 24 de nivel 12 o superior), cadena A (28 alertas), cadena B (16 alertas) y el módulo MITRE ATT&CK. Guardadas en `evidencias/wazuh/`.
- Pendiente: informe técnico, informe administrativo, presentación y glosario de defensa.
- Estructura del informe técnico acordada (12 apartados), guardada en `informe/README.md`. Próxima sesión: lunes, redacción del informe.

## 2026-12-14
- Tras el arranque de la VM, `wazuh-manager` quedó en `failed` (`Result: timeout`): systemd no esperó el arranque completo y terminó el proceso. Resuelto con `systemctl stop` + `wazuh-control stop` + `systemctl start`. Comportamiento conocido: comprobar `systemctl is-active wazuh-manager` tras encender la máquina.
- Redactado el informe técnico completo (12 apartados) en `informe/informe-tecnico.md`: resumen ejecutivo, metodología, arquitectura, reglas propias, resultados (301 alertas), cadenas de ataque A y B con cronología, otros hallazgos, falsos positivos, incidencias del análisis, 24 recomendaciones y anexos.
- Redactado el informe administrativo (`informe/informe-administrativo.md`): resumen del incidente sin detalle técnico, impacto en el negocio con las obligaciones del RGPD (48 210 registros, plazo de 72 h), cronología resumida, estado actual, plan de acción en tres horizontes, punto pendiente de confirmación (F-06) y riesgo residual.
- Redactada la versión reducida para la entrega (`informe/informe-resumen.md`, 3 páginas): encargo, método, cifras, las dos cadenas, seis hallazgos, cinco recomendaciones prioritarias y guía de la documentación completa.
- Generados los PDF de los tres informes con pandoc + xelatex (técnico 23 páginas, administrativo 5, resumen 3) y añadidos al repositorio para que puedan leerse sin renderizar el markdown.
- Pendiente: presentación y visual HTML interactivo de las cadenas de ataque (previsto para el 15/12).

## 2026-12-15
- Al arrancar la VM, `wazuh-manager` volvió a quedar en `failed` (`Result: timeout`); resuelto con el mismo procedimiento del día anterior (`systemctl stop` + `wazuh-control stop` + `systemctl start`). Confirmado como comportamiento recurrente tras parada larga.
- Estructura de la presentación acordada: 12 diapositivas para 10 minutos más 2 de reserva, con la lógica del trabajo al principio (3 diapositivas) y el resto dedicado a las cadenas de ataque.
- Presentación generada en `informe/presentacion.pdf` (22 diapositivas, mismo diseño que la del proyecto crAPI): encargo, método, laboratorio, reglas, cifras y línea temporal del incidente; después, cada cadena de ataque con una diapositiva de resumen y cinco de detalle paso a paso, con el registro original, las reglas que dispararon y la lectura del hecho; cierra con los huecos de detección, las conclusiones y los entregables.
- Descartadas las dos diapositivas de reserva previstas: las incidencias del entorno de trabajo desvían la atención del análisis, y los detalles probatorios quedan ya integrados en las diapositivas de detalle de cada cadena.
- Inicio de la revisión final: repaso de las dos cadenas de ataque paso a paso y verificación de las cifras citadas en los informes.
- Pendiente para el 16-18/12: revisión de coherencia del repositorio, preparación de la defensa oral y entrega.

## 2026-12-16
- Revisión de coherencia del repositorio: verificación cruzada de las cifras entre `clasificacion.md`, los tres informes y la presentación; comprobación de que toda captura referenciada existe y de que toda captura existente está referenciada (37 de 37); numeración de incidentes completa (R-01…R-16, I-01…I-17, F-01…F-06) y todos los identificadores de regla citados presentes en `local_rules.xml`.
- Corregidos seis puntos del repositorio que seguían describiendo el trabajo como no realizado: (1) el estado final y (2) la descripción de la carpeta `informe/`, ambos en `README.md`; (3) `informe/README.md`; (4) `wazuh/README.md`; (5) `ALCANCE.md`, con la fecha de entrega ya confirmada; y (6) `evidencias/preparacion/README.md`.
- Añadido a `README.md` un apartado de resultado con las cifras principales y enlaces a la clasificación y a los informes.
- Precisada la cifra de reglas en los informes y en `wazuh/README.md`: 59 reglas propias, de las cuales 51 generan alerta y 8 son estructurales (nivel 0). Regenerados los PDF del informe técnico y del resumen.
- Corregida en el informe técnico la referencia abreviada `filebeat-401-log-1/2/3.png`, que no correspondía a ningún fichero real, por los tres nombres completos.
- Preparación de la defensa oral: repaso del guion diapositiva a diapositiva, comprobación de que cada cifra citada en la exposición coincide con la del informe técnico, y repaso de las respuestas a las preguntas previsibles sobre la elección de la herramienta, el método de clasificación de incidentes y las limitaciones del análisis.
- Pendiente para el 17-18/12: última revisión y entrega el viernes 18 de diciembre.

## 2026-12-17
- Limpieza del repositorio tras la fusión del PR #17: eliminadas las ocho ramas ya fusionadas (`bitacora/revision-final`, `evidencias/capturas-panel`, `evidencias/filebeat-401`, `informe/administrativo`, `informe/estructura`, `informe/presentacion`, `informe/resumen-y-pdf`, `revision/coherencia`). En `origin` queda únicamente `main`.
- Verificación de tres puntos del análisis directamente contra el registro original:
  - **Alcance de la desactivación de la auditoría (09:34:18).** El registro analizado siguió recogiendo eventos posteriores de la aplicación, incluida la propia purga de las 09:55:08. No existe en el registro ninguna línea que vuelva a activar la auditoría, en coherencia con la recomendación 4 del informe técnico.
  - **Decisiones del cortafuegos.** Diecisiete en total: dieciséis bloqueos de tráfico entrante durante el barrido de puertos de las 09:20 y una única conexión saliente permitida (09:24:31, puerto 4444). Confirma una política asimétrica —filtrado de entrada sin filtrado de salida—, en coherencia con la recomendación 12.
  - **Direccionamiento del registro.** Todas las direcciones externas pertenecen a los rangos que el RFC 5737 reserva para documentación (`203.0.113.0/24` y `198.51.100.0/24`); las internas, a los rangos privados del RFC 1918. No procede, por tanto, ninguna atribución del origen del ataque: el análisis se sostiene sobre el comportamiento observado.
- Los tres puntos confirman lo que ya consta en los informes; no ha hecho falta modificarlos.
- Pendiente para el 18/12: entrega.

## 2026-12-18
- **Entrega del trabajo.** Se entrega el repositorio `soc-log-analysis-wazuh-dic2026` con el análisis completo del registro multiservicio en Wazuh: el registro original y su suma SHA-256, los scripts de normalización, comprobación y reproducción, las 59 reglas propias, las 301 alertas exportadas, las capturas de cada fase, la clasificación de los 39 incidentes y los tres informes (técnico, administrativo y resumen) junto con la presentación.
- Exposición oral realizada en la fecha prevista.
- Estado final del repositorio: una sola rama `main`, sin ramas auxiliares ni pull requests abiertos; último commit `aeab993`.
- Con esta entrada se cierra la bitácora del trabajo.
