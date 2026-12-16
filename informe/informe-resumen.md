---
title: "Análisis de un log multiservicio con Wazuh"
subtitle: "Resumen de la práctica — diciembre de 2026"
author: "Volodymyr Osebchuk (@vladibcn69-ux) · Supervisor: David"
date: "Ironhack · Ciberseguridad · Segunda parte de la práctica"
lang: es
---

# 1. El encargo

Cargar un registro de distintos servicios en un sistema de monitorización de seguridad a elección propia y, desde la posición de analista SOC, distinguir tres cosas: los **ataques reales**, los **intentos que no causaron daño** y los **falsos positivos**.

El material de partida es un fichero de 599 líneas que recoge dos horas de actividad (10 de diciembre de 2026, 08:00–09:57 UTC) de cinco servicios: Apache, Nginx, la aplicación, `sshd` y el cortafuegos.

# 2. Cómo se hizo

Se eligió **Wazuh 4.14.11**, desplegado en una máquina virtual propia junto a una estación de análisis con Kali Linux.

El registro usa un formato propio que los decodificadores integrados no reconocen, de modo que se escribió un conversor (`scripts/log2jsonl.py`) que lo normaliza a JSON Lines conservando la hora original de cada evento y la línea íntegra, y que se detiene ante cualquier línea desconocida para que nada se descarte en silencio.

Sobre esa base se escribieron **59 reglas propias** —51 con nivel de alerta y 8 estructurales—, agrupadas por tipo de ataque, que distinguen el intento del éxito según el código de respuesta y que correlacionan eventos entre sí: fuerza bruta seguida de acceso correcto, fatiga de MFA, password spraying, barrido de puertos. Cada regla se verificó individualmente con `wazuh-logtest` antes de la carga completa.

La reproducción del registro generó **301 alertas**, que se revisaron una por una contrastándolas siempre con las líneas originales, no solo con la alerta.

# 3. Resultados

| Clasificación | Nº |
|---|---|
| Ataques reales (con impacto) | **16** |
| Intentos sin daño | **17** |
| Falsos positivos | **6** |

De las 301 alertas, **24 son de nivel 12 o superior** y contienen todos los momentos decisivos del ataque. 223 llevan técnica MITRE ATT&CK asignada; las tácticas predominantes son Discovery (98), Initial Access (62) y Credential Access (54), con presencia puntual pero crítica de Persistence, Defense Evasion, Command and Control y Exfiltration.

# 4. Las dos cadenas de ataque

**Cadena A — toma del panel de administración.** A las 08:34 una dirección externa acierta la contraseña de `admin` en el undécimo intento con la herramienta Hydra. Una hora después vuelve con un navegador normal, exporta la base de clientes (**48 210 registros, 5,8 MB**), crea una segunda cuenta de administrador llamada `support_svc` y desactiva el registro de auditoría. A las 09:55, **otra dirección** entra con esa cuenta recién creada y purga los registros del sistema. Lo que une ambos tramos no es la red, sino la cuenta: `support_svc` no existía antes de las 09:34:14.

**Cadena B — de credenciales robadas a canal de mando y control.** A las 09:16 una dirección prueba credenciales de doce usuarios distintos, un intento por usuario, y acierta con dos. Ocho minutos después, **otra dirección** entra como `marta`, sube un fichero llamado `avatar.php.jpg` que se declara como imagen pero empieza por `<?php`, lo ejecuta para lanzar órdenes en el servidor, lee el fichero de configuración con las claves de la aplicación y descarga un binario. A las 09:24:31 el cortafuegos permite una conexión **saliente** del servidor al puerto 4444 del atacante: shell inversa establecida. Desde la subida del fichero hasta el canal de mando transcurren **veinticuatro segundos**.

A ambas se suma un acceso `root` por SSH tras nueve intentos de contraseña en veinte segundos. El servidor `10.10.20.15` debe considerarse comprometido.

# 5. Hallazgos principales

- **La detección funcionó; la respuesta no existió.** La primera alerta se generó a las 08:34:11, una hora antes del robo de datos. El fallo no fue de la herramienta.
- **Los controles existían pero con el umbral mal puesto.** El límite de peticiones bloqueó correctamente la segunda y la tercera oleada de fuerza bruta, pero la primera —diez intentos— fue suficiente para acertar.
- **El bloqueo por cuenta es ciego ante el credential stuffing.** Doce usuarios con un intento cada uno: ninguna cuenta llegó a dos fallos, así que nada se bloqueó, y cayeron dos cuentas reales.
- **Un solo evento de cortafuegos decide la clasificación.** El intento de Log4Shell de las 09:05 no produjo ninguna conexión saliente y se clasificó como intento sin daño; la cadena B sí la produjo y pasó a compromiso confirmado.
- **La evidencia indirecta reconstruye lo que el registro no dice.** El registro no contiene cuerpos de respuesta, pero dos ataques separados por una hora obtuvieron respuestas de exactamente 2 210 bytes por vías distintas: ambos leyeron `/etc/passwd`.
- **Los falsos positivos no se deben a reglas mal escritas,** sino a contexto que el registro no contiene: tickets de escaneo, roles de usuario, aprobaciones de cambio.

# 6. Recomendaciones prioritarias

1. **Aislar y reconstruir el servidor comprometido** y rotar todas las credenciales y claves que contenía; eliminar la cuenta `support_svc`.
2. **Bajar el umbral de bloqueo a tres intentos y bloquear también por dirección de origen**, no solo por cuenta.
3. **Validar los ficheros subidos por su contenido real** e impedir su ejecución en el directorio de subidas.
4. **Denegar por defecto el tráfico saliente de los servidores** hacia Internet.
5. **Crear la regla de «misma cuenta desde otra dirección»:** es la única que habría detectado ambas cadenas en su punto de inflexión, a los ocho y a los veinte minutos respectivamente.

El informe técnico desarrolla veinticuatro recomendaciones en tres horizontes, incluidas seis reglas de detección nuevas.

# 7. Conclusión

El ejercicio confirma algo que suele repetirse en los informes de incidentes reales: el ataque no fue sofisticado y la tecnología de detección hizo su trabajo. Lo que faltó fue un procedimiento que convirtiera esas alertas en acción. Veinticuatro alertas de máxima gravedad en dos horas son perfectamente atendibles por una sola persona, y atenderlas habría bastado para cortar el incidente antes del robo de datos.

Durante el propio análisis se produjeron además tres incidencias instructivas —un fichero alterado por el control de versiones, un servicio «activo» que llevaba veinte horas sin publicar nada y un gestor que no arrancó tras una parada—, ninguna de las cuales dio un mensaje de error visible. Quedan documentadas porque son exactamente el tipo de fallo silencioso que lleva a conclusiones equivocadas con total confianza.

# Documentación completa

| Documento | Contenido |
|---|---|
| `informe/informe-tecnico.md` | Informe técnico, 12 apartados: metodología, reglas, resultados, cadenas de ataque con cronología, incidencias y recomendaciones |
| `informe/informe-administrativo.md` | Informe para dirección: impacto en el negocio, obligaciones del RGPD, plan de acción y riesgo residual |
| `clasificacion.md` | Tabla maestra: los 39 incidentes clasificados uno a uno, con evidencia y reglas |
| `Bitacora.md` | Registro diario del trabajo y de las decisiones |
| `wazuh/local_rules.xml` | Las 59 reglas propias |
| `scripts/` | Conversor, comprobador de reglas y script de reproducción |
| `evidencias/` | Capturas de todas las fases del trabajo |

Repositorio: `https://github.com/vladibcn69-ux/soc-log-analysis-wazuh-dic2026`
