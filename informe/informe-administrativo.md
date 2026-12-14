# Informe administrativo — Incidente de seguridad del 10 de diciembre de 2026

**Práctica de diciembre de 2026 · Ironhack, Ciberseguridad (segunda parte)**
Autor: Volodymyr Osebchuk ([@vladibcn69-ux](https://github.com/vladibcn69-ux)) · Supervisor: David
Documento complementario del informe técnico (`informe/informe-tecnico.md`)

> Ejercicio académico. El registro analizado contiene datos sintéticos y rangos de direcciones reservados para documentación. Este informe está redactado como si el incidente fuera real, que es la forma en que resulta útil practicarlo.

---

## 1. Resumen del incidente

El 10 de diciembre de 2026, entre las 08:00 y las 09:57, la plataforma sufrió un ataque coordinado que terminó en el **compromiso completo de uno de sus dos servidores y en el robo de la base de datos de clientes**.

Los atacantes entraron por el camino más simple que existe: probar contraseñas hasta acertar. Lo consiguieron con ocho cuentas distintas, entre ellas la cuenta de administración de la plataforma y la cuenta de administrador del sistema operativo. A partir de ahí descargaron **48 210 registros de clientes**, se crearon una cuenta propia con permisos de administrador para poder volver cuando quisieran, desactivaron el registro de auditoría y, al terminar, borraron los registros del sistema para dificultar la investigación. En paralelo, un segundo grupo de acciones instaló un programa malicioso en el servidor y dejó abierta una conexión permanente hacia el exterior.

Dos datos resumen la situación mejor que cualquier otro. **El primero:** los sistemas de vigilancia sí detectaron el ataque, y lo hicieron a tiempo —la primera alerta se generó a las 08:34, una hora antes de que se produjera el robo de datos—. Lo que falló no fue la detección, sino que nadie actuó sobre esa alerta. **El segundo:** las dos puertas de entrada que hicieron posible todo lo demás son defectos conocidos y de corrección rutinaria: un bloqueo de cuenta que permitía demasiados intentos y un formulario de subida de ficheros que no comprobaba lo que recibía.

---

## 2. Impacto en el negocio

### 2.1 Datos de clientes

Se exportó la base completa de usuarios: **48 210 registros, 5,8 MB**. Debe asumirse que esa información está en manos de terceros y es irrecuperable.

Esto activa obligaciones legales inmediatas bajo el RGPD:

- **Notificación a la autoridad de control (AEPD) en un plazo máximo de 72 horas** desde que se tiene constancia de la brecha (artículo 33).
- **Comunicación a los afectados** si se concluye que la brecha entraña un alto riesgo para sus derechos y libertades (artículo 34). Dado el volumen y la naturaleza de los datos, esta conclusión es probable.
- **Registro interno de la brecha**, con independencia de si procede o no notificar.

La decisión sobre ambas notificaciones corresponde al responsable de protección de datos y debe tomarse con prioridad sobre cualquier tarea técnica, porque el plazo corre desde el momento en que se conoce el hecho.

### 2.2 Sistemas

El servidor `10.10.20.15` está comprometido con ejecución de código por parte del atacante, un programa descargado y un canal de comunicación activo. **No puede limpiarse: debe reconstruirse desde cero.** Mientras tanto, los servicios que aloja estarán degradados o fuera de línea.

Las claves de acceso a la base de datos, las claves de integración con servicios externos y los secretos de firma de sesiones de la aplicación fueron leídos por el atacante y **deben darse todos por comprometidos**. Su rotación afecta a cualquier integración que dependa de ellos.

### 2.3 Cuentas

Ocho cuentas quedaron comprometidas, entre ellas dos administrativas de la plataforma y la cuenta `root` del sistema. Además, los atacantes crearon una cuenta administrativa propia que sigue activa salvo que se elimine expresamente.

### 2.4 Capacidad de investigación

El registro de auditoría se desactivó y los registros del sistema se purgaron. Toda la reconstrucción del incidente ha sido posible gracias a una fuente de registro independiente que el atacante no alcanzó. Si esa fuente no hubiera existido —o hubiera estado en el mismo servidor—, la parte final del ataque sería hoy invisible.

### 2.5 Reputación y continuidad

Una brecha con notificación a clientes tiene coste reputacional directo, y el periodo de reconstrucción del servidor supone indisponibilidad planificada. Ambos efectos son consecuencia del incidente, no del trabajo de respuesta: posponer la respuesta no los reduce, los agrava.

---

## 3. Cronología resumida

| Hora | Hecho |
|---|---|
| 08:02 | Primera cuenta de administración comprometida, desde un equipo **de la red interna** |
| 08:12 – 08:21 | Otras dos cuentas comprometidas por el mismo método |
| 08:34 | La cuenta de administración cae también desde Internet. **El sistema genera su primera alerta** |
| 09:16 | Dos cuentas de empleados comprometidas con contraseñas filtradas de otros servicios |
| 09:18 | Acceso de administrador al sistema operativo por SSH |
| 09:24 | Programa malicioso instalado en el servidor; se abre una conexión hacia el exterior |
| 09:34 | **Descarga de la base de clientes**; se crea una cuenta de administrador y se desactiva la auditoría |
| 09:40 – 09:47 | Nuevas cuentas comprometidas; descarga masiva de informes internos |
| 09:55 | **Borrado de los registros del sistema** |

Entre la primera alerta (08:34) y el robo de los datos (09:34) transcurrió **una hora completa** sin que nadie interviniera.

---

## 4. Estado actual

| Aspecto | Estado |
|---|---|
| Alcance del incidente | **Determinado.** 16 ataques con impacto, 17 intentos sin daño y 6 alertas de actividad legítima, documentados uno a uno |
| Vía de entrada | **Identificada.** Contraseñas adivinadas y subida de ficheros sin validar |
| Servidor comprometido | **Identificado**, pendiente de aislamiento y reconstrucción |
| Datos afectados | **Cuantificados**: 48 210 registros de clientes e informes internos de 2020 a 2026 |
| Notificación RGPD | **Pendiente de decisión** del responsable de protección de datos |
| Cuentas comprometidas | **Identificadas** (ocho), pendientes de rotación de credenciales |
| Un punto sin cerrar | Tres acciones administrativas del 10/12 entre las 08:42 y las 08:54 solo pueden clasificarse si se confirma si existía un ticket de cambio que las amparara (ver apartado 6) |

---

## 5. Plan de acción

### 5.1 Inmediato — primeras 72 horas

| Acción | Responsable |
|---|---|
| Decidir y, en su caso, cursar la notificación a la AEPD y la comunicación a los afectados | Responsable de protección de datos |
| Aislar el servidor comprometido y planificar su reconstrucción | Sistemas |
| Eliminar la cuenta administrativa creada por el atacante y reactivar la auditoría | Sistemas |
| Rotar todas las credenciales y claves leídas por el atacante | Sistemas y Desarrollo |
| Cambiar las contraseñas de las ocho cuentas comprometidas y cerrar sus sesiones | Sistemas |
| Verificar si existía ticket de cambio para las acciones del apartado 6 | Responsable de la plataforma |

### 5.2 Corto plazo — dos semanas

| Acción | Efecto |
|---|---|
| Reducir a tres el número de intentos de contraseña permitidos y bloquear también por origen, no solo por cuenta | Cierra la vía de entrada de la mayoría de los incidentes |
| Deshabilitar el acceso remoto por contraseña al sistema operativo y sustituirlo por claves | Cierra la vía del acceso de administrador |
| Validar los ficheros subidos por su contenido real e impedir su ejecución | Cierra la vía del programa malicioso |
| Impedir que los servidores inicien conexiones hacia Internet salvo las necesarias | Habría cortado el canal de comunicación del atacante |
| Enviar los registros a un sistema externo de solo lectura | Impide que un atacante borre su rastro |
| Exigir autenticación en una ruta de la aplicación que hoy responde sin ella | Cierra una exposición de datos detectada durante el análisis |

### 5.3 Medio plazo — uno a tres meses

| Acción | Efecto |
|---|---|
| Revisión de seguridad del código de la aplicación | Seis de los ataques explotaron defectos del propio desarrollo |
| Segundo factor de autenticación con confirmación por número | Un atacante eludió el segundo factor insistiendo hasta que el usuario aceptó |
| Comprobación de permisos sobre cada dato al que se accede | Una cuenta sin privilegios pudo leer pedidos de otros clientes |
| Procedimiento de guardia sobre las alertas de máxima gravedad | Es la medida que convierte la detección, que ya funcionaba, en respuesta |
| Vigilancia de la propia cadena de registro | Durante el análisis se detectó que un fallo silencioso puede dejar la plataforma sin vigilancia sin avisar |

---

## 6. Punto pendiente de confirmación

Entre las 08:42 y las 08:54 del 10 de diciembre se registraron tres acciones administrativas —exportación de usuarios, cambio de configuración y creación de una cuenta— realizadas desde un equipo de la red interna de la oficina.

Pueden ser trabajo legítimo de un administrador. Pero la cuenta utilizada ya estaba comprometida desde las 08:02, y una de las tres acciones es la misma que los atacantes ejecutarían a las 09:34.

**La diferencia es relevante:** si existe un ticket de cambio que ampare esas acciones, se trata de actividad normal. Si no existe, el incidente comenzó casi una hora antes de lo establecido y su alcance debe revisarse. Esta comprobación no puede hacerse desde los sistemas: depende de los registros de gestión de la organización.

---

## 7. Riesgo residual

Mientras el plan del apartado 5 no esté ejecutado, se mantienen:

- **Reentrada inmediata.** Las credenciales robadas siguen siendo válidas hasta que se roten, y la cuenta creada por el atacante sigue activa hasta que se elimine.
- **Uso secundario de los datos.** Los 48 210 registros pueden alimentar campañas de suplantación dirigidas contra los propios clientes, que reconocerán sus datos como auténticos.
- **Una cuenta comprometida sin usar.** De las dos cuentas de empleados comprometidas a las 09:16, solo una se utilizó. La otra quedó disponible.
- **Exposición legal creciente.** El plazo de notificación corre desde el conocimiento del hecho, no desde la resolución técnica.

---

## 8. Conclusión

El incidente no se debió a un ataque sofisticado ni a una vulnerabilidad desconocida. Se debió a contraseñas adivinables, a un formulario que aceptaba lo que no debía y, sobre todo, **a que las alertas que el sistema generó correctamente no llegaron a nadie que actuara sobre ellas**.

Esa es también la buena noticia: la inversión necesaria no está en comprar más tecnología de detección, porque la que hay funcionó. Está en **corregir media docena de defectos conocidos y en establecer un procedimiento de guardia** que atienda las alertas más graves. El análisis muestra que un umbral sencillo basta: de las 301 alertas generadas, **24 contienen todos los momentos decisivos del ataque**. Veinticuatro alertas en dos horas son perfectamente atendibles por una persona.

El ataque fue visible desde el minuto treinta y cuatro. Lo que faltó fue mirar.

---

*Documento complementario del informe técnico, donde figura el detalle de cada incidente, las evidencias y las recomendaciones técnicas desarrolladas.*
