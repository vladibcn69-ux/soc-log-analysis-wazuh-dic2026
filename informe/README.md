# Informes

| Documento | Contenido |
|---|---|
| `informe-tecnico.md` · `.pdf` | Informe técnico completo, 12 apartados (23 páginas) |
| `informe-administrativo.md` · `.pdf` | Informe para dirección: impacto, RGPD, plan de acción y riesgo residual (5 páginas) |
| `informe-resumen.md` · `.pdf` | Versión reducida para la entrega (3 páginas) |
| `presentacion.pdf` | Presentación de defensa, 22 diapositivas |

## Estructura del informe técnico

1. Resumen ejecutivo — qué ocurrió, en tres párrafos, sin detalle técnico.
2. Alcance y metodología — el log, el SIEM elegido, las reglas propias y cómo se verificó cada detección.
3. Arquitectura del laboratorio — según `docs/arquitectura.md`.
4. Detección: reglas propias — por qué 59 reglas; casos destacados (campos estáticos de Wazuh, entidades XML no decodificadas, correlación con `if_matched_sid` y `same_srcip`).
5. Resultados — 301 alertas, reparto por nivel y por táctica MITRE.
6. Cadena de ataque A — cronología y capturas (fuerza bruta de `admin` → exportación de usuarios → cuenta `support_svc` → purga de logs).
7. Cadena de ataque B — cronología y capturas (credential stuffing de `marta` → webshell `avatar.php.jpg` → conexión saliente al puerto 4444).
8. Otros hallazgos — compromiso de SSH por fuerza bruta y resto de ataques reales.
9. Falsos positivos — los 6 identificados y por qué lo son.
10. Incidencias durante el análisis — CRLF y hash del log; Filebeat con 401 tras el cambio de contraseña.
11. Recomendaciones — medidas propuestas al SOC.
12. Anexos — reglas, scripts y referencias a `evidencias/`.

Base de datos del informe: `clasificacion.md` (16 ataques reales, 17 intentos sin daño, 6 falsos positivos) y las capturas de `evidencias/wazuh/`.
