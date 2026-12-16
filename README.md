# Análisis de logs con Wazuh (SOC / Blue Team)

Práctica de diciembre 2026 (Ironhack · Ciberseguridad), segunda parte. Supervisor: David.
Trabajo **individual** — Volodymyr (@vladibcn69-ux).

## Objetivo
Cargar un log de varios servicios en un sistema de monitorización de seguridad (SIEM) a elección propia y, desde la posición de analista SOC:

1. descubrir los **ataques reales** (con impacto),
2. separar los **intentos sin daño**,
3. identificar los **falsos positivos** (actividad legítima mal alertada),
4. proponer mejoras de detección y control.

## Resultado
De las 599 líneas del log, Wazuh generó **301 alertas** con las reglas propias escritas para esta práctica. Revisadas una a una contra las líneas originales:

| Clasificación | Nº |
|---|---|
| Ataques reales (con impacto) | **16** |
| Intentos sin daño | **17** |
| Falsos positivos | **6** |

Dos de los ataques son cadenas completas: la toma del panel de administración —48 210 registros de clientes exportados, cuenta de administrador creada, auditoría desactivada y registros purgados— y el compromiso de un servidor que termina en webshell y canal de mando y control. El detalle incidente por incidente está en [`clasificacion.md`](clasificacion.md); el análisis completo, en [`informe/`](informe/).

## Herramienta elegida
**Wazuh** (SIEM/XDR de código abierto). Motivos y alternativas descartadas: [`docs/decisiones.md`](docs/decisiones.md).

## Arquitectura del laboratorio
```
 Windows 11 (anfitrión, VirtualBox)
 ├─ Kali Linux VM      estación del analista: navegador → https://192.168.56.105
 └─ wazuh-server VM    OVA oficial de Wazuh 4.14.11 (Amazon Linux 2023): manager + indexer + dashboard
```
Detalle y justificación: [`docs/arquitectura.md`](docs/arquitectura.md). Instalación paso a paso: [`docs/entorno.md`](docs/entorno.md).

## Estructura
```
ALCANCE.md            Alcance, reglas y entregables
Bitacora.md           Registro diario del trabajo y decisiones
clasificacion.md      Tabla maestra: ataque real / intento sin daño / falso positivo
docs/                 Arquitectura, decisiones, entorno
datos/                Log original entregado (con hash SHA-256)
scripts/              Conversión del log a JSON Lines, comprobación de reglas, replay
wazuh/                Reglas propias (local_rules.xml) y bloque de configuración del localfile
evidencias/           Capturas y salidas en bruto (preparacion, wazuh)
informe/              Informe técnico y administrativo, resumen de entrega y presentación
```

## Reglas de trabajo
1. Nunca push directo a `main`: rama → Pull Request.
2. Cada conclusión del análisis se apoya en una evidencia en `evidencias/` guardada en el momento.
3. Los datos originales de `datos/` no se modifican; toda transformación se hace con scripts versionados en `scripts/`.
4. El log es material de la práctica (datos sintéticos, rangos de IP de documentación). No se prueba nada contra sistemas reales.

## Estado
Trabajo terminado. Entrega prevista: viernes 18 de diciembre de 2026.
Registro diario del trabajo y de las decisiones: [`Bitacora.md`](Bitacora.md).
