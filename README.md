# Análisis de logs con Wazuh (SOC / Blue Team)

Práctica de diciembre 2026 (Ironhack · Ciberseguridad), segunda parte. Supervisor: David.
Trabajo **individual** — Volodymyr (@vladibcn69-ux).

## Objetivo
Cargar un log de varios servicios en un sistema de monitorización de seguridad (SIEM) a elección propia y, desde la posición de analista SOC:

1. descubrir los **ataques reales** (con impacto),
2. separar los **intentos sin daño**,
3. identificar los **falsos positivos** (actividad legítima mal alertada),
4. proponer mejoras de detección y control.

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
informe/              Informe final
```

## Reglas de trabajo
1. Nunca push directo a `main`: rama → Pull Request.
2. Cada conclusión del análisis se apoya en una evidencia en `evidencias/` guardada en el momento.
3. Los datos originales de `datos/` no se modifican; toda transformación se hace con scripts versionados en `scripts/`.
4. El log es material de la práctica (datos sintéticos, rangos de IP de documentación). No se prueba nada contra sistemas reales.

## Estado
Ver [`Bitacora.md`](Bitacora.md). Análisis pendiente de realizar en Wazuh.
