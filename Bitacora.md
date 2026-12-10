# Bitácora

Formato: fecha · qué se hizo · decisiones · bloqueos.

## 2026-12-10
- Tras la llamada con David se reciben dos tareas, a elegir y en formato individual: (1) pentest de caja blanca de PayESW, (2) análisis de un log de varios servicios en un sistema a elegir.
- Se recibe el fichero de log `2026-12-10T080001Zlog25458841.txt` (686 líneas, ventana 08:00–09:57 UTC).
- Decisión: empezar por la tarea del log (rol SOC); PayESW solo si queda tiempo. Entrega y forma: igual que la práctica anterior; fecha por confirmar con David.
- Decisión: SIEM = Wazuh (gratuito, interfaz clara). Servidor en Ubuntu Server, estación de análisis en Kali (ver `docs/arquitectura.md`).
- Se crea este repositorio con la estructura, la arquitectura y el registro de decisiones.
- Pendiente: instalar Wazuh, preparar el log (`scripts/`), decodificadores y reglas (`wazuh/`).
