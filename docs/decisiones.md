# Registro de decisiones

| Fecha | Decisión | Motivo | Alternativas |
|---|---|---|---|
| 2026-12-10 | Empezar por la tarea del log; PayESW solo si hay tiempo | Continuación natural del rol SOC; menor riesgo de plazo | Hacer ambas en paralelo |
| 2026-12-10 | SIEM: Wazuh | Gratuito y de código abierto; interfaz clara (visto en simuladores de TryHackMe); sin coste de licencia | SIEM comerciales de pago (coste elevado, innecesario para esta práctica) |
| 2026-12-10 | Servidor Wazuh en Ubuntu Server, analista en Kali | Ubuntu es SO soportado; Kali no figura en la documentación oficial | Instalar todo en Kali |
| 2026-12-10 | Repositorio propio, documentado cronológicamente | Mismo formato de trabajo y entrega que la práctica anterior | Reutilizar el repo de crAPI |
| 2026-12-10 | Conversión del log a JSON Lines con script versionado (`scripts/log2jsonl.py`) | Prefijo propio y formatos mixtos no soportados por decodificadores integrados; conservar la hora original y la línea original | Escribir decodificadores XML a medida para cada formato |
| 2026-12-10 | Reglas propias sobre el decodificador JSON (sin `local_decoder.xml`) | Menos piezas que mantener; los campos llegan ya separados | Decodificadores PCRE2 por tipo de línea |
| 2026-12-10 | Comprobación previa de regex sin Wazuh (`scripts/check_rules.py`) | Detectar expresiones rotas antes de instalar; **no sustituye a `wazuh-logtest`** | Probar solo en Wazuh |
| 2026-12-10 | Wazuh mediante OVA oficial en lugar de instalación asistida en Ubuntu 26.04 | Ubuntu 26.04 no figura en la lista de SO soportados de Wazuh 4.14 (soportados: Ubuntu 16.04-24.04, RHEL 7-10, Amazon Linux 2/2023, CentOS Stream 10); dos ejecuciones del instalador asistido fallaron en la etapa de `wazuh-dashboard` con rollback completo, con disco e inodos correctos y la instalación manual de `wazuh-dashboard` funcionando, por lo que la causa está en el instalador sobre una versión no soportada | Ubuntu 24.04 LTS (SO soportado); descartado Wazuh 5.0 (versión pre-release) |
