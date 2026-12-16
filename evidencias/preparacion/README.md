# Evidencias de preparación del entorno

| Fichero | Qué muestra |
|---|---|
| `2026-12-10_volodymyr_ubuntu-version.png` | `lsb_release -a`: Ubuntu 26.04.1 LTS (no figura en la lista oficial de SO soportados de Wazuh 4.14; ver `docs/decisiones.md`). |
| `2026-12-10_volodymyr_wazuh-install-fallo-disco.png` | Primer intento de instalación: falla al instalar `wazuh-dashboard` (error de dpkg con aviso de disco lleno) y el instalador revierte todo (`Installation cleaned`). |
| `2026-12-10_volodymyr_wazuh-estado-tras-fallo.png` | Estado tras el fallo: `wazuh-control` no existe, ningún paquete de Wazuh instalado, servicios `inactive`. |
| `2026-12-10_volodymyr_diagnostico-disco.png` | Diagnóstico: 12 GB libres, inodos al 17 %, sin errores de I/O ni OOM en el kernel; `/var/cache` con 1,8 GB de paquetes residuales. |
| `2026-12-10_volodymyr_wazuh-ova-sha512.png` | Verificación de integridad de `wazuh-4.14.11.ova` (SHA-512 coincide con el publicado por Wazuh: `True`). |
| `2026-12-11_volodymyr_wazuh-ova-ip.png` | `ip a` en `wazuh-server`: IP 192.168.56.105 (Host-only, `eth1`). |
| `2026-12-11_volodymyr_wazuh-ssh-acceso.png` | Acceso por SSH desde Kali a `wazuh-server` con el usuario del sistema operativo. |
| `2026-12-11_volodymyr_wazuh-servicios-activos.png` | `systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard`: los tres en estado `active`. |
| `2026-12-11_volodymyr_wazuh-versiones.png` | Versión `4.14.11-1` en `wazuh-indexer`, `wazuh-manager` y `wazuh-dashboard`. |
| `2026-12-11_volodymyr_wazuh-login.png` | Página de inicio de sesión del panel de Wazuh. |
| `2026-12-11_volodymyr_wazuh-dashboard-inicio.png` | Overview antes del cambio de contraseña: 0 critical, 0 high, 5 medium, 56 low (últimas 24 h). |
| `2026-12-11_volodymyr_wazuh-dashboard-tras-cambio-clave.png` | Overview después del cambio de contraseña y reinicio del panel: 0 critical, 0 high, 5 medium, 70 low (últimas 24 h). |

Continuación: la instalación de las reglas, las pruebas con `wazuh-logtest` y la ingesta completa del log están documentadas en `evidencias/wazuh/`.
