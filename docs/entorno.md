# Entorno e instalación

Estado: Wazuh desplegado mediante la OVA oficial (`wazuh-server`, 192.168.56.105). Evidencias en `evidencias/preparacion/`.

## 1. Ubuntu Server — descartado (ver `docs/decisiones.md`)
- [x] Comprobar versión: `lsb_release -a` → Ubuntu 26.04.1 LTS (no soportado por Wazuh 4.14).
- [x] Subir la RAM de la VM de 6 GB a ~8 GB (VM apagada).
- [x] Actualizar: `sudo apt update && sudo apt upgrade -y`.
- [x] Anotar IP Host-only.

## 2. Wazuh (all-in-one) sobre Ubuntu — descartado (ver `docs/decisiones.md`)
Fuente: documentación oficial de Wazuh (Quickstart). Se conserva como historial de los intentos (`Bitacora.md`, 2026-12-10).
```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```
- [x] Dos intentos (`-a` y `-a -o`): ambos fallan al instalar `wazuh-dashboard` con rollback completo. Disco (12 GB libres) e inodos (17 %) correctos; la instalación manual del paquete `wazuh-dashboard` con `apt` sí funciona. Causa: el instalador asistido sobre un SO no soportado.

## 3. Despliegue real: OVA oficial de Wazuh 4.14.11
- VM `wazuh-server` importada desde `wazuh-4.14.11.ova` (Amazon Linux 2023, gestor de paquetes `dnf`; SHA-512 verificado).
- Recursos: 8 GB RAM, 4 CPU, gráficos VMSVGA (32 MB, sin aceleración 3D).
- Red: adaptador 1 Host-only (`eth1`, 192.168.56.105) + adaptador 2 NAT (`eth0`, acceso a Internet para actualizaciones).
- Puertos: panel `443` (HTTPS), API `55000`, agentes `1514`/`1515`, indexer `9200`.
- [x] Acceso por SSH desde Kali (`ssh wazuh-user@192.168.56.105`) y cambio de la contraseña del usuario del sistema operativo.
- [x] Verificar servicios: `systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard` → `active` los tres.
- [x] Verificar versiones: `wazuh-control info` / `rpm -qa | grep wazuh` → `4.14.11-1` en los tres componentes.
- [x] Actualizar el sistema sin tocar Wazuh: `sudo dnf upgrade --exclude='wazuh*' -y` y reiniciar.

## 4. Acceso al panel y contraseña de `admin`
- [x] Abrir `https://192.168.56.105` en el navegador de Kali y entrar con las credenciales por defecto del panel. La cuenta `admin` del panel es independiente de la cuenta del sistema operativo.
- [x] Cambiar la contraseña de `admin` del panel con `wazuh-passwords-tool.sh`. Política de la herramienta: 8-64 caracteres, con al menos una minúscula, una mayúscula, un dígito y un símbolo de `. * + ? -` (los intentos iniciales con otros símbolos fueron rechazados).
- [x] Reiniciar `wazuh-dashboard` y comprobar el acceso con la nueva contraseña.
- La contraseña **no se guarda en este repositorio**.

## 5. Ingesta del log
- [x] Instalar `git` en `wazuh-server` y clonar este repositorio.
- [x] Generar el JSONL: `python3 scripts/log2jsonl.py datos/2026-12-10T080001Zlog25458841.txt -o soc.jsonl` (599 líneas).
- [x] Comprobación previa de reglas (sin Wazuh): `python3 scripts/check_rules.py soc.jsonl wazuh/local_rules.xml`.
- [x] Copiar reglas: `sudo cp wazuh/local_rules.xml /var/ossec/etc/rules/soc_lab_rules.xml` (fichero propio, no se toca `local_rules.xml` de Wazuh).
- [x] Añadir el bloque de `wazuh/ossec-localfile.xml` como bloque `<ossec_config>` aparte al final de `/var/ossec/etc/ossec.conf` (copia previa en `ossec.conf.bak-soc`).
- [x] `sudo mkdir -p /var/log/soc && sudo touch /var/log/soc/soc.jsonl` y reiniciar: `sudo systemctl restart wazuh-manager`.
- [x] Probar con `/var/ossec/bin/wazuh-logtest` (líneas de `soc.jsonl`). Comprobado que `srcip`/`data.srcip` se rellena y que se dispara la regla esperada.
- [x] Rellenar el fichero con `sudo bash scripts/replay.sh soc.jsonl` (599 líneas → 291 alertas `soc_lab` en la primera pasada).
- [x] Anotado en `Bitacora.md` qué reglas de correlación (100210, 100212, 100214, 100217, 100301, 100303, 100324) funcionaron y cuáles hubo que ajustar.

### Limitaciones conocidas
- La correlación de Wazuh (`frequency`/`timeframe`) usa la hora de **ingesta**, no `log_time`. Con el replay a ritmo constante se cuentan eventos de toda la ventana 08:00–09:57; la cronología real se reconstruye con `data.log_time`.
- Los IDs MITRE de las reglas se validan al cargar; si Wazuh rechaza alguno, eliminar ese `<mitre>` y anotarlo.
- Las alertas de las últimas 24 h del Overview varían por sí solas en segundo plano: el propio agente `000` (el servidor) genera eventos sobre sí mismo. Por eso el análisis del log se filtra siempre por el grupo `soc_lab`.
- Los campos estáticos de Wazuh (srcip, dstip, action, user, url, id, status, data...) no pueden usarse en `<field>`; el conversor usa `src_scope`, `dst_scope`, `admin_action` y `username`.
- El parser XML de Wazuh no decodifica entidades (`&lt;`, `&amp;`): en las regex de las reglas se usan `\x3c` y `\x26`.
- Entre reglas hermanas Wazuh evalúa primero las de nivel más alto; una regla con `if_matched_sid` sin `if_sid` se cuelga de la regla del historial y solo se evalúa sobre sus eventos.
