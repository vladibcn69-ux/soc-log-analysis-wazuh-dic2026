# Entorno e instalación (plan)

Estado: **pendiente de ejecutar**. Se irán marcando los pasos y guardando las evidencias en `evidencias/preparacion/`.

## 1. Ubuntu Server
- [ ] Comprobar versión: `lsb_release -a` (debe ser 22.04 o 24.04).
- [ ] Subir la RAM de la VM de 6 GB a ~8 GB (VM apagada).
- [ ] Actualizar: `sudo apt update && sudo apt upgrade -y`.
- [ ] Anotar IP Host-only.

## 2. Wazuh (all-in-one)
Fuente: documentación oficial de Wazuh (Quickstart).
```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```
- [ ] Guardar las credenciales de `admin` que imprime el instalador (fuera del repositorio).
- [ ] Verificar servicios: `systemctl status wazuh-manager wazuh-indexer wazuh-dashboard`.

## 3. Acceso desde Kali
- [ ] Abrir `https://<IP Ubuntu>` en el navegador de Kali y entrar con `admin`.
- [ ] Captura del dashboard en `evidencias/wazuh/`.

## 4. Ingesta del log
- [ ] Ejecutar `scripts/` para generar los ficheros por fuente.
- [ ] Copiar decodificadores/reglas de `wazuh/` a `/var/ossec/etc/decoders/` y `/var/ossec/etc/rules/`.
- [ ] Probar con `/var/ossec/bin/wazuh-logtest`.
- [ ] Configurar `<localfile>` y reiniciar el manager.
