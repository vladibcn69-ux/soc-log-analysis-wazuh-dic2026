# Arquitectura del laboratorio

## Componentes
| Máquina | Rol | Software |
|---|---|---|
| Ubuntu Server (VirtualBox) | Servidor de seguridad | Wazuh manager, Wazuh indexer, Wazuh dashboard (instalación all-in-one) |
| Kali Linux (VirtualBox) | Estación del analista | Navegador → `https://<IP Ubuntu>`; SSH hacia Ubuntu |
| Anfitrión Windows 11 | Hipervisor y control de versiones | VirtualBox, Git |

Red: Host-only entre ambas VM (misma red que en la práctica anterior), NAT para descargas.

## Flujo de datos
```
log original (datos/)
   └─ scripts/ (separar por fuente, formato estándar, conservar la hora original)
        └─ ficheros por fuente en Ubuntu
             └─ Wazuh manager (decodificadores + reglas, wazuh/)
                  └─ indexer ─ dashboard ◄── navegador en Kali (analista)
```

## Por qué este diseño
- **Wazuh en Ubuntu y no en Kali:** Ubuntu está en la lista de sistemas soportados oficialmente; Kali no. Evita pelearse con el instalador.
- **Kali solo como puesto de análisis:** mantiene la separación servidor/analista de un SOC real y reutiliza la VM ya existente.
- **Script de preparación:** el log usa un prefijo propio (hora + servicio) delante de formatos estándar y líneas propias (`app`, `firewall`). Los decodificadores integrados de Wazuh no lo reconocen directamente. Además, Wazuh asigna por defecto la hora de ingesta, no la del log, y la cronología 08:00–09:57 es esencial para el análisis. Se detalla en `docs/decisiones.md`.
- **Decodificadores y reglas propias:** para las líneas `app` y `firewall`, y para correlacionar eventos (fuerza bruta seguida de éxito, etc.).

## Recursos
Recomendación oficial para 1–25 agentes: 4 vCPU, 8 GiB RAM, 50 GB. Para un único fichero de log se puede ajustar; objetivo: 8 GB de RAM para la VM Ubuntu.
