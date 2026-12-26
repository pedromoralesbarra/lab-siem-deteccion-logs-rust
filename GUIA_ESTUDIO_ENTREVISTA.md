# Guía de Estudio y Entrevista — Lab #1: SIEM, Logs, SHA-256 y MITRE ATT&CK

Esta guía te sirve para **entender cada línea de tu laboratorio** y defenderlo con seguridad y honestidad en entrevistas para **Analista SOC Junior / Junior Incident Manager (CSIRT)**.

---

## 1. Conceptos clave que debes dominar (y cómo explicarlos en simple)

### ¿Qué hace un SIEM (como Microsoft Sentinel, Splunk o Wazuh)?
Recibe logs desde distintos equipos (servidores Linux, Windows, firewalls), **correlaciona eventos** aplicando reglas (por ejemplo, "5 inicios de sesión fallidos desde la misma IP en pocos minutos") y dispara **alertas** para que un analista decida si es un **falso positivo** o un **incidente real**.

### ¿Por qué calculamos el hash `SHA-256` del archivo de logs antes de analizarlo?
En respuesta a incidentes (**CSIRT**), el hash **SHA-256** garantiza la **integridad y cadena de custodia de la evidencia digital**: si alguien modifica aunque sea 1 carácter del archivo original, el hash cambia por completo. *(Esto es requisito directo en vacantes de Soporte a Respuesta a Incidentes como ACL).*

### Los 4 Event IDs de Windows que SIEMPRE preguntan en entrevistas SOC/CSIRT
| Event ID | Qué significa | Por qué importa |
|---|---|---|
| **`4624`** | Inicio de sesión **exitoso** | Combinado después de muchos `4625` desde la misma IP indica posible **compromiso real**. |
| **`4625`** | Inicio de sesión **fallido** | 1 o 2 fallos suelen ser error humano (falso positivo); muchos seguidos desde la misma IP indican **fuerza bruta (`T1110`)**. |
| **`4720`** | Se **creó una cuenta de usuario local** | Si no hay un ticket de cambio aprobado, puede ser **persistencia** del atacante (`T1136.001`). |
| **`7045`** | Se **instaló un nuevo servicio** en Windows | Técnica muy usada por malware/atacantes para sobrevivir reinicios (`T1543.003`). |

### Equivalente en Linux (RHEL `/var/log/secure` o Debian/Ubuntu `/var/log/auth.log`)
* `Failed password` / `Invalid user` → intento fallido de SSH.
* `Accepted password` / `Accepted publickey` → acceso SSH exitoso.

---

## 2. Cómo practicar tú mismo en GitHub Codespaces (5 minutos)
1. En tu repositorio `pedromoralesbarra/lab-siem-deteccion-logs-rust`, haz clic en el botón verde **Code → Codespaces → Create codespace on main**.
2. En la terminal de Linux que se abre en el navegador, ejecuta:
   ```bash
   cargo test
   cargo run -- datos_lab/linux_auth.log reportes_generados/reporte_linux.md
   cargo run -- datos_lab/windows_security.csv reportes_generados/reporte_windows.md
   ```
3. Abre los dos archivos `.md` generados en `reportes_generados/` y fíjate cómo el programa:
   * Ignora los 1–2 errores normales del usuario `pedro` / `j.perez` (**falso positivo filtrado**).
   * Eleva a **CRÍTICA** la IP que primero falló 5+ veces y luego logró entrar (`198.51.100.45` en Linux y `203.0.113.77` en Windows).
   * Deja en **ALTA** la IP que probó fuerza bruta pero nunca logró entrar (`203.0.113.19`).

---

## 3. Preguntas reales de entrevista y cómo responderlas con honestidad
* **"¿Tienes experiencia laboral con SIEM?"**
  > *"Aún no tengo experiencia laboral en producción con un SIEM corporativo, pero construí un laboratorio práctico en Rust analizando logs de Linux SSH y Windows Security Events (`4625`, `4624`, `4720`, `7045`), correlacionando fuerza bruta con acceso exitoso, preservando la evidencia con `SHA-256` y documentando reportes con MITRE ATT&CK y NIST SP 800-61."*
* **"¿Cómo diferencias un falso positivo de un verdadero positivo en fuerza bruta?"**
  > *"Un usuario que se equivoca de clave una o dos veces desde una IP interna conocida y luego entra normal suele ser falso positivo. Múltiples intentos fallidos seguidos con distintos usuarios (`root`, `admin`, `oracle`) desde una IP externa —y sobre todo si terminan en un acceso exitoso `4624` o creación de usuario `4720`— es un incidente real crítico que requiere contención y escalamiento."*
