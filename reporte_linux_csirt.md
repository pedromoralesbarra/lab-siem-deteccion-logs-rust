# Reporte de Analisis de Seguridad (Formato CSIRT / NIST SP 800-61)

## 1. Identificacion y Cadena de Custodia (Evidencia Digital)
- **Archivo analizado:** `datos_lab/linux_auth.log`
- **Fuente de logs:** Linux Auth / Secure Log (SSH)
- **Lineas procesadas:** 16
- **Hash SHA-256 (integridad de evidencia):** `c19fd05600d3de5467a81fb659028c41c1aed4187844adae76fc687befd8cbaf`
- **Alertas detectadas:** 2

## 2. Alertas Correlacionadas y Mapeo MITRE ATT&CK

| Severidad | Regla SIEM | MITRE ATT&CK | IP / Origen | Detalle |
|---|---|---|---|---|
| **CRITICA** | Fuerza Bruta SSH seguida de Acceso Exitoso | `T1110.001` (Brute Force: Password Guessing) | `198.51.100.45` | 6 intentos fallidos de autenticacion SSH (usuarios probados: admin, root, soporte). Acceso exitoso posterior: SI. |
| **ALTA** | Intento de Fuerza Bruta SSH (Linux) | `T1110.001` (Brute Force: Password Guessing) | `203.0.113.19` | 6 intentos fallidos de autenticacion SSH (usuarios probados: oracle, postgres, root, test). Acceso exitoso posterior: NO. |

## 3. Indicadores de Compromiso (IoCs) y Acciones de Contencion

### Caso #1: Fuerza Bruta SSH seguida de Acceso Exitoso (`T1110.001`)
- **Severidad:** CRITICA
- **IP / Indicador:** `198.51.100.45`
- **Accion recomendada (Contencion / Escalamiento):** Contencion inmediata: bloquear IP en firewall, revocar sesiones activas, rotar credenciales de la cuenta comprometida y revisar persistencia en el servidor.

### Caso #2: Intento de Fuerza Bruta SSH (Linux) (`T1110.001`)
- **Severidad:** ALTA
- **IP / Indicador:** `203.0.113.19`
- **Accion recomendada (Contencion / Escalamiento):** Verificar reputacion de la IP (AbuseIPDB/VirusTotal), evaluar bloqueo temporal en firewalld/fail2ban y confirmar deshabilitacion de root por SSH.

