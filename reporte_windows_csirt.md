# Reporte de Analisis de Seguridad (Formato CSIRT / NIST SP 800-61)

## 1. Identificacion y Cadena de Custodia (Evidencia Digital)
- **Archivo analizado:** `datos_lab/windows_security.csv`
- **Fuente de logs:** Windows Security Event Log (CSV)
- **Lineas procesadas:** 12
- **Hash SHA-256 (integridad de evidencia):** `a3eacefd26702ea17a297f0d5e1eb6fca4124e7d62fc939d435dfe8a80e631e2`
- **Alertas detectadas:** 3

## 2. Alertas Correlacionadas y Mapeo MITRE ATT&CK

| Severidad | Regla SIEM | MITRE ATT&CK | IP / Origen | Detalle |
|---|---|---|---|---|
| **ALTA** | Creacion de Cuenta de Usuario Local (EventID 4720) | `T1136.001` (Create Account: Local Account) | `203.0.113.77` | [2026-12-25T10:16:40Z] Equipo DC-WIN-LAB01: cuenta 'svc_backup_oculto' involucrada. Detalle: Cuenta local creada por soporte_ti sin ticket asociado |
| **ALTA** | Instalacion de Nuevo Servicio en Windows (EventID 7045) | `T1543.003` (Create or Modify System Process: Windows Service) | `203.0.113.77` | [2026-12-25T10:18:02Z] Equipo DC-WIN-LAB01: nuevo servicio detectado (SysHealthCheck). Detalle: Binario sospechoso C:\Users\Public\health_svc.exe configurado como AutoStart |
| **CRITICA** | Fuerza Bruta Windows (4625) seguida de Logon Exitoso (4624) | `T1110` (Brute Force) | `203.0.113.77` | 5 eventos EventID 4625 detectados. Correlacion con EventID 4624 exitoso desde misma IP: SI. |

## 3. Indicadores de Compromiso (IoCs) y Acciones de Contencion

### Caso #1: Creacion de Cuenta de Usuario Local (EventID 4720) (`T1136.001`)
- **Severidad:** ALTA
- **IP / Indicador:** `203.0.113.77`
- **Accion recomendada (Contencion / Escalamiento):** Validar contra sistema de tickets (Jira/ServiceNow) si existe cambio aprobado; si no esta autorizado, deshabilitar cuenta y escalar a Tier 2.

### Caso #2: Instalacion de Nuevo Servicio en Windows (EventID 7045) (`T1543.003`)
- **Severidad:** ALTA
- **IP / Indicador:** `203.0.113.77`
- **Accion recomendada (Contencion / Escalamiento):** Revisar ruta del binario del servicio, verificar firma digital/hash en VirusTotal y aislar endpoint si corresponde a persistencia maliciosa.

### Caso #3: Fuerza Bruta Windows (4625) seguida de Logon Exitoso (4624) (`T1110`)
- **Severidad:** CRITICA
- **IP / Indicador:** `203.0.113.77`
- **Accion recomendada (Contencion / Escalamiento):** Revisar eventos 4624/4688 posteriores, bloquear IP origen en firewall perimetral y forzar cambio de contraseña si hubo acceso exitoso.

