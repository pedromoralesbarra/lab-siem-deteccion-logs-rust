# Lab #1 — Detección de Logs estilo SIEM y Reporte CSIRT en Rust

> **Contexto honesto:** Este es un **laboratorio práctico de formación en Ciberseguridad Defensiva (Blue Team / CSIRT)** desarrollado en **Rust** como parte de mi transición hacia roles junior remotos de Soporte TI / SOC / Respuesta a Incidentes. Todos los logs incluidos son **datos sintéticos de laboratorio** usando rangos IP de documentación (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), sin información personal ni direcciones reales.

## Qué practica este laboratorio
1. **Integridad de evidencia digital (Cadena de custodia):** calcula el hash `SHA-256` del archivo de logs original antes del análisis.
2. **Correlación de logs Linux (`/var/log/auth.log` / `/var/log/secure` en RHEL):**
   * Filtra errores puntuales de usuarios legítimos (falsos positivos).
   * Detecta fuerza bruta SSH (`MITRE ATT&CK T1110.001`) y sube la severidad a **CRÍTICA** cuando la misma IP logra un `Accepted password` posterior.
3. **Correlación de Windows Security Event Logs (CSV):**
   * Detecta fuerza bruta (`EventID 4625`) correlacionada con inicio de sesión exitoso (`EventID 4624` — `MITRE T1110`).
   * Detecta creación sospechosa de cuentas locales (`EventID 4720` — `MITRE T1136.001`).
   * Detecta instalación de servicios sospechosos (`EventID 7045` — `MITRE T1543.003`).
4. **Reporte CSIRT automatizado (NIST SP 800-61):** genera un archivo Markdown con hash `SHA-256`, tabla de alertas, IoCs y acciones de contención sugeridas.
5. **Seguridad y calidad en CI (GitHub Actions):** cero bloques `unsafe`, dependencia mínima (`sha2`), `cargo clippy -- -D warnings`, `cargo test`, `cargo-audit` (revisión de CVEs) y Dependabot semanal.

## Cómo ejecutarlo (en GitHub Codespaces o con Rust instalado)
```bash
# Ejecutar pruebas unitarias de las reglas de detección
cargo test

# Analizar log de ejemplo de Linux (RHEL/SSH)
cargo run -- datos_lab/linux_auth.log reportes_generados/reporte_linux_csirt.md

# Analizar log de ejemplo de Windows Security Events
cargo run -- datos_lab/windows_security.csv reportes_generados/reporte_windows_csirt.md
```

## Estructura del proyecto
* `src/main.rs` — Motor de análisis en Rust, cálculo SHA-256, reglas de correlación y pruebas unitarias.
* `datos_lab/` — Logs sintéticos sanitizados de Linux SSH y Windows Security Events.
* `GUIA_ESTUDIO_ENTREVISTA.md` — Apuntes propios sobre los Event IDs, MITRE ATT&CK y cadena de custodia.
* `.github/workflows/ci-seguridad.yml` — Pipeline CI con pruebas, Clippy estricto y auditoría de vulnerabilidades (`cargo-audit`).
