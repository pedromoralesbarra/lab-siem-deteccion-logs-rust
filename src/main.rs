//! Laboratorio Defensivo Blue Team / CSIRT en Rust
//!
//! Que hace este programa (paso a paso):
//! 1. Calcula el hash SHA-256 del archivo de logs original (cadena de custodia / evidencia).
//! 2. Analiza logs de autenticacion de Linux (auth.log / secure) o Windows Security Events (CSV).
//! 3. Aplica reglas de deteccion estilo SIEM mapeadas a MITRE ATT&CK:
//!    - T1110.001: Fuerza bruta SSH (Linux) o RDP/Logon EventID 4625 (Windows).
//!    - Correlacion critica: multiples fallos seguidos de un inicio de sesion exitoso (4624 / Accepted).
//!    - T1136: Creacion de cuenta de usuario en Windows (EventID 4720).
//!    - T1543.003: Instalacion de nuevo servicio en Windows (EventID 7045).
//! 4. Genera un reporte de incidente estructurado segun NIST SP 800-61 en Markdown.
//!
//! Seguridad aplicada: cero bloques `unsafe`, cero llamadas a shell, sin credenciales.

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::Path;

const UMBRAL_FUERZA_BRUTA: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Alerta {
    severidad: String,
    regla: String,
    mitre_id: String,
    mitre_nombre: String,
    ip_origen: String,
    detalle: String,
    recomendacion: String,
}

/// Calcula el hash SHA-256 en hexadecimal del archivo de evidencia original.
fn calcular_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let resultado = hasher.finalize();
    let mut hex = String::with_capacity(resultado.len() * 2);
    for b in resultado {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

/// Extrae una direccion IPv4 simple despues de una palabra clave (por ejemplo "from ").
fn extraer_ip_despues_de(linea: &str, marcador: &str) -> Option<String> {
    let idx = linea.find(marcador)?;
    let resto = &linea[idx + marcador.len()..];
    let candidato = resto.split_whitespace().next()?;
    if candidato.parse::<std::net::Ipv4Addr>().is_ok() {
        Some(candidato.to_string())
    } else {
        None
    }
}

/// Analiza logs estilo Linux (/var/log/auth.log o /var/log/secure en RHEL).
fn analizar_linux_auth(contenido: &str) -> Vec<Alerta> {
    let mut fallos_por_ip: HashMap<String, usize> = HashMap::new();
    let mut exitos_por_ip: HashSet<String> = HashSet::new();
    let mut usuarios_por_ip: HashMap<String, HashSet<String>> = HashMap::new();

    for linea in contenido.lines() {
        let es_fallo = linea.contains("Failed password") || linea.contains("Invalid user");
        let es_exito = linea.contains("Accepted password") || linea.contains("Accepted publickey");

        if es_fallo {
            if let Some(ip) = extraer_ip_despues_de(linea, "from ") {
                *fallos_por_ip.entry(ip.clone()).or_insert(0) += 1;
                if let Some(usuario) = extraer_usuario_linux(linea) {
                    usuarios_por_ip.entry(ip).or_default().insert(usuario);
                }
            }
        } else if es_exito {
            if let Some(ip) = extraer_ip_despues_de(linea, "from ") {
                exitos_por_ip.insert(ip);
            }
        }
    }

    let mut alertas = Vec::new();
    let mut ips: Vec<String> = fallos_por_ip.keys().cloned().collect();
    ips.sort();

    for ip in ips {
        let intentos = fallos_por_ip[&ip];
        if intentos >= UMBRAL_FUERZA_BRUTA {
            let hubo_exito = exitos_por_ip.contains(&ip);
            let mut usuarios: Vec<String> = usuarios_por_ip
                .get(&ip)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            usuarios.sort();
            let lista_usuarios = if usuarios.is_empty() {
                "desconocido".to_string()
            } else {
                usuarios.join(", ")
            };

            let (severidad, regla, recomendacion) = if hubo_exito {
                (
                    "CRITICA".to_string(),
                    "Fuerza Bruta SSH seguida de Acceso Exitoso".to_string(),
                    "Contencion inmediata: bloquear IP en firewall, revocar sesiones activas, rotar credenciales de la cuenta comprometida y revisar persistencia en el servidor.".to_string(),
                )
            } else {
                (
                    "ALTA".to_string(),
                    "Intento de Fuerza Bruta SSH (Linux)".to_string(),
                    "Verificar reputacion de la IP (AbuseIPDB/VirusTotal), evaluar bloqueo temporal en firewalld/fail2ban y confirmar deshabilitacion de root por SSH.".to_string(),
                )
            };

            alertas.push(Alerta {
                severidad,
                regla,
                mitre_id: "T1110.001".to_string(),
                mitre_nombre: "Brute Force: Password Guessing".to_string(),
                ip_origen: ip,
                detalle: format!(
                    "{} intentos fallidos de autenticacion SSH (usuarios probados: {}). Acceso exitoso posterior: {}.",
                    intentos,
                    lista_usuarios,
                    if hubo_exito { "SI" } else { "NO" }
                ),
                recomendacion,
            });
        }
    }

    alertas
}

fn extraer_usuario_linux(linea: &str) -> Option<String> {
    if let Some(idx) = linea.find("for invalid user ") {
        return linea[idx + "for invalid user ".len()..]
            .split_whitespace()
            .next()
            .map(str::to_string);
    }
    if let Some(idx) = linea.find("for ") {
        return linea[idx + "for ".len()..]
            .split_whitespace()
            .next()
            .map(str::to_string);
    }
    None
}

/// Analiza logs de seguridad de Windows exportados en CSV:
/// Formato esperado: Timestamp,Computer,EventID,Account,IpAddress,Details
fn analizar_windows_csv(contenido: &str) -> Vec<Alerta> {
    let mut fallos_por_ip: HashMap<String, usize> = HashMap::new();
    let mut exitos_por_ip: HashSet<String> = HashSet::new();
    let mut alertas = Vec::new();

    for (idx, linea) in contenido.lines().enumerate() {
        let limpia = linea.trim();
        if limpia.is_empty() || (idx == 0 && limpia.to_lowercase().starts_with("timestamp,")) {
            continue;
        }
        let cols: Vec<&str> = limpia.splitn(6, ',').map(str::trim).collect();
        if cols.len() < 6 {
            continue;
        }
        let (ts, equipo, event_id, cuenta, ip, detalle_raw) =
            (cols[0], cols[1], cols[2], cols[3], cols[4], cols[5]);

        match event_id {
            "4625" => {
                *fallos_por_ip.entry(ip.to_string()).or_insert(0) += 1;
            }
            "4624" => {
                exitos_por_ip.insert(ip.to_string());
            }
            "4720" => {
                alertas.push(Alerta {
                    severidad: "ALTA".to_string(),
                    regla: "Creacion de Cuenta de Usuario Local (EventID 4720)".to_string(),
                    mitre_id: "T1136.001".to_string(),
                    mitre_nombre: "Create Account: Local Account".to_string(),
                    ip_origen: ip.to_string(),
                    detalle: format!(
                        "[{}] Equipo {}: cuenta '{}' involucrada. Detalle: {}",
                        ts, equipo, cuenta, detalle_raw
                    ),
                    recomendacion: "Validar contra sistema de tickets (Jira/ServiceNow) si existe cambio aprobado; si no esta autorizado, deshabilitar cuenta y escalar a Tier 2.".to_string(),
                });
            }
            "7045" => {
                alertas.push(Alerta {
                    severidad: "ALTA".to_string(),
                    regla: "Instalacion de Nuevo Servicio en Windows (EventID 7045)".to_string(),
                    mitre_id: "T1543.003".to_string(),
                    mitre_nombre: "Create or Modify System Process: Windows Service".to_string(),
                    ip_origen: ip.to_string(),
                    detalle: format!(
                        "[{}] Equipo {}: nuevo servicio detectado ({}). Detalle: {}",
                        ts, equipo, cuenta, detalle_raw
                    ),
                    recomendacion: "Revisar ruta del binario del servicio, verificar firma digital/hash en VirusTotal y aislar endpoint si corresponde a persistencia maliciosa.".to_string(),
                });
            }
            _ => {}
        }
    }

    let mut ips: Vec<String> = fallos_por_ip.keys().cloned().collect();
    ips.sort();

    for ip in ips {
        let intentos = fallos_por_ip[&ip];
        if intentos >= UMBRAL_FUERZA_BRUTA {
            let hubo_exito = exitos_por_ip.contains(&ip);
            alertas.push(Alerta {
                severidad: if hubo_exito { "CRITICA" } else { "ALTA" }.to_string(),
                regla: if hubo_exito {
                    "Fuerza Bruta Windows (4625) seguida de Logon Exitoso (4624)".to_string()
                } else {
                    "Intento de Fuerza Bruta Windows (EventID 4625)".to_string()
                },
                mitre_id: "T1110".to_string(),
                mitre_nombre: "Brute Force".to_string(),
                ip_origen: ip,
                detalle: format!(
                    "{} eventos EventID 4625 detectados. Correlacion con EventID 4624 exitoso desde misma IP: {}.",
                    intentos,
                    if hubo_exito { "SI" } else { "NO" }
                ),
                recomendacion: "Revisar eventos 4624/4688 posteriores, bloquear IP origen en firewall perimetral y forzar cambio de contraseña si hubo acceso exitoso.".to_string(),
            });
        }
    }

    alertas
}

/// Genera un reporte estructurado estilo CSIRT (NIST SP 800-61).
fn generar_reporte_markdown(
    ruta_archivo: &str,
    tipo_log: &str,
    sha256: &str,
    total_lineas: usize,
    alertas: &[Alerta],
) -> String {
    let mut md = String::new();
    md.push_str("# Reporte de Analisis de Seguridad (Formato CSIRT / NIST SP 800-61)\n\n");
    md.push_str("## 1. Identificacion y Cadena de Custodia (Evidencia Digital)\n");
    md.push_str(&format!("- **Archivo analizado:** `{}`\n", ruta_archivo));
    md.push_str(&format!("- **Fuente de logs:** {}\n", tipo_log));
    md.push_str(&format!("- **Lineas procesadas:** {}\n", total_lineas));
    md.push_str(&format!("- **Hash SHA-256 (integridad de evidencia):** `{}`\n", sha256));
    md.push_str(&format!("- **Alertas detectadas:** {}\n\n", alertas.len()));

    md.push_str("## 2. Alertas Correlacionadas y Mapeo MITRE ATT&CK\n\n");
    if alertas.is_empty() {
        md.push_str("No se detectaron alertas que superen los umbrales configurados.\n");
    } else {
        md.push_str("| Severidad | Regla SIEM | MITRE ATT&CK | IP / Origen | Detalle |\n");
        md.push_str("|---|---|---|---|---|\n");
        for a in alertas {
            md.push_str(&format!(
                "| **{}** | {} | `{}` ({}) | `{}` | {} |\n",
                a.severidad, a.regla, a.mitre_id, a.mitre_nombre, a.ip_origen, a.detalle
            ));
        }

        md.push_str("\n## 3. Indicadores de Compromiso (IoCs) y Acciones de Contencion\n\n");
        for (i, a) in alertas.iter().enumerate() {
            md.push_str(&format!(
                "### Caso #{}: {} (`{}`)\n- **Severidad:** {}\n- **IP / Indicador:** `{}`\n- **Accion recomendada (Contencion / Escalamiento):** {}\n\n",
                i + 1, a.regla, a.mitre_id, a.severidad, a.ip_origen, a.recomendacion
            ));
        }
    }

    md
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Uso: cargo run -- <ruta_al_archivo_de_log> [ruta_reporte_salida.md]");
        eprintln!("Ejemplos:");
        eprintln!("  cargo run -- datos_lab/linux_auth.log reportes/reporte_linux.md");
        eprintln!("  cargo run -- datos_lab/windows_security.csv reportes/reporte_windows.md");
        std::process::exit(1);
    }

    let ruta_entrada = &args[1];
    let ruta_salida = args.get(2).cloned();

    let bytes = fs::read(ruta_entrada).unwrap_or_else(|e| {
        eprintln!("Error al leer '{}': {}", ruta_entrada, e);
        std::process::exit(1);
    });
    let sha256 = calcular_sha256(&bytes);
    let contenido = String::from_utf8_lossy(&bytes);
    let total_lineas = contenido.lines().count();

    let es_csv = Path::new(ruta_entrada)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("csv"))
        .unwrap_or(false);

    let (tipo_log, alertas) = if es_csv {
        ("Windows Security Event Log (CSV)", analizar_windows_csv(&contenido))
    } else {
        ("Linux Auth / Secure Log (SSH)", analizar_linux_auth(&contenido))
    };

    let reporte = generar_reporte_markdown(ruta_entrada, tipo_log, &sha256, total_lineas, &alertas);

    println!("============================================================");
    println!("ANALISIS COMPLETADO ({})", tipo_log);
    println!("Archivo : {}", ruta_entrada);
    println!("SHA-256 : {}", sha256);
    println!("Alertas : {}", alertas.len());
    println!("============================================================");
    for a in &alertas {
        println!("[{}] {} ({}) | IP: {}", a.severidad, a.regla, a.mitre_id, a.ip_origen);
        println!("  -> {}", a.detalle);
    }

    if let Some(out_path) = ruta_salida {
        if let Some(parent) = Path::new(&out_path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        fs::write(&out_path, reporte).unwrap_or_else(|e| {
            eprintln!("Error al escribir reporte '{}': {}", out_path, e);
            std::process::exit(1);
        });
        println!("Reporte CSIRT guardado en: {}", out_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prueba_sha256_conocido() {
        let hash = calcular_sha256(b"hola");
        assert_eq!(
            hash,
            "b221d9dbb083a7f33428d7c2a3c3198ae925614d70210e28716ccaa7cd4ddb79"
        );
    }

    #[test]
    fn detecta_fuerza_bruta_ssh_critica_con_acceso_exitoso() {
        let log = "\
Dec 25 10:00:01 srv-lab sshd[101]: Failed password for invalid user admin from 198.51.100.45 port 50112 ssh2
Dec 25 10:00:02 srv-lab sshd[102]: Failed password for root from 198.51.100.45 port 50113 ssh2
Dec 25 10:00:03 srv-lab sshd[103]: Failed password for root from 198.51.100.45 port 50114 ssh2
Dec 25 10:00:04 srv-lab sshd[104]: Failed password for soporte from 198.51.100.45 port 50115 ssh2
Dec 25 10:00:05 srv-lab sshd[105]: Failed password for soporte from 198.51.100.45 port 50116 ssh2
Dec 25 10:00:09 srv-lab sshd[106]: Accepted password for soporte from 198.51.100.45 port 50120 ssh2
";
        let alertas = analizar_linux_auth(log);
        assert_eq!(alertas.len(), 1);
        assert_eq!(alertas[0].severidad, "CRITICA");
        assert_eq!(alertas[0].mitre_id, "T1110.001");
        assert_eq!(alertas[0].ip_origen, "198.51.100.45");
    }

    #[test]
    fn detecta_eventos_windows_4625_4720_7045() {
        let csv = "\
Timestamp,Computer,EventID,Account,IpAddress,Details
2026-12-25T12:00:01Z,DC-LAB01,4625,admin,203.0.113.77,Bad password
2026-12-25T12:00:02Z,DC-LAB01,4625,admin,203.0.113.77,Bad password
2026-12-25T12:00:03Z,DC-LAB01,4625,admin,203.0.113.77,Bad password
2026-12-25T12:00:04Z,DC-LAB01,4625,admin,203.0.113.77,Bad password
2026-12-25T12:00:05Z,DC-LAB01,4625,admin,203.0.113.77,Bad password
2026-12-25T12:00:10Z,DC-LAB01,4624,admin,203.0.113.77,LogonType 10 RDP
2026-12-25T12:01:00Z,DC-LAB01,4720,svc_backup_temp,203.0.113.77,Local account created
2026-12-25T12:02:00Z,DC-LAB01,7045,WinUpdateHelper,203.0.113.77,C:\\Users\\Public\\upd.exe
";
        let alertas = analizar_windows_csv(csv);
        assert_eq!(alertas.len(), 3);
        assert!(alertas.iter().any(|a| a.mitre_id == "T1110" && a.severidad == "CRITICA"));
        assert!(alertas.iter().any(|a| a.mitre_id == "T1136.001"));
        assert!(alertas.iter().any(|a| a.mitre_id == "T1543.003"));
    }
}
