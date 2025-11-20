// ------------------ IMPORTS ------------------

use actix_web::{get, web, App, HttpServer, Responder, HttpResponse};
use serde::Serialize;
use tokio::time::{self, Duration};
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use std::collections::HashSet;
use std::sync::Mutex;
use std::io;

// ------------------ CONFIG GLOBAL ------------------

const ROUTER_IP: &str = "192.168.1.170";
const API_USER: &str = "admin";
const API_PASS: &str = "ConnectTec1820";
const LISTA_NOMBRE: &str = "Rust_Blocklist";
const BLOCKLIST_URL: &str = "http://localhost:8080/sample_blocklist.txt";

// ------------------ DATA STRUCTURES ------------------

#[derive(Serialize, Clone)]
struct AccessEntry {
    cliente_ip: String,
    dominio: String,
    estado: String,
}

struct AppState {
    access_log: Mutex<Vec<AccessEntry>>,
}

// ------------------ BLOCKLIST FETCH ------------------

async fn fetch_blocklist(_url: &str) -> Result<HashSet<String>, reqwest::Error> {
    // Simulación
    let sample_ips: HashSet<String> = [
        "1.1.1.1",
        "malware-site.xyz",
        "203.0.113.5",
        "banco-phishing.net",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    Ok(sample_ips)
}

// -------------------------------------------------------------------
// ------------------ CLIENTE API MIKROTIK NATIVO --------------------
// -------------------------------------------------------------------

async fn mk_write_len(stream: &mut TcpStream, len: usize) -> io::Result<()> {
    if len < 0x80 {
        stream.write_u8(len as u8).await?;
    } else if len < 0x4000 {
        stream.write_u8(((len >> 8) | 0x80) as u8).await?;
        stream.write_u8((len & 0xFF) as u8).await?;
    } else {
        return Err(io::Error::new(io::ErrorKind::Other, "len too large"));
    }
    Ok(())
}

async fn mk_write_word(stream: &mut TcpStream, word: &str) -> io::Result<()> {
    mk_write_len(stream, word.len()).await?;
    stream.write_all(word.as_bytes()).await?;
    Ok(())
}

async fn mk_send(stream: &mut TcpStream, words: &[String]) -> io::Result<()> {
    for w in words {
        mk_write_word(stream, w).await?;
    }
    mk_write_word(stream, "").await?;
    Ok(())
}

async fn mk_read_len(stream: &mut TcpStream) -> io::Result<usize> {
    let b = stream.read_u8().await?;
    if b & 0x80 == 0 {
        Ok(b as usize)
    } else {
        let b2 = stream.read_u8().await?;
        Ok(((b & 0x7F) as usize) << 8 | (b2 as usize))
    }
}

async fn mk_read_sentence(stream: &mut TcpStream) -> io::Result<Vec<String>> {
    let mut words = Vec::new();
    loop {
        let len = mk_read_len(stream).await?;
        if len == 0 {
            break;
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        words.push(String::from_utf8_lossy(&buf).to_string());
    }
    Ok(words)
}

async fn mk_login(stream: &mut TcpStream) -> io::Result<()> {
    mk_send(
        stream,
        &[
            "/login".into(),
            format!("=name={}", API_USER),
            format!("=password={}", API_PASS),
        ],
    )
    .await?;

    let reply = mk_read_sentence(stream).await?;
    if !reply.iter().any(|w| w.contains("!done")) {
        return Err(io::Error::new(io::ErrorKind::Other, "login failed"));
    }

    Ok(())
}

async fn mikrotik_add_block(ip_or_domain: &str) -> io::Result<()> {
    let mut stream = TcpStream::connect(format!("{}:8728", ROUTER_IP)).await?;

    mk_login(&mut stream).await?;

    let cmd = vec![
        "/ip/firewall/address-list/add".into(),
        format!("=list={}", LISTA_NOMBRE),
        format!("=address={}", ip_or_domain),
        "=comment=Bloqueado desde Rust".into(),
    ];

    mk_send(&mut stream, &cmd).await?;

    let _ = mk_read_sentence(&mut stream).await?;

    Ok(())
}

// ------------------ MÍKROTIK BACKGROUND JOB ------------------
async fn run_mikrotik_job(app_state: web::Data<AppState>) {
    let mut interval = time::interval(Duration::from_secs(60));

    loop {
        interval.tick().await;
        println!("\n[JOB] Buscando dominios/IPs para bloquear...");

        // Obtener blocklist
        let ips_to_block = match fetch_blocklist(BLOCKLIST_URL).await {
            Ok(list) => list,
            Err(e) => {
                eprintln!("Error blocklist: {}", e);
                continue;
            }
        };

        //---------------------------------------------------------
        // 1) Clonar log SIN await, NO mantener lock entre awaits
        //---------------------------------------------------------
        let current_log_snapshot = {
            let log = app_state.access_log.lock().unwrap();
            log.clone()
        };

        //---------------------------------------------------------
        // 2) Procesar bloqueos (con awaits permitidos)
        //---------------------------------------------------------
        let mut new_log = current_log_snapshot.clone();

        for item in ips_to_block {
            println!("[JOB] Bloqueando: {}", item);

            // Este await ya NO está dentro de un lock → OK
            if let Err(e) = mikrotik_add_block(&item).await {
                eprintln!("ERROR bloqueando {} → {}", item, e);
                continue;
            }

            // Modificar el nuevo log local
            if let Some(pos) = new_log.iter().position(|e| e.dominio == item) {
                new_log[pos].estado = "Bloqueado".into();
            } else {
                new_log.push(AccessEntry {
                    cliente_ip: "N/A".into(),
                    dominio: item.clone(),
                    estado: "Bloqueado".into(),
                });
            }
        }

        //---------------------------------------------------------
        // 3) Guardar cambios (YA sin awaits)
        //---------------------------------------------------------
        {
            let mut log = app_state.access_log.lock().unwrap();
            *log = new_log;
        }

        println!("[JOB] Terminado. Próximo ciclo: 60s");
    }
}


// ------------------ API ENDPOINT ------------------

#[get("/api/accesos")]
async fn get_access_data(data: web::Data<AppState>) -> impl Responder {
    let log = data.access_log.lock().unwrap();
    HttpResponse::Ok()
        .insert_header(("Access-Control-Allow-Origin", "*"))
        .json(log.clone())
}

// ------------------ MAIN SERVER ------------------

#[tokio::main]
async fn main() -> io::Result<()> {
    let app_state = web::Data::new(AppState {
        access_log: Mutex::new(Vec::new()),
    });

    tokio::spawn(run_mikrotik_job(app_state.clone()));

    println!("🚀 Servidor listo en: http://127.0.0.1:8000");

    HttpServer::new(move || {
        App::new()
            .app_data(app_state.clone())
            .service(get_access_data)
    })
    .bind(("127.0.0.1", 8000))?
    .run()
    .await
}
