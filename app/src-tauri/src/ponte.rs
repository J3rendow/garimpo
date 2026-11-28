//! Ponte local para o player do celular.
//!
//! O VLC (ou outro player) não sabe assinar pedido. Então o app escuta em
//! 127.0.0.1, numa porta qualquer, e repassa ao PC cada pedido do player já
//! assinado com a chave do aparelho, inclusive o `Range`, para dar para pular
//! para qualquer ponto do vídeo.
//!
//! Cada arquivo aberto ganha um link com 128 bits aleatórios que vale 12 h.
//! Sem o link, a porta não responde nada: outro app do celular que achasse a
//! porta não teria o que pedir. A ponte só repassa rotas que o próprio app
//! registrou (`/v1/pasta/arquivo`), nunca uma rota vinda do player.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use tauri::{AppHandle, Manager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const VALIDADE: Duration = Duration::from_secs(12 * 3600);

pub struct Ponte {
    pub porta: u16,
    links: Mutex<HashMap<String, (String, Instant)>>,
}

impl Ponte {
    pub fn registrar(&self, rota: String) -> Result<String, String> {
        let mut n = [0u8; 16];
        getrandom::getrandom(&mut n).map_err(|e| e.to_string())?;
        let token = hex::encode(n);
        let mut l = self.links.lock().unwrap();
        l.retain(|_, (_, t)| t.elapsed() < VALIDADE);
        l.insert(token.clone(), (rota, Instant::now()));
        Ok(token)
    }

    fn rota(&self, token: &str) -> Option<String> {
        let l = self.links.lock().unwrap();
        l.get(token).filter(|(_, t)| t.elapsed() < VALIDADE).map(|(r, _)| r.clone())
    }
}

/// Abre a porta e guarda a ponte no estado do app.
pub fn iniciar(app: AppHandle) -> std::io::Result<()> {
    let ouvinte = std::net::TcpListener::bind("127.0.0.1:0")?;
    ouvinte.set_nonblocking(true)?;
    let porta = ouvinte.local_addr()?.port();
    app.manage(Ponte { porta, links: Mutex::new(HashMap::new()) });
    tauri::async_runtime::spawn(async move {
        let Ok(ouvinte) = TcpListener::from_std(ouvinte) else { return };
        loop {
            let Ok((sock, _)) = ouvinte.accept().await else {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = atender(app, sock).await;
            });
        }
    });
    Ok(())
}

async fn simples(sock: &mut TcpStream, status: u16, texto: &str) -> Result<(), String> {
    let r = format!("HTTP/1.1 {status} {texto}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    sock.write_all(r.as_bytes()).await.map_err(|e| e.to_string())
}

async fn atender(app: AppHandle, mut sock: TcpStream) -> Result<(), String> {
    // Cabeçalho do pedido do player: no máximo 16 KB, em até 15 s.
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let fim = loop {
        let n = tokio::time::timeout(Duration::from_secs(15), sock.read(&mut tmp))
            .await
            .map_err(|_| "tempo esgotado".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 16 * 1024 {
            return simples(&mut sock, 431, "Request Header Fields Too Large").await;
        }
    };
    let cabeca = String::from_utf8_lossy(&buf[..fim]).into_owned();
    let mut linhas = cabeca.split("\r\n");
    let mut primeira = linhas.next().unwrap_or("").split(' ');
    let metodo = primeira.next().unwrap_or("").to_string();
    let alvo = primeira.next().unwrap_or("").to_string();
    let mut range = None;
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            if k.trim().eq_ignore_ascii_case("range")
                && v.len() < 128
                && v.starts_with("bytes=")
                && v[6..].bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b',' || b == b' ')
            {
                range = Some(v.to_string());
            }
        }
    }
    if metodo != "GET" && metodo != "HEAD" {
        return simples(&mut sock, 405, "Method Not Allowed").await;
    }
    let token = alvo.trim_start_matches('/').split('/').next().unwrap_or("").to_string();
    let rota = match app.state::<Ponte>().rota(&token) {
        Some(r) => r,
        None => return simples(&mut sock, 404, "Not Found").await,
    };
    let estado = app.state::<crate::Estado>();
    let r = match crate::pedido_fluxo(&estado, &metodo, &rota, range.as_deref()).await {
        Ok(r) => r,
        Err(_) => return simples(&mut sock, 502, "Bad Gateway").await,
    };
    let status = r.status();
    let mut cab = format!("HTTP/1.1 {} {}\r\n", status.as_u16(), status.canonical_reason().unwrap_or(""));
    for nome in ["content-type", "content-length", "content-range", "accept-ranges", "last-modified", "etag"] {
        if let Some(v) = r.headers().get(nome).and_then(|v| v.to_str().ok()) {
            cab.push_str(&format!("{nome}: {v}\r\n"));
        }
    }
    cab.push_str("Connection: close\r\n\r\n");
    sock.write_all(cab.as_bytes()).await.map_err(|e| e.to_string())?;
    if metodo == "HEAD" {
        return Ok(());
    }
    // O player fecha a conexão quando pula para outro ponto: aí a escrita falha
    // e o pedido ao PC é largado junto.
    let mut fluxo = r.bytes_stream();
    while let Some(pedaco) = fluxo.next().await {
        let pedaco = pedaco.map_err(|e| e.to_string())?;
        sock.write_all(&pedaco).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}
