//! Cliente do clamd pelo socket Unix compartilhado.
//!
//! O clamd roda em outro contêiner, também sem rede. Ele lê a quarentena
//! somente-leitura e responde só o veredito.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub struct Clamd {
    socket: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Av {
    Limpo,
    /// Assinatura de ameaça conhecida.
    Ameaca(String),
    /// Alerta heurístico (senha, macro, programa indesejado, executável quebrado).
    Heuristica(String),
    /// O arquivo passou do limite de leitura do antivírus.
    Limite(String),
    Erro(String),
}

impl Clamd {
    pub fn new(socket: impl Into<String>) -> Self {
        Self { socket: socket.into() }
    }

    fn comando(&self, cmd: &str, prazo: Duration) -> std::io::Result<String> {
        let mut s = UnixStream::connect(&self.socket)?;
        s.set_read_timeout(Some(prazo))?;
        s.set_write_timeout(Some(Duration::from_secs(10)))?;
        s.write_all(format!("z{cmd}\0").as_bytes())?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp)?;
        while resp.last() == Some(&0) || resp.last() == Some(&b'\n') {
            resp.pop();
        }
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }

    pub fn ping(&self) -> bool {
        self.comando("PING", Duration::from_secs(5)).map(|r| r == "PONG").unwrap_or(false)
    }

    /// `ClamAV 1.5.5/28192/Mon Nov 23 09:24:12 2026` → (versão, data da base).
    pub fn versao(&self) -> Option<(String, Option<String>)> {
        let r = self.comando("VERSION", Duration::from_secs(5)).ok()?;
        let mut partes = r.splitn(3, '/');
        let versao = partes.next()?.trim().to_string();
        let _numero = partes.next();
        let data = partes.next().map(|d| d.trim().to_string());
        Some((versao, data))
    }

    /// Verifica um arquivo pelo caminho (o clamd vê o mesmo caminho).
    pub fn verificar(&self, caminho: &Path) -> Av {
        let p = caminho.to_string_lossy();
        // O caminho vem da sentinela (nome de preparo seguro), nunca do torrent.
        let resp = match self.comando(&format!("SCAN {p}"), Duration::from_secs(1800)) {
            Ok(r) => r,
            Err(e) => return Av::Erro(format!("sem resposta do antivírus: {e}")),
        };
        let veredito = resp.rsplit_once(": ").map(|(_, v)| v.trim()).unwrap_or(resp.trim());
        if veredito == "OK" {
            return Av::Limpo;
        }
        if let Some(nome) = veredito.strip_suffix(" FOUND") {
            let nome = nome.trim().to_string();
            if nome.starts_with("Heuristics.Limits.Exceeded") {
                return Av::Limite(nome);
            }
            if nome.starts_with("Heuristics.") || nome.starts_with("PUA.") {
                return Av::Heuristica(nome);
            }
            return Av::Ameaca(nome);
        }
        Av::Erro(veredito.chars().take(200).collect())
    }
}
