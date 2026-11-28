//! Magnet: leitura e reconstrução.
//!
//! Um magnet traz muito mais que o infohash: `ws` (semente web, uma URL que o
//! cliente baixa), `xs` e `as` (URLs de onde buscar o .torrent), `x.pe`
//! (endereço de peer) e `tr` (trackers). Qualquer um desses pode apontar para
//! dentro da rede local. Por isso o magnet que chega nunca é repassado: ele é
//! lido, e um novo é montado só com o infohash, um nome limpo e trackers
//! públicos conferidos.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::nomes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Magnet {
    /// Infohash v1 em hex minúsculo.
    pub infohash: String,
    pub nome: Option<String>,
    pub trackers: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ErroMagnet {
    #[error("não é um link magnet")]
    NaoEMagnet,
    #[error("link magnet grande demais")]
    GrandeDemais,
    #[error("o magnet não traz infohash v1 (btih)")]
    SemInfohash,
    #[error("infohash inválido")]
    InfohashInvalido,
}

const MAX_MAGNET: usize = 16 * 1024;
const MAX_TRACKERS: usize = 25;

pub fn ler(texto: &str) -> Result<Magnet, ErroMagnet> {
    let texto = texto.trim();
    if texto.len() > MAX_MAGNET {
        return Err(ErroMagnet::GrandeDemais);
    }
    let consulta = texto
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("magnet:?"))
        .map(|_| &texto[8..])
        .ok_or(ErroMagnet::NaoEMagnet)?;

    let mut infohash = None;
    let mut nome = None;
    let mut trackers = Vec::new();
    for (chave, valor) in form_urlencoded::parse(consulta.as_bytes()) {
        let chave = chave.to_ascii_lowercase();
        // xt.1, xt.2 também valem (vários xt num só magnet).
        let base = chave.split('.').next().unwrap_or("");
        match base {
            "xt" => {
                let v = valor.trim();
                if let Some(h) = strip_prefix_ci(v, "urn:btih:") {
                    if infohash.is_none() {
                        infohash = Some(normalizar_infohash(h)?);
                    }
                }
            }
            "dn" if nome.is_none() => {
                let limpo = nomes::limpar_texto(&valor, 300);
                if !limpo.texto.is_empty() {
                    nome = Some(limpo.texto);
                }
            }
            "tr" if trackers.len() < MAX_TRACKERS => {
                if let Some(t) = tracker_publico(&valor) {
                    if !trackers.contains(&t) {
                        trackers.push(t);
                    }
                }
            }
            // ws, xs, as, x.pe, kt, mt, so e o resto: ignorados de propósito.
            _ => {}
        }
    }
    let infohash = infohash.ok_or(ErroMagnet::SemInfohash)?;
    Ok(Magnet { infohash, nome, trackers })
}

impl Magnet {
    pub fn so_hash(infohash: &str) -> Result<Self, ErroMagnet> {
        Ok(Magnet { infohash: normalizar_infohash(infohash)?, nome: None, trackers: Vec::new() })
    }

    /// Junta trackers extras (já conferidos) sem repetir.
    pub fn com_trackers(mut self, extras: &[String]) -> Self {
        for t in extras {
            if self.trackers.len() >= MAX_TRACKERS {
                break;
            }
            if let Some(t) = tracker_publico(t) {
                if !self.trackers.contains(&t) {
                    self.trackers.push(t);
                }
            }
        }
        self
    }

    /// Monta o magnet limpo que vai para o cliente de torrent.
    pub fn para_uri(&self) -> String {
        let mut s = format!("magnet:?xt=urn:btih:{}", self.infohash);
        let mut enc = form_urlencoded::Serializer::new(String::new());
        if let Some(n) = &self.nome {
            enc.append_pair("dn", n);
        }
        for t in &self.trackers {
            enc.append_pair("tr", t);
        }
        let resto = enc.finish();
        if !resto.is_empty() {
            s.push('&');
            s.push_str(&resto);
        }
        s
    }
}

/// Aceita hex (40) ou base32 (32) e devolve hex minúsculo.
pub fn normalizar_infohash(h: &str) -> Result<String, ErroMagnet> {
    let h = h.trim();
    if h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(h.to_ascii_lowercase());
    }
    if h.len() == 32 {
        let bytes = base32(h).ok_or(ErroMagnet::InfohashInvalido)?;
        return Ok(hex::encode(bytes));
    }
    Err(ErroMagnet::InfohashInvalido)
}

fn base32(s: &str) -> Option<Vec<u8>> {
    let mut saida = Vec::with_capacity(20);
    let mut buffer: u64 = 0;
    let mut bits = 0u32;
    for b in s.bytes() {
        let v = match b.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        } as u64;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            saida.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    (saida.len() == 20).then_some(saida)
}

fn strip_prefix_ci<'a>(s: &'a str, prefixo: &str) -> Option<&'a str> {
    s.get(..prefixo.len())
        .filter(|p| p.eq_ignore_ascii_case(prefixo))
        .map(|_| &s[prefixo.len()..])
}

/// Devolve o tracker se ele for um endereço público aceitável.
///
/// Recusa: esquema fora de udp/http/https, usuário e senha na URL, IP de rede
/// privada, loopback, link-local, CGNAT (faixa do Tailscale), nomes sem ponto
/// e domínios de rede local (`.local`, `.lan`, `.internal`, `.ts.net`...).
pub fn tracker_publico(url: &str) -> Option<String> {
    let url = url.trim();
    if url.len() > 300 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (esquema, resto) = url.split_once("://")?;
    let esquema = esquema.to_ascii_lowercase();
    if !matches!(esquema.as_str(), "udp" | "http" | "https") {
        return None;
    }
    let autoridade = resto.split(['/', '?', '#']).next()?;
    if autoridade.contains('@') || autoridade.is_empty() {
        return None;
    }
    let (host, porta) = separar_host_porta(autoridade)?;
    if let Some(p) = porta {
        let p: u16 = p.parse().ok()?;
        if p == 0 {
            return None;
        }
    }
    let host_min = host.to_ascii_lowercase();
    if let Ok(ip) = host_min.trim_matches(['[', ']']).parse::<IpAddr>() {
        if !ip_publico(ip) {
            return None;
        }
    } else {
        if !host_min.contains('.')
            || !host_min.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
        const LOCAIS: &[&str] = &[
            ".local", ".lan", ".home", ".internal", ".intranet", ".corp", ".localhost",
            ".localdomain", ".home.arpa", ".ts.net", ".test", ".invalid", ".example",
        ];
        if host_min == "localhost" || LOCAIS.iter().any(|s| host_min.ends_with(s)) {
            return None;
        }
        // Nomes que embutem IP (10.0.0.1.nip.io, sslip.io) apontam para onde quiserem.
        if host_min.ends_with(".nip.io") || host_min.ends_with(".sslip.io") || host_min.ends_with(".xip.io") {
            return None;
        }
    }
    Some(format!("{esquema}://{resto}"))
}

fn separar_host_porta(a: &str) -> Option<(&str, Option<&str>)> {
    if let Some(r) = a.strip_prefix('[') {
        let (h, depois) = r.split_once(']')?;
        let porta = depois.strip_prefix(':');
        return Some((h, porta));
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h, Some(p))),
        Some(_) => None, // IPv6 sem colchetes
        None => Some((a, None)),
    }
}

pub fn ip_publico(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_publico(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ipv4_publico(v4);
            }
            ipv6_global(v6)
        }
    }
}

/// Só unicast global (2000::/3). Fora dele ficam loopback, ULA (fd7a: do
/// Tailscale), link-local, multicast e os formatos que embutem um IPv4
/// (::a.b.c.d, 64:ff9b::/96, 6to4 2002::/16, Teredo 2001::/32), por onde um
/// endereço da rede local poderia passar disfarçado.
fn ipv6_global(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xe000) == 0x2000
        && !(s[0] == 0x2001 && (s[1] & 0xfe00) == 0) // 2001::/23: Teredo e testes
        && !(s[0] == 0x2001 && s[1] == 0x0db8) // documentação
        && s[0] != 0x2002 // 6to4
        && !(s[0] == 0x3fff && (s[1] & 0xf000) == 0) // documentação
}

fn ipv4_publico(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10, CGNAT e Tailscale
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
        || o[0] >= 240)
}

#[cfg(test)]
mod testes {
    use super::*;

    const H: &str = "c9e15763f722f23e98a29decdfae341b98d53056";

    #[test]
    fn le_e_remonta_sem_ws_e_peer() {
        let m = ler(&format!(
            "magnet:?xt=urn:btih:{}&dn=Debian%20ISO&tr=udp%3A%2F%2Ftracker.opentrackr.org%3A1337%2Fannounce\
             &tr=http%3A%2F%2F192.168.0.1%2Fannounce&ws=http%3A%2F%2F127.0.0.1%3A8790%2Fv1&x.pe=10.0.0.5%3A6881",
            H.to_uppercase()
        ))
        .unwrap();
        assert_eq!(m.infohash, H);
        assert_eq!(m.nome.as_deref(), Some("Debian ISO"));
        assert_eq!(m.trackers, vec!["udp://tracker.opentrackr.org:1337/announce"]);
        let uri = m.para_uri();
        assert!(!uri.contains("127.0.0.1") && !uri.contains("10.0.0.5") && !uri.contains("ws="));
    }

    #[test]
    fn base32_vira_hex() {
        let m = ler("magnet:?xt=urn:btih:ZHQVOY7XELZD5GFCTXWN7LRUDOMNKMCW").unwrap();
        assert_eq!(m.infohash, H);
    }

    #[test]
    fn recusa_trackers_internos() {
        for t in [
            "http://localhost/announce",
            "udp://10.1.2.3:80",
            "http://100.120.192.104:8790/",
            "http://maquina.tail0000.ts.net/x",
            "http://router/announce",
            "http://user:pass@tracker.example.org/",
            "file:///etc/passwd",
            "http://[::1]:80/",
            "http://[fd7a:115c:a1e0::1]/",
            "http://[64:ff9b::c0a8:1]/",
            "http://[2002:c0a8:1::]/",
            "http://[::10.0.0.1]/",
            "http://127.0.0.1.nip.io/",
        ] {
            assert_eq!(tracker_publico(t), None, "{t}");
        }
        assert!(tracker_publico("https://tracker.example.com:443/announce").is_some());
    }

    #[test]
    fn sem_btih_falha() {
        assert_eq!(ler("magnet:?dn=x"), Err(ErroMagnet::SemInfohash));
        assert_eq!(ler("http://x"), Err(ErroMagnet::NaoEMagnet));
    }
}
