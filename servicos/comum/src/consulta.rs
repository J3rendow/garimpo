//! Entende o que foi digitado na busca.
//!
//! "duna parte dois 2024 4k dublado" vira: termos "duna parte dois 2024" para
//! os indexadores, e os filtros resolução 2160p e idioma pt-br, aplicados nos
//! resultados. Quem busca não precisa abrir menu de filtro para o caso comum.

use serde::{Deserialize, Serialize};

use crate::titulo::{dobrar, palavras};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Consulta {
    /// Texto enviado aos indexadores.
    pub termos: String,
    /// Outras formas de perguntar, tentadas junto (sem acento, sem o ano).
    pub variantes: Vec<String>,
    pub ano: Option<u16>,
    pub temporada: Option<u16>,
    pub episodio: Option<u16>,
    pub resolucao: Option<String>,
    pub idiomas: Vec<String>,
    pub codec: Option<String>,
    pub fonte: Option<String>,
    pub hdr: bool,
    /// Palavras da obra, sem acento, para medir relevância.
    pub palavras: Vec<String>,
}

fn resolucao(t: &str) -> Option<&'static str> {
    Some(match t {
        "4k" | "uhd" | "2160p" | "2160" => "2160p",
        "1080p" | "1080" | "fullhd" | "fhd" => "1080p",
        "720p" | "720" | "hd" => "720p",
        "480p" | "480" | "sd" => "480p",
        _ => return None,
    })
}

fn idioma(t: &str) -> Option<&'static str> {
    Some(match t {
        "dublado" | "dub" | "pt-br" | "ptbr" | "pt_br" | "portugues" | "nacional" | "brasileiro" => "pt-br",
        "legendado" | "leg" | "legenda" | "legendas" => "legendado",
        "dual" | "dual-audio" => "dual",
        "multi" => "multi",
        _ => return None,
    })
}

fn codec(t: &str) -> Option<&'static str> {
    Some(match t {
        "x265" | "h265" | "h.265" | "hevc" => "HEVC",
        "x264" | "h264" | "h.264" | "avc" => "H.264",
        "av1" => "AV1",
        _ => return None,
    })
}

fn fonte(t: &str) -> Option<&'static str> {
    Some(match t {
        "bluray" | "blu-ray" | "bdrip" | "brrip" => "BluRay",
        "remux" => "Remux",
        "web-dl" | "webdl" => "WEB-DL",
        "webrip" | "web-rip" => "WEBRip",
        "hdtv" => "HDTV",
        _ => return None,
    })
}

fn episodio(t: &str) -> Option<(u16, Option<u16>)> {
    let t = t.to_ascii_lowercase();
    if let Some(resto) = t.strip_prefix('s') {
        let (s, e) = match resto.split_once('e') {
            Some((s, e)) => (s, Some(e)),
            None => (resto, None),
        };
        let s: u16 = s.parse().ok().filter(|_| !s.is_empty() && s.len() <= 2)?;
        let e = match e {
            Some(e) => Some(e.parse().ok().filter(|_| !e.is_empty() && e.len() <= 3)?),
            None => None,
        };
        return Some((s, e));
    }
    let (s, e) = t.split_once('x')?;
    if s.is_empty() || s.len() > 2 || e.len() < 2 || e.len() > 3 {
        return None;
    }
    Some((s.parse().ok()?, Some(e.parse().ok()?)))
}

pub fn interpretar(texto: &str) -> Consulta {
    let mut c = Consulta::default();
    let mut termos: Vec<String> = Vec::new();
    let mut obra: Vec<String> = Vec::new();
    for bruto in texto.split_whitespace() {
        let t = dobrar(bruto);
        if let Some(r) = resolucao(&t) {
            c.resolucao = Some(r.into());
            continue;
        }
        if let Some(i) = idioma(&t) {
            if !c.idiomas.iter().any(|x| x == i) {
                c.idiomas.push(i.into());
            }
            continue;
        }
        if let Some(k) = codec(&t) {
            c.codec = Some(k.into());
            continue;
        }
        if let Some(f) = fonte(&t) {
            c.fonte = Some(f.into());
            continue;
        }
        if matches!(t.as_str(), "hdr" | "hdr10" | "dv" | "dolbyvision") {
            c.hdr = true;
            continue;
        }
        if let Some((s, e)) = episodio(&t) {
            c.temporada = Some(s);
            c.episodio = e;
            termos.push(bruto.to_string());
            continue;
        }
        if t.len() == 4 && t.bytes().all(|b| b.is_ascii_digit()) {
            let ano: u16 = t.parse().unwrap_or(0);
            if (1900..=2100).contains(&ano) && !obra.is_empty() {
                c.ano = Some(ano);
                termos.push(bruto.to_string());
                continue;
            }
        }
        termos.push(bruto.to_string());
        obra.push(bruto.to_string());
    }
    // Se tudo virou filtro ("4k dublado"), busca pelo texto inteiro mesmo.
    if termos.is_empty() {
        termos = texto.split_whitespace().map(str::to_string).collect();
    }
    c.termos = termos.join(" ");
    c.palavras = palavras(&obra.join(" "));

    let mut variantes = Vec::new();
    let sem_acento = dobrar(&c.termos);
    if sem_acento != c.termos.to_lowercase() {
        variantes.push(sem_acento.clone());
    }
    if let Some(a) = c.ano {
        let sem_ano: Vec<&str> = c.termos.split_whitespace().filter(|p| *p != a.to_string()).collect();
        if !sem_ano.is_empty() {
            variantes.push(dobrar(&sem_ano.join(" ")));
        }
    }
    variantes.retain(|v| !v.is_empty() && v != &c.termos);
    variantes.dedup();
    c.variantes = variantes;
    c
}

/// Se o texto colado é um magnet ou um infohash, devolve o infohash.
pub fn infohash_colado(texto: &str) -> Option<String> {
    let t = texto.trim();
    if t.len() > 7 && t[..7].eq_ignore_ascii_case("magnet:") {
        return crate::magnet::ler(t).ok().map(|m| m.infohash);
    }
    crate::magnet::normalizar_infohash(t).ok()
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn separa_filtros_dos_termos() {
        let c = interpretar("Duna Parte Dois 2024 4k dublado x265");
        assert_eq!(c.termos, "Duna Parte Dois 2024");
        assert_eq!(c.ano, Some(2024));
        assert_eq!(c.resolucao.as_deref(), Some("2160p"));
        assert_eq!(c.idiomas, vec!["pt-br".to_string()]);
        assert_eq!(c.codec.as_deref(), Some("HEVC"));
        assert_eq!(c.palavras, vec!["duna", "parte", "dois"]);
        assert!(c.variantes.contains(&"duna parte dois".to_string()));
    }

    #[test]
    fn episodio_fica_nos_termos() {
        let c = interpretar("the bear s03e05 1080p");
        assert_eq!(c.termos, "the bear s03e05");
        assert_eq!((c.temporada, c.episodio), (Some(3), Some(5)));
        let c = interpretar("severance S02");
        assert_eq!((c.temporada, c.episodio), (Some(2), None));
    }

    #[test]
    fn acento_vira_variante() {
        let c = interpretar("coração valente");
        assert_eq!(c.termos, "coração valente");
        assert_eq!(c.variantes, vec!["coracao valente".to_string()]);
    }

    #[test]
    fn titulo_que_e_numero() {
        let c = interpretar("1917");
        assert_eq!(c.termos, "1917");
        assert_eq!(c.ano, None);
        let c = interpretar("4k");
        assert_eq!(c.termos, "4k");
    }

    #[test]
    fn reconhece_hash_colado() {
        let h = "c9e15763f722f23e98a29decdfae341b98d53056";
        assert_eq!(infohash_colado(h).as_deref(), Some(h));
        assert_eq!(infohash_colado(&format!("magnet:?xt=urn:btih:{h}&dn=x")).as_deref(), Some(h));
        assert_eq!(infohash_colado("duna"), None);
    }
}
