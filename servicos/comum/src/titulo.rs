//! Lê o nome de um lançamento ("Duna.Parte.Dois.2024.2160p.WEB-DL.DDP5.1.HDR.x265-GRUPO")
//! e separa obra, ano, temporada, qualidade, idioma e grupo.
//!
//! Serve para filtrar por qualidade, agrupar versões da mesma obra e
//! interpretar a busca. É heurística: nome de torrent não tem padrão.
//!
//! Marcadores "fortes" (ano, resolução, SxxEyy, codec, fonte inequívoca)
//! delimitam onde o nome da obra termina. Marcadores "fracos" são palavras
//! comuns ("Web", "Leg", "Dub", "Multi") e só valem depois de um forte, para
//! "Charlotte's Web 2006" não virar a obra "Charlotte's" de fonte WEB.

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lancamento {
    pub obra: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ano: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temporada: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub episodio: Option<u16>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temporada_completa: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolucao: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fonte: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hdr: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audio: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub idiomas: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grupo: Option<String>,
    /// Gravação de cinema (CAM, TS, TC): qualidade ruim quase sempre.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cam: bool,
    /// Chave para juntar versões da mesma obra: obra normalizada + ano + episódio.
    pub chave: String,
}

struct Padrao {
    re: Regex,
    valor: &'static str,
}

const ANTES: &str = r"(?:^|[\s._\-\[\(\{+])";
const DEPOIS: &str = r"(?:$|[\s._\-\]\)\}+,])";

fn marcador(corpo: &str) -> Regex {
    Regex::new(&format!(r"(?i){ANTES}(?:{corpo}){DEPOIS}")).expect("regex fixa")
}

fn padroes(lista: &[(&str, &'static str)]) -> Vec<Padrao> {
    lista.iter().map(|(c, v)| Padrao { re: marcador(c), valor: v }).collect()
}

struct Tabelas {
    episodio: Regex,
    episodio_x: Regex,
    anime_episodio: Regex,
    temporada: Regex,
    temporada_palavra: Regex,
    completa: Regex,
    ano: Regex,
    resolucao: Regex,
    quatro_k: Regex,
    fonte_forte: Vec<Padrao>,
    fonte_fraca: Vec<Padrao>,
    codec: Vec<Padrao>,
    hdr: Vec<Padrao>,
    audio: Vec<Padrao>,
    idioma: Vec<Padrao>,
    cam: Regex,
    grupo_fim: Regex,
    grupo_inicio: Regex,
    lixo_inicio: Regex,
}

fn tabelas() -> &'static Tabelas {
    static T: OnceLock<Tabelas> = OnceLock::new();
    T.get_or_init(|| Tabelas {
        episodio: Regex::new(r"(?i)(?:^|[\s._\-\[\(])S(\d{1,2})[\s._\-]?E(\d{1,3})(?:[\s._\-]?E\d{1,3})*").unwrap(),
        episodio_x: Regex::new(r"(?i)(?:^|[\s._\-\[\(])(\d{1,2})x(\d{2,3})(?:$|[\s._\-\]\)])").unwrap(),
        anime_episodio: Regex::new(r"\s-\s(\d{1,4})(?:v\d)?(?:\s|$|\[|\()").unwrap(),
        temporada: Regex::new(r"(?i)(?:^|[\s._\-\[\(])S(\d{1,2})(?:$|[\s._\-\]\)])").unwrap(),
        temporada_palavra: Regex::new(r"(?i)(?:^|[\s._\-\[\(])(?:season|temporada|saison|staffel)[\s._\-]*(\d{1,2})").unwrap(),
        completa: marcador(r"complete|completa|completo|full[\s._\-]season|integral|the[\s._\-]complete[\s._\-]series"),
        ano: Regex::new(r"(?:^|[\s._\-\[\(])((?:19|20)\d{2})(?:$|[\s._\-\]\)])").unwrap(),
        resolucao: Regex::new(r"(?i)(?:^|[\s._\-\[\(])(4320|2160|1440|1080|720|576|480|360)[pi](?:$|[\s._\-\]\)])").unwrap(),
        quatro_k: marcador(r"4k|uhd"),
        fonte_forte: padroes(&[
            (r"bd[\s._\-]?remux|remux", "Remux"),
            (r"blu[\s._\-]?ray|bdrip|brrip|bd25|bd50", "BluRay"),
            (r"web[\s._\-]?dl|webdl", "WEB-DL"),
            (r"web[\s._\-]?rip|webrip", "WEBRip"),
            (r"hdtv|pdtv", "HDTV"),
            (r"dvd[\s._\-]?rip|dvdrip|dvd5|dvd9", "DVD"),
            (r"hd[\s._\-]?rip|hdrip", "HDRip"),
        ]),
        fonte_fraca: padroes(&[
            (r"amzn|nf|dsnp|hmax|atvp|pcok|hulu|web", "WEB"),
            (r"dvd", "DVD"),
        ]),
        codec: padroes(&[
            (r"x\.?265|h\.?265|hevc", "HEVC"),
            (r"x\.?264|h\.?264|avc", "H.264"),
            (r"av1", "AV1"),
            (r"vp9", "VP9"),
            (r"xvid|divx", "XviD"),
        ]),
        hdr: padroes(&[
            (r"hdr10\+|hdr10plus|hdr10p", "HDR10+"),
            (r"dv|dovi|dolby[\s._\-]?vision", "Dolby Vision"),
            (r"hdr10|hdr", "HDR"),
        ]),
        audio: padroes(&[
            (r"atmos", "Atmos"),
            (r"truehd", "TrueHD"),
            (r"dts[\s._\-]?(?:hd|x|ma)(?:[\s._\-]?ma)?|dts", "DTS"),
            (r"ddp(?:[257][\s._]?[01])?|dd\+|e[\s._\-]?ac[\s._\-]?3|eac3", "DD+"),
            (r"dd(?:[257][\s._]?[01])?|ac3", "DD"),
            (r"aac(?:[257][\s._]?[01])?", "AAC"),
            (r"flac", "FLAC"),
            (r"opus", "Opus"),
            (r"mp3", "MP3"),
            (r"(?:ddp?|aac)?7[\s._]1", "7.1"),
            (r"(?:ddp?|aac)?5[\s._]1", "5.1"),
            (r"(?:ddp?|aac)?2[\s._]0", "2.0"),
        ]),
        idioma: padroes(&[
            (r"pt[\s._\-]?br|portugu[eê]s|dublado|dub|nacional|brazilian", "pt-br"),
            (r"dual[\s._\-]?(?:audio|áudio)|dual", "dual"),
            (r"multi[\s._\-]?(?:audio|lang)|multi", "multi"),
            (r"legendado|legendas?|leg|subs?|subbed", "legendado"),
            (r"eng|english|ingl[eê]s", "en"),
            (r"esp|spanish|espa[nñ]ol|latino|castellano", "es"),
            (r"jap|japanese|jpn", "ja"),
            (r"ita|italian", "it"),
            (r"fre|french|vff|vf|truefrench", "fr"),
            (r"ger|german|deutsch", "de"),
            (r"kor|korean", "ko"),
            (r"rus|russian", "ru"),
        ]),
        cam: marcador(r"cam|camrip|hdcam|ts|hdts|telesync|tc|telecine|hdtc|scr|screener|dvdscr"),
        grupo_fim: Regex::new(r"-([A-Za-z0-9][A-Za-z0-9_]{1,20})(?:\[[^\]]*\])?(?:\.[a-z0-9]{2,4})?\s*$").unwrap(),
        grupo_inicio: Regex::new(r"^\s*\[([^\]]{2,30})\]").unwrap(),
        lixo_inicio: Regex::new(r"^\s*(?:\[[^\]]*\]\s*|www\.[^\s]+\s*-?\s*)+").unwrap(),
    })
}

/// Remove acentos e baixa a caixa: "Coração" → "coracao".
pub fn dobrar(texto: &str) -> String {
    texto
        .nfd()
        .filter(|c| !('\u{0300}'..='\u{036f}').contains(c))
        .collect::<String>()
        .to_lowercase()
}

/// Palavras para comparar títulos: sem acento, sem pontuação.
pub fn palavras(texto: &str) -> Vec<String> {
    dobrar(texto)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// Posição e valor do primeiro padrão da lista que aparece no título.
fn primeiro(titulo: &str, lista: &[Padrao], depois_de: usize) -> Option<(usize, &'static str)> {
    let mut melhor: Option<(usize, &'static str)> = None;
    for p in lista {
        for m in p.re.find_iter(titulo) {
            if m.start() < depois_de {
                continue;
            }
            if melhor.is_none_or(|(i, _)| m.start() < i) {
                melhor = Some((m.start(), p.valor));
            }
            break;
        }
    }
    melhor
}

/// Todos os valores da lista presentes depois de `depois_de`, na ordem em que aparecem.
fn todos(titulo: &str, lista: &[Padrao], depois_de: usize) -> Vec<String> {
    let mut v: Vec<(usize, &'static str)> = Vec::new();
    for p in lista {
        if let Some(m) = p.re.find_iter(titulo).find(|m| m.start() >= depois_de) {
            if !v.iter().any(|(_, x)| *x == p.valor) {
                v.push((m.start(), p.valor));
            }
        }
    }
    v.sort();
    v.into_iter().map(|(_, x)| x.to_string()).collect()
}

pub fn analisar(titulo: &str) -> Lancamento {
    let t = tabelas();
    let mut l = Lancamento::default();
    // Posições dos marcadores fortes; o menor delimita o nome da obra.
    let mut fortes: Vec<usize> = Vec::new();
    let inicio = |m: Option<regex::Match<'_>>| m.map(|m| m.start()).unwrap_or(0);

    if let Some(c) = t.grupo_inicio.captures(titulo) {
        let g = c[1].trim();
        if !t.resolucao.is_match(&format!(" {g} ")) && !g.chars().all(|c| c.is_ascii_digit()) {
            l.grupo = Some(g.to_string());
        }
    }

    if let Some(c) = t.episodio.captures(titulo) {
        l.temporada = c[1].parse().ok();
        l.episodio = c[2].parse().ok();
        fortes.push(inicio(c.get(0)));
    } else if let Some(c) = t.episodio_x.captures(titulo) {
        l.temporada = c[1].parse().ok();
        l.episodio = c[2].parse().ok();
        fortes.push(inicio(c.get(0)));
    } else if let Some(c) = t.temporada.captures(titulo) {
        l.temporada = c[1].parse().ok();
        fortes.push(inicio(c.get(0)));
    } else if let Some(c) = t.temporada_palavra.captures(titulo) {
        l.temporada = c[1].parse().ok();
        fortes.push(inicio(c.get(0)));
    } else if l.grupo.is_some() {
        // Anime: "[Grupo] Titulo - 07 [1080p]".
        if let Some(c) = t.anime_episodio.captures(titulo) {
            l.episodio = c[1].parse().ok();
            fortes.push(inicio(c.get(0)));
        }
    }

    // Ano: o último que aparece ("Blade Runner 2049 2017" → 2017), nunca no começo ("1917 (2019)").
    // A busca recomeça logo depois de cada ano, porque o separador entre dois anos é um só.
    let mut ultimo_ano = None;
    let mut pos = 0;
    while let Some(c) = t.ano.captures_at(titulo, pos) {
        let Some(m) = c.get(1) else { break };
        pos = m.end();
        ultimo_ano = Some(c);
    }
    if let Some(c) = ultimo_ano {
        if let Some(m) = c.get(1) {
            let ano: u16 = m.as_str().parse().unwrap_or(0);
            let no_comeco = titulo[..m.start()].trim_matches(|c: char| !c.is_alphanumeric()).is_empty();
            if (1900..=2100).contains(&ano) && !no_comeco {
                l.ano = Some(ano);
                fortes.push(m.start());
            }
        }
    }

    if let Some(c) = t.resolucao.captures(titulo) {
        l.resolucao = Some(format!("{}p", &c[1]));
        fortes.push(inicio(c.get(0)));
    }
    if let Some((i, v)) = primeiro(titulo, &t.fonte_forte, 0) {
        l.fonte = Some(v.into());
        fortes.push(i);
    }
    if let Some((i, v)) = primeiro(titulo, &t.codec, 0) {
        l.codec = Some(v.into());
        fortes.push(i);
    }

    let forte = fortes.iter().min().copied();
    // Fracos só valem depois do primeiro forte; sem nenhum forte, valem em qualquer lugar.
    let apos = forte.unwrap_or(0);

    if l.resolucao.is_none() && t.quatro_k.find(&titulo[apos..]).is_some() {
        l.resolucao = Some("2160p".into());
    }
    if l.fonte.is_none() {
        l.fonte = primeiro(titulo, &t.fonte_fraca, apos).map(|(_, v)| v.to_string());
    }
    if forte.is_some() && t.completa.find(&titulo[apos..]).is_some() {
        l.temporada_completa = true;
    }
    l.hdr = todos(titulo, &t.hdr, apos);
    if l.hdr.iter().any(|h| h == "HDR10+") {
        l.hdr.retain(|h| h != "HDR");
    }
    l.audio = todos(titulo, &t.audio, apos);
    if l.audio.iter().any(|a| a == "DD+") {
        l.audio.retain(|a| a != "DD");
    }
    l.idiomas = todos(titulo, &t.idioma, apos);
    if forte.is_some() && t.cam.find(&titulo[apos..]).is_some() {
        let fonte_boa = matches!(l.fonte.as_deref(), Some("Remux" | "BluRay" | "WEB-DL" | "WEBRip" | "HDTV" | "DVD"));
        l.cam = !fonte_boa;
    }
    if l.grupo.is_none() {
        if let Some(c) = t.grupo_fim.captures(titulo) {
            let g = &c[1];
            let depois_do_forte = forte.is_some_and(|f| c.get(0).is_some_and(|m| m.start() >= f));
            let tecnico = ["dl", "rip", "264", "265", "hd", "ma", "x", "hdr", "br", "pt", "audio", "dual", "web", "ray"];
            if depois_do_forte && !tecnico.contains(&g.to_lowercase().as_str()) && !g.chars().all(|c| c.is_ascii_digit()) {
                l.grupo = Some(g.to_string());
            }
        }
    }

    let corte = forte.unwrap_or(titulo.len()).min(titulo.len());
    let obra_bruta = t.lixo_inicio.replace(&titulo[..corte], "");
    let obra = obra_bruta
        .replace(['.', '_'], " ")
        .trim_matches(|c: char| c.is_whitespace() || "-[](){}:+,".contains(c))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    l.obra = if obra.is_empty() { titulo.trim().to_string() } else { obra };

    let mut chave = palavras(&l.obra).join(" ");
    if let Some(a) = l.ano {
        chave.push_str(&format!("|{a}"));
    }
    match (l.temporada, l.episodio) {
        (Some(s), Some(e)) => chave.push_str(&format!("|s{s:02}e{e:02}")),
        (Some(s), None) => chave.push_str(&format!("|s{s:02}")),
        (None, Some(e)) => chave.push_str(&format!("|e{e:02}")),
        _ => {}
    }
    l.chave = chave;
    l
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn filme_completo() {
        let l = analisar("Duna.Parte.Dois.2024.2160p.WEB-DL.DDP5.1.Atmos.DV.HDR.x265-GRUPO");
        assert_eq!(l.obra, "Duna Parte Dois");
        assert_eq!(l.ano, Some(2024));
        assert_eq!(l.resolucao.as_deref(), Some("2160p"));
        assert_eq!(l.fonte.as_deref(), Some("WEB-DL"));
        assert_eq!(l.codec.as_deref(), Some("HEVC"));
        assert!(l.hdr.contains(&"Dolby Vision".to_string()) && l.hdr.contains(&"HDR".to_string()), "{:?}", l.hdr);
        assert!(l.audio.contains(&"DD+".to_string()) && l.audio.contains(&"Atmos".to_string()), "{:?}", l.audio);
        assert_eq!(l.grupo.as_deref(), Some("GRUPO"));
        assert_eq!(l.chave, "duna parte dois|2024");
    }

    #[test]
    fn ano_no_titulo() {
        let l = analisar("Blade Runner 2049 2017 1080p BluRay x264");
        assert_eq!(l.obra, "Blade Runner 2049");
        assert_eq!(l.ano, Some(2017));
        let l = analisar("1917 (2019) [1080p]");
        assert_eq!(l.obra, "1917");
        assert_eq!(l.ano, Some(2019));
    }

    #[test]
    fn palavra_comum_nao_corta_a_obra() {
        let l = analisar("Charlotte's Web 2006 1080p BluRay");
        assert_eq!(l.obra, "Charlotte's Web");
        assert_eq!(l.fonte.as_deref(), Some("BluRay"));
        let l = analisar("Peg Leg 2019 720p");
        assert_eq!(l.obra, "Peg Leg");
        assert!(l.idiomas.is_empty());
    }

    #[test]
    fn serie_e_idioma() {
        let l = analisar("The.Bear.S03E05.1080p.WEB.h264-ETHEL");
        assert_eq!(l.obra, "The Bear");
        assert_eq!((l.temporada, l.episodio), (Some(3), Some(5)));
        assert_eq!(l.fonte.as_deref(), Some("WEB"));
        assert_eq!(l.codec.as_deref(), Some("H.264"));
        assert_eq!(l.grupo.as_deref(), Some("ETHEL"));
        assert_eq!(l.chave, "the bear|s03e05");
        let l = analisar("Coração de Cowboy S01 Completa 720p Dublado PT-BR");
        assert_eq!(l.obra, "Coração de Cowboy");
        assert_eq!(l.temporada, Some(1));
        assert!(l.temporada_completa);
        assert_eq!(l.idiomas, vec!["pt-br".to_string()]);
        assert_eq!(l.chave, "coracao de cowboy|s01");
    }

    #[test]
    fn anime_e_cinema() {
        let l = analisar("[SubsPlease] Frieren - 07 (1080p) [ABCD1234].mkv");
        assert_eq!(l.grupo.as_deref(), Some("SubsPlease"));
        assert_eq!(l.obra, "Frieren");
        assert_eq!(l.episodio, Some(7));
        assert_eq!(l.resolucao.as_deref(), Some("1080p"));
        let l = analisar("Filme Novo 2025 HDCAM x264");
        assert!(l.cam);
        let l = analisar("Filme Bom 2025 1080p WEB-DL x264");
        assert!(!l.cam);
    }

    #[test]
    fn titulo_sem_marcador_fica_inteiro() {
        let l = analisar("Debian 12 netinst amd64");
        assert_eq!(l.obra, "Debian 12 netinst amd64");
        assert!(l.resolucao.is_none() && l.fonte.is_none());
    }

    #[test]
    fn dobra_acentos() {
        assert_eq!(dobrar("Coração ÁGUA"), "coracao agua");
        assert_eq!(palavras("Ação: Parte-2!"), vec!["acao", "parte", "2"]);
    }
}
