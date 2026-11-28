//! Leitor mínimo de bencode para arquivos .torrent.
//!
//! Serve para três coisas: calcular o infohash v1 (SHA-1 dos bytes exatos do
//! dicionário `info`), listar os arquivos antes de baixar, e recusar torrents
//! que pedem link simbólico (BEP 47), que poderiam apontar para fora da
//! quarentena. Limites de tamanho e profundidade evitam bombas de memória.

use sha1::{Digest, Sha1};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ErroTorrent {
    #[error("arquivo .torrent grande demais")]
    GrandeDemais,
    #[error("bencode inválido na posição {0}")]
    Invalido(usize),
    #[error("aninhamento profundo demais")]
    FundoDemais,
    #[error("o .torrent não tem o dicionário info")]
    SemInfo,
    #[error("torrent só v2 (sem infohash v1) ainda não é aceito")]
    SoV2,
    #[error("campo obrigatório ausente: {0}")]
    Falta(&'static str),
    #[error("torrent com arquivos demais")]
    ArquivosDemais,
}

pub const MAX_TORRENT: usize = 8 * 1024 * 1024;
const MAX_PROFUNDIDADE: usize = 48;
const MAX_ARQUIVOS: usize = 200_000;

#[derive(Debug, Clone)]
pub enum Valor<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Lista(Vec<No<'a>>),
    Dict(Vec<(&'a [u8], No<'a>)>),
}

#[derive(Debug, Clone)]
pub struct No<'a> {
    pub valor: Valor<'a>,
    pub ini: usize,
    pub fim: usize,
}

impl<'a> No<'a> {
    pub fn get(&self, chave: &[u8]) -> Option<&No<'a>> {
        match &self.valor {
            Valor::Dict(itens) => itens.iter().find(|(k, _)| *k == chave).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn bytes(&self) -> Option<&'a [u8]> {
        match self.valor {
            Valor::Bytes(b) => Some(b),
            _ => None,
        }
    }
    pub fn int(&self) -> Option<i64> {
        match self.valor {
            Valor::Int(i) => Some(i),
            _ => None,
        }
    }
    pub fn lista(&self) -> Option<&[No<'a>]> {
        match &self.valor {
            Valor::Lista(l) => Some(l),
            _ => None,
        }
    }
}

pub fn ler(dados: &[u8]) -> Result<No<'_>, ErroTorrent> {
    if dados.len() > MAX_TORRENT {
        return Err(ErroTorrent::GrandeDemais);
    }
    let mut p = Leitor { d: dados, pos: 0 };
    let no = p.valor(0)?;
    Ok(no)
}

struct Leitor<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> Leitor<'a> {
    fn byte(&self) -> Result<u8, ErroTorrent> {
        self.d.get(self.pos).copied().ok_or(ErroTorrent::Invalido(self.pos))
    }

    fn valor(&mut self, prof: usize) -> Result<No<'a>, ErroTorrent> {
        if prof > MAX_PROFUNDIDADE {
            return Err(ErroTorrent::FundoDemais);
        }
        let ini = self.pos;
        let valor = match self.byte()? {
            b'i' => {
                self.pos += 1;
                let fim = self.achar(b'e')?;
                let txt = std::str::from_utf8(&self.d[self.pos..fim]).map_err(|_| ErroTorrent::Invalido(self.pos))?;
                let n: i64 = txt.parse().map_err(|_| ErroTorrent::Invalido(self.pos))?;
                self.pos = fim + 1;
                Valor::Int(n)
            }
            b'l' => {
                self.pos += 1;
                let mut itens = Vec::new();
                while self.byte()? != b'e' {
                    itens.push(self.valor(prof + 1)?);
                }
                self.pos += 1;
                Valor::Lista(itens)
            }
            b'd' => {
                self.pos += 1;
                let mut itens = Vec::new();
                while self.byte()? != b'e' {
                    let chave = self.cadeia()?;
                    let v = self.valor(prof + 1)?;
                    itens.push((chave, v));
                }
                self.pos += 1;
                Valor::Dict(itens)
            }
            b'0'..=b'9' => Valor::Bytes(self.cadeia()?),
            _ => return Err(ErroTorrent::Invalido(self.pos)),
        };
        Ok(No { valor, ini, fim: self.pos })
    }

    fn cadeia(&mut self) -> Result<&'a [u8], ErroTorrent> {
        let dois_pontos = self.achar(b':')?;
        let txt = std::str::from_utf8(&self.d[self.pos..dois_pontos]).map_err(|_| ErroTorrent::Invalido(self.pos))?;
        if txt.is_empty() || txt.len() > 9 {
            return Err(ErroTorrent::Invalido(self.pos));
        }
        let n: usize = txt.parse().map_err(|_| ErroTorrent::Invalido(self.pos))?;
        let ini = dois_pontos + 1;
        let fim = ini.checked_add(n).filter(|f| *f <= self.d.len()).ok_or(ErroTorrent::Invalido(self.pos))?;
        self.pos = fim;
        Ok(&self.d[ini..fim])
    }

    fn achar(&self, alvo: u8) -> Result<usize, ErroTorrent> {
        self.d[self.pos..]
            .iter()
            .take(32)
            .position(|b| *b == alvo)
            .map(|i| self.pos + i)
            .ok_or(ErroTorrent::Invalido(self.pos))
    }
}

/// Um arquivo dentro do torrent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArquivoTorrent {
    pub caminho: String,
    pub tamanho: u64,
    /// Atributo BEP 47 `l`: o torrent quer criar um link simbólico.
    pub link_simbolico: bool,
    /// Atributo `x`: marcado como executável.
    pub executavel: bool,
}

#[derive(Debug, Clone)]
pub struct InfoTorrent {
    pub infohash: String,
    pub nome: String,
    pub arquivos: Vec<ArquivoTorrent>,
    pub trackers: Vec<String>,
    pub privado: bool,
}

pub fn info_torrent(dados: &[u8]) -> Result<InfoTorrent, ErroTorrent> {
    let raiz = ler(dados)?;
    let info = raiz.get(b"info").ok_or(ErroTorrent::SemInfo)?;
    let versao = info.get(b"meta version").and_then(No::int).unwrap_or(1);
    let tem_v1 = info.get(b"pieces").is_some();
    if versao >= 2 && !tem_v1 {
        return Err(ErroTorrent::SoV2);
    }
    let infohash = hex::encode(Sha1::digest(&dados[info.ini..info.fim]));

    let nome = texto(info.get(b"name.utf-8").or_else(|| info.get(b"name"))).ok_or(ErroTorrent::Falta("name"))?;

    let mut arquivos = Vec::new();
    if let Some(lista) = info.get(b"files").and_then(No::lista) {
        if lista.len() > MAX_ARQUIVOS {
            return Err(ErroTorrent::ArquivosDemais);
        }
        for f in lista {
            let attr = f.get(b"attr").and_then(No::bytes).unwrap_or(b"");
            if attr.contains(&b'p') {
                continue; // arquivo de enchimento
            }
            let tamanho = f.get(b"length").and_then(No::int).ok_or(ErroTorrent::Falta("length"))?;
            let partes = f
                .get(b"path.utf-8")
                .or_else(|| f.get(b"path"))
                .and_then(No::lista)
                .ok_or(ErroTorrent::Falta("path"))?;
            let mut caminho = nome.clone();
            for p in partes {
                caminho.push('/');
                caminho.push_str(&String::from_utf8_lossy(p.bytes().unwrap_or(b"_")));
            }
            arquivos.push(ArquivoTorrent {
                caminho,
                tamanho: tamanho.max(0) as u64,
                link_simbolico: attr.contains(&b'l') || f.get(b"symlink path").is_some(),
                executavel: attr.contains(&b'x'),
            });
        }
    } else {
        let tamanho = info.get(b"length").and_then(No::int).ok_or(ErroTorrent::Falta("length"))?;
        let attr = info.get(b"attr").and_then(No::bytes).unwrap_or(b"");
        arquivos.push(ArquivoTorrent {
            caminho: nome.clone(),
            tamanho: tamanho.max(0) as u64,
            link_simbolico: attr.contains(&b'l'),
            executavel: attr.contains(&b'x'),
        });
    }

    let mut trackers = Vec::new();
    if let Some(t) = texto(raiz.get(b"announce")) {
        trackers.push(t);
    }
    if let Some(niveis) = raiz.get(b"announce-list").and_then(No::lista) {
        for nivel in niveis {
            for t in nivel.lista().unwrap_or(&[]) {
                if let Some(t) = texto(Some(t)) {
                    if !trackers.contains(&t) {
                        trackers.push(t);
                    }
                }
            }
        }
    }
    let privado = info.get(b"private").and_then(No::int) == Some(1);
    Ok(InfoTorrent { infohash, nome, arquivos, trackers, privado })
}

fn texto(no: Option<&No<'_>>) -> Option<String> {
    no.and_then(No::bytes).map(|b| String::from_utf8_lossy(b).into_owned())
}

#[cfg(test)]
mod testes {
    use super::*;

    fn torrent_exemplo() -> Vec<u8> {
        // "setup.exe" termina em "e": os três "e" depois dele fecham path, dict e files.
        let info = format!(
            "d5:filesld6:lengthi1000e4:pathl9:video.mkveed4:attr1:l6:lengthi0e4:pathl4:linkeed6:lengthi10e4:pathl9:setup.exeeee\
             4:name5:Pasta12:piece lengthi16384e6:pieces20:{}e",
            "a".repeat(20)
        );
        let tracker = "udp://tracker.opentrackr.org:1337/a";
        let mut t = format!("d8:announce{}:{}4:info", tracker.len(), tracker).into_bytes();
        t.extend_from_slice(info.as_bytes());
        t.push(b'e');
        t
    }

    #[test]
    fn calcula_hash_e_lista() {
        let dados = torrent_exemplo();
        let info = info_torrent(&dados).unwrap();
        let ini = dados.windows(6).position(|w| w == b"4:info").unwrap() + 6;
        let esperado = hex::encode(Sha1::digest(&dados[ini..dados.len() - 1]));
        assert_eq!(info.infohash, esperado);
        assert_eq!(info.nome, "Pasta");
        assert_eq!(info.arquivos.len(), 3);
        assert!(info.arquivos[1].link_simbolico);
        assert_eq!(info.arquivos[2].caminho, "Pasta/setup.exe");
    }

    #[test]
    fn recusa_lixo_e_profundidade() {
        assert!(ler(b"d3:abc").is_err());
        let fundo = "l".repeat(100) + &"e".repeat(100);
        assert_eq!(ler(fundo.as_bytes()).unwrap_err(), ErroTorrent::FundoDemais);
        assert!(ler(b"99999999999:x").is_err());
    }
}
