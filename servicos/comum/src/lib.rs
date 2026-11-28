//! Regras compartilhadas entre a API, a sentinela e o app.
//!
//! Tudo que chega de fora (título de torrent, nome de arquivo, magnet,
//! arquivo .torrent) é tratado aqui como dado hostil. Nenhuma decisão
//! depende de interpretar o texto: só de regras fixas sobre ele.

pub mod bencode;
pub mod consulta;
pub mod data;
pub mod magnet;
pub mod nomes;
pub mod risco;
pub mod tipos;
pub mod titulo;

/// Infohash v1 em hexadecimal minúsculo (40 caracteres).
pub fn infohash_valido(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
