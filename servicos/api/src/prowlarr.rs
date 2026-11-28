//! Busca nos indexadores cadastrados no Prowlarr.
//!
//! Tudo que volta daqui é texto de terceiros: título, nome do indexador e
//! links. A API limpa o texto e só segue links que apontam para o próprio
//! Prowlarr (que sai pela VPN).

use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

pub struct Prowlarr {
    http: reqwest::Client,
    base: String,
    chave: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Item {
    pub guid: String,
    pub title: String,
    pub size: i64,
    pub seeders: Option<i64>,
    pub leechers: Option<i64>,
    pub indexer: String,
    pub info_hash: Option<String>,
    pub magnet_url: Option<String>,
    pub download_url: Option<String>,
    pub publish_date: Option<String>,
    pub categories: Vec<CategoriaItem>,
    pub protocol: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct CategoriaItem {
    pub id: i64,
    pub name: String,
}

pub enum Link {
    Magnet(String),
    Torrent(Vec<u8>),
}

impl Prowlarr {
    pub fn new(base: String, chave: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(45))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("cliente http");
        Self { http, base, chave }
    }

    pub async fn buscar(&self, consulta: &str, categorias: &[u32]) -> Result<Vec<Item>> {
        let mut q: Vec<(&str, String)> = vec![
            ("query", consulta.to_string()),
            ("type", "search".into()),
            ("limit", "100".into()),
            ("offset", "0".into()),
        ];
        for c in categorias {
            q.push(("categories", c.to_string()));
        }
        let r = self
            .http
            .get(format!("{}/api/v1/search", self.base))
            .header("X-Api-Key", &self.chave)
            .query(&q)
            .send()
            .await
            .context("Prowlarr fora do ar (a VPN está de pé?)")?;
        if !r.status().is_success() {
            bail!("Prowlarr respondeu {}", r.status());
        }
        let itens: Vec<Item> = r.json().await.context("resposta do Prowlarr ilegível")?;
        Ok(itens.into_iter().filter(|i| i.protocol.is_empty() || i.protocol == "torrent").collect())
    }

    /// Chamada crua à API v1 do Prowlarr, para a manutenção das fontes.
    /// Devolve o status e o JSON (ou Null se o corpo não for JSON).
    pub async fn chamar(&self, metodo: reqwest::Method, caminho: &str, corpo: Option<&serde_json::Value>, prazo: Duration) -> Result<(u16, serde_json::Value)> {
        let mut req = self
            .http
            .request(metodo, format!("{}/api/v1{caminho}", self.base))
            .header("X-Api-Key", &self.chave)
            .timeout(prazo);
        if let Some(c) = corpo {
            req = req.json(c);
        }
        let r = req.send().await.context("Prowlarr fora do ar")?;
        let st = r.status().as_u16();
        let b = r.bytes().await.unwrap_or_default();
        Ok((st, serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null)))
    }

    pub async fn indexadores(&self) -> Result<usize> {
        Ok(self.indexadores_ativos().await?.len())
    }

    /// Indexadores de torrent ligados no Prowlarr: (id, nome).
    pub async fn indexadores_ativos(&self) -> Result<Vec<(i64, String)>> {
        let r = self
            .http
            .get(format!("{}/api/v1/indexer", self.base))
            .header("X-Api-Key", &self.chave)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .context("Prowlarr fora do ar (a VPN está de pé?)")?;
        if !r.status().is_success() {
            bail!("Prowlarr respondeu {}", r.status());
        }
        let v: Vec<serde_json::Value> = r.json().await?;
        Ok(v.iter()
            .filter(|i| i["enable"].as_bool().unwrap_or(false))
            .filter(|i| i["protocol"].as_str().is_none_or(|p| p == "torrent"))
            .filter_map(|i| Some((i["id"].as_i64()?, i["name"].as_str().unwrap_or("?").to_string())))
            .collect())
    }

    /// Busca num indexador só, para os resultados chegarem fonte a fonte.
    /// Consulta vazia pede os lançamentos mais recentes (quando o indexador suporta).
    pub async fn buscar_em(&self, indexador: i64, consulta: &str, categorias: &[u32], prazo: Duration) -> Result<Vec<Item>> {
        let mut q: Vec<(&str, String)> = vec![
            ("query", consulta.to_string()),
            ("indexerIds", indexador.to_string()),
            ("type", "search".into()),
            ("limit", "100".into()),
            ("offset", "0".into()),
        ];
        for c in categorias {
            q.push(("categories", c.to_string()));
        }
        let r = self
            .http
            .get(format!("{}/api/v1/search", self.base))
            .header("X-Api-Key", &self.chave)
            .query(&q)
            .timeout(prazo)
            .send()
            .await?;
        if !r.status().is_success() {
            bail!("respondeu {}", r.status());
        }
        let mut itens: Vec<Item> = r.json().await.context("resposta ilegível")?;
        itens.retain(|i| i.protocol.is_empty() || i.protocol == "torrent");
        itens.truncate(300);
        Ok(itens)
    }

    /// Segue um link de download do Prowlarr. Só aceita links do próprio Prowlarr.
    pub async fn seguir(&self, url: &str) -> Result<Link> {
        if url.starts_with("magnet:") {
            return Ok(Link::Magnet(url.to_string()));
        }
        let mesma_origem = url
            .strip_prefix(&self.base)
            .is_some_and(|resto| resto.starts_with('/'));
        if !mesma_origem {
            bail!("link de download fora do Prowlarr recusado");
        }
        let r = self.http.get(url).header("X-Api-Key", &self.chave).send().await?;
        if r.status().is_redirection() {
            let destino = r
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            if destino.starts_with("magnet:") {
                return Ok(Link::Magnet(destino));
            }
            bail!("o indexador redirecionou para fora do Prowlarr");
        }
        if !r.status().is_success() {
            bail!("Prowlarr respondeu {} ao baixar o .torrent", r.status());
        }
        let limite = garimpo_comum::bencode::MAX_TORRENT;
        if r.content_length().unwrap_or(0) as usize > limite {
            bail!(".torrent grande demais");
        }
        let mut corpo = Vec::new();
        let mut r = r;
        while let Some(pedaco) = r.chunk().await? {
            corpo.extend_from_slice(&pedaco);
            if corpo.len() > limite {
                bail!(".torrent grande demais");
            }
        }
        if corpo.starts_with(b"magnet:") {
            return Ok(Link::Magnet(String::from_utf8_lossy(&corpo).into_owned()));
        }
        Ok(Link::Torrent(corpo))
    }
}
