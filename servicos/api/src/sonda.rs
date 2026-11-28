//! Cliente da sonda (dentro da VPN): peers agora, por rastreador e por DHT.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub struct Sonda {
    http: reqwest::Client,
    base: String,
    chave: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Contagem {
    pub seeders: u32,
    pub leechers: u32,
    #[serde(default)]
    pub completos: u32,
}

#[derive(Deserialize)]
struct RespostaRastreadores {
    resultados: HashMap<String, Contagem>,
    #[serde(default)]
    consultados: Vec<Consultado>,
}

#[derive(Deserialize)]
struct Consultado {
    #[serde(default)]
    ok: bool,
}

/// Contagens por infohash e quantos rastreadores responderam.
pub struct Raspagem {
    pub contagens: HashMap<String, Contagem>,
    pub rastreadores_ok: usize,
}

#[derive(Deserialize)]
struct RespostaDht {
    resultados: HashMap<String, u32>,
}

impl Sonda {
    pub fn new(base: String, chave: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("cliente http");
        Self { http, base, chave }
    }

    pub async fn rastreadores(&self, hashes: &[String]) -> Result<Raspagem> {
        let mut todos = HashMap::new();
        let mut ok = 0usize;
        for lote in hashes.chunks(148) {
            let r = self
                .http
                .post(format!("{}/v1/rastreadores", self.base))
                .header("X-Garimpo-Chave", &self.chave)
                .json(&json!({ "hashes": lote }))
                .send()
                .await?;
            if !r.status().is_success() {
                bail!("sonda respondeu {}", r.status());
            }
            let v: RespostaRastreadores = r.json().await?;
            ok = ok.max(v.consultados.iter().filter(|c| c.ok).count());
            todos.extend(v.resultados);
        }
        Ok(Raspagem { contagens: todos, rastreadores_ok: ok })
    }

    pub async fn dht(&self, hashes: &[String], segundos: u32) -> Result<HashMap<String, u32>> {
        let r = self
            .http
            .post(format!("{}/v1/dht/lote", self.base))
            .header("X-Garimpo-Chave", &self.chave)
            .json(&json!({ "hashes": &hashes[..hashes.len().min(20)], "segundos": segundos }))
            .timeout(Duration::from_secs(segundos as u64 + 10))
            .send()
            .await?;
        if !r.status().is_success() {
            bail!("sonda respondeu {}", r.status());
        }
        Ok(r.json::<RespostaDht>().await?.resultados)
    }
}
