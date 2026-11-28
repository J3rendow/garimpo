//! Cliente da Web API v2 do qBittorrent (5.x).

use anyhow::{bail, Context, Result};
use reqwest::multipart;
use serde::Deserialize;
use tokio::sync::Mutex;

pub struct Qbit {
    http: reqwest::Client,
    base: String,
    usuario: String,
    senha: String,
    cookie: Mutex<Option<String>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Torrent {
    pub hash: String,
    pub name: String,
    pub state: String,
    pub progress: f64,
    pub size: i64,
    pub total_size: i64,
    pub amount_left: i64,
    pub dlspeed: i64,
    pub upspeed: i64,
    pub eta: i64,
    pub num_seeds: i64,
    pub num_leechs: i64,
    pub num_complete: i64,
    pub num_incomplete: i64,
    pub ratio: f64,
    pub added_on: i64,
    pub completion_on: i64,
    pub tags: String,
    pub has_metadata: Option<bool>,
}

impl Torrent {
    pub fn tem_metadados(&self) -> bool {
        self.has_metadata.unwrap_or(self.state != "metaDL" && self.state != "forcedMetaDL" && self.total_size > 0)
    }
    pub fn parado(&self) -> bool {
        self.state.starts_with("stopped") || self.state.starts_with("paused")
    }
    pub fn com_erro(&self) -> bool {
        self.state == "error" || self.state == "missingFiles"
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct ArquivoQbit {
    pub index: u32,
    pub name: String,
    pub size: u64,
    pub progress: f64,
    pub priority: u8,
}

impl Qbit {
    pub fn new(base: String, usuario: String, senha: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("cliente http");
        Self { http, base, usuario, senha, cookie: Mutex::new(None) }
    }

    async fn entrar(&self) -> Result<String> {
        let r = self
            .http
            .post(format!("{}/api/v2/auth/login", self.base))
            .header("Referer", &self.base)
            .form(&[("username", self.usuario.as_str()), ("password", self.senha.as_str())])
            .send()
            .await
            .context("qBittorrent fora do ar")?;
        // 4.x usa "SID"; 5.x usa "QBT_SID_<porta>" e responde 204 sem corpo.
        let cookie = r
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .find(|c| {
                c.split_once('=').is_some_and(|(nome, valor)| {
                    let nome = nome.trim();
                    (nome.ends_with("SID") || nome.contains("SID_")) && !valor.is_empty()
                })
            })
            .map(str::to_string);
        let corpo = r.text().await.unwrap_or_default();
        match cookie {
            Some(c) => Ok(c),
            None => bail!("login no qBittorrent recusado ({})", corpo.chars().take(60).collect::<String>()),
        }
    }

    async fn cookie(&self, renovar: bool) -> Result<String> {
        let mut c = self.cookie.lock().await;
        if renovar || c.is_none() {
            *c = Some(self.entrar().await?);
        }
        Ok(c.clone().unwrap())
    }

    async fn enviar(&self, montar: impl Fn(&reqwest::Client, &str) -> reqwest::RequestBuilder) -> Result<reqwest::Response> {
        for tentativa in 0..2 {
            let c = self.cookie(tentativa > 0).await?;
            let r = montar(&self.http, &self.base).header("Cookie", c).header("Referer", &self.base).send().await?;
            if r.status() == reqwest::StatusCode::FORBIDDEN && tentativa == 0 {
                continue;
            }
            if !r.status().is_success() {
                let s = r.status();
                let t = r.text().await.unwrap_or_default();
                bail!("qBittorrent respondeu {s}: {}", t.chars().take(120).collect::<String>());
            }
            return Ok(r);
        }
        bail!("qBittorrent recusou a sessão")
    }

    async fn post(&self, caminho: &str, form: Vec<(&'static str, String)>) -> Result<String> {
        let caminho = caminho.to_string();
        let r = self.enviar(|h, b| h.post(format!("{b}{caminho}")).form(&form)).await?;
        Ok(r.text().await?)
    }

    pub async fn versao(&self) -> Result<String> {
        let r = self.enviar(|h, b| h.get(format!("{b}/api/v2/app/version"))).await?;
        Ok(r.text().await?)
    }

    /// Magnet entra rodando e para sozinho ao receber os metadados.
    /// Arquivo .torrent já tem os metadados, então entra parado.
    fn campos_adicionar(caminho: &str, tags: &str, parado: bool) -> Vec<(&'static str, String)> {
        vec![
            ("savepath", caminho.to_string()),
            ("tags", tags.to_string()),
            ("autoTMM", "false".into()),
            ("contentLayout", "Original".into()),
            ("stopCondition", "MetadataReceived".into()),
            ("stopped", parado.to_string()),
            ("paused", parado.to_string()),
            ("skip_checking", "false".into()),
        ]
    }

    /// 4.x responde "Ok."/"Fails."; 5.x responde JSON com contadores.
    fn conferir_adicao(resposta: &str, o_que: &str) -> Result<()> {
        let t = resposta.trim();
        if t == "Fails." {
            bail!("o qBittorrent não aceitou o {o_que}");
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            let falhas = v["failure_count"].as_u64().unwrap_or(0);
            let ok = v["success_count"].as_u64().unwrap_or(0) + v["pending_count"].as_u64().unwrap_or(0);
            if falhas > 0 || ok == 0 {
                bail!("o qBittorrent não aceitou o {o_que}");
            }
        }
        Ok(())
    }

    pub async fn adicionar_magnet(&self, magnet: &str, caminho: &str, tags: &str) -> Result<()> {
        let mut form = Self::campos_adicionar(caminho, tags, false);
        form.push(("urls", magnet.to_string()));
        let t = self.post("/api/v2/torrents/add", form).await?;
        Self::conferir_adicao(&t, "magnet")
    }

    pub async fn adicionar_torrent(&self, dados: Vec<u8>, caminho: &str, tags: &str) -> Result<()> {
        let campos = Self::campos_adicionar(caminho, tags, true);
        let r = self
            .enviar(|h, b| {
                let mut form = multipart::Form::new();
                for (k, v) in &campos {
                    form = form.text(*k, v.clone());
                }
                let parte = multipart::Part::bytes(dados.clone())
                    .file_name("garimpo.torrent")
                    .mime_str("application/x-bittorrent")
                    .expect("mime");
                h.post(format!("{b}/api/v2/torrents/add")).multipart(form.part("torrents", parte))
            })
            .await?;
        Self::conferir_adicao(&r.text().await?, ".torrent")
    }

    pub async fn torrents(&self, tag: Option<&str>, hashes: Option<&str>) -> Result<Vec<Torrent>> {
        let mut q: Vec<(&str, String)> = Vec::new();
        if let Some(t) = tag {
            q.push(("tag", t.to_string()));
        }
        if let Some(h) = hashes {
            q.push(("hashes", h.to_string()));
        }
        let r = self.enviar(|h, b| h.get(format!("{b}/api/v2/torrents/info")).query(&q)).await?;
        Ok(r.json().await?)
    }

    pub async fn torrent(&self, hash: &str) -> Result<Option<Torrent>> {
        Ok(self.torrents(None, Some(hash)).await?.into_iter().next())
    }

    pub async fn arquivos(&self, hash: &str) -> Result<Vec<ArquivoQbit>> {
        let hash = hash.to_string();
        let r = self.enviar(|h, b| h.get(format!("{b}/api/v2/torrents/files")).query(&[("hash", &hash)])).await?;
        Ok(r.json().await?)
    }

    pub async fn prioridade(&self, hash: &str, ids: &[u32], prioridade: u8) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        // Em lotes, para não estourar o tamanho do formulário.
        for lote in ids.chunks(2000) {
            let id = lote.iter().map(u32::to_string).collect::<Vec<_>>().join("|");
            self.post(
                "/api/v2/torrents/filePrio",
                vec![("hash", hash.to_string()), ("id", id), ("priority", prioridade.to_string())],
            )
            .await?;
        }
        Ok(())
    }

    async fn acao(&self, nova: &str, antiga: &str, hashes: &str) -> Result<()> {
        let form = vec![("hashes", hashes.to_string())];
        match self.post(nova, form.clone()).await {
            Ok(_) => Ok(()),
            // qBittorrent 4.x usava pause/resume.
            Err(e) if e.to_string().contains("404") => self.post(antiga, form).await.map(|_| ()),
            Err(e) => Err(e),
        }
    }

    pub async fn iniciar(&self, hashes: &str) -> Result<()> {
        self.acao("/api/v2/torrents/start", "/api/v2/torrents/resume", hashes).await
    }

    pub async fn parar(&self, hashes: &str) -> Result<()> {
        self.acao("/api/v2/torrents/stop", "/api/v2/torrents/pause", hashes).await
    }

    pub async fn apagar(&self, hashes: &str, com_arquivos: bool) -> Result<()> {
        self.post(
            "/api/v2/torrents/delete",
            vec![("hashes", hashes.to_string()), ("deleteFiles", com_arquivos.to_string())],
        )
        .await
        .map(|_| ())
    }

    pub async fn trocar_tags(&self, hash: &str, tirar: &str, por: &str) -> Result<()> {
        self.post("/api/v2/torrents/removeTags", vec![("hashes", hash.to_string()), ("tags", tirar.to_string())]).await?;
        self.post("/api/v2/torrents/addTags", vec![("hashes", hash.to_string()), ("tags", por.to_string())]).await?;
        Ok(())
    }

    pub async fn preferencias(&self, json: serde_json::Value) -> Result<()> {
        self.post("/api/v2/app/setPreferences", vec![("json", json.to_string())]).await.map(|_| ())
    }

    /// Estado do servidor: conexão, nós DHT e espaço livre na quarentena.
    pub async fn servidor(&self) -> Result<serde_json::Value> {
        let r = self.enviar(|h, b| h.get(format!("{b}/api/v2/sync/maindata")).query(&[("rid", "0")])).await?;
        let v: serde_json::Value = r.json().await?;
        Ok(v.get("server_state").cloned().unwrap_or_default())
    }
}
