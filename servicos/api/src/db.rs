//! Estado dos downloads e trilha de auditoria (SQLite).

use std::path::Path;
use std::sync::Mutex;

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub struct Db(Mutex<Connection>);

fn elo(anterior: &str, ts: i64, aparelho: &str, acao: &str, hash: Option<&str>, detalhe: Option<&str>) -> String {
    let mut h = Sha256::new();
    for parte in [anterior, &ts.to_string(), aparelho, acao, hash.unwrap_or(""), detalhe.unwrap_or("")] {
        h.update(parte.as_bytes());
        h.update([0x1f]);
    }
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, Serialize)]
pub struct Download {
    pub infohash: String,
    pub nome: String,
    pub destino: String,
    /// baixando, verificando, concluido, erro, removido
    pub estado: String,
    pub tamanho: i64,
    pub arquivos: i64,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub travado: bool,
    pub pausado: bool,
    pub detalhe: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evento {
    pub ts: i64,
    pub aparelho: String,
    pub acao: String,
    pub infohash: Option<String>,
    pub detalhe: Option<String>,
}

impl Db {
    pub fn abrir(caminho: &Path) -> Result<Self> {
        if let Some(p) = caminho.parent() {
            std::fs::create_dir_all(p)?;
        }
        let c = Connection::open(caminho)?;
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS downloads (
               infohash TEXT PRIMARY KEY,
               nome TEXT NOT NULL,
               destino TEXT NOT NULL,
               estado TEXT NOT NULL,
               tamanho INTEGER NOT NULL,
               arquivos INTEGER NOT NULL,
               criado_em INTEGER NOT NULL,
               atualizado_em INTEGER NOT NULL,
               travado INTEGER NOT NULL DEFAULT 0,
               pausado INTEGER NOT NULL DEFAULT 0,
               detalhe TEXT
             );
             CREATE TABLE IF NOT EXISTS eventos (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               ts INTEGER NOT NULL,
               aparelho TEXT NOT NULL,
               acao TEXT NOT NULL,
               infohash TEXT,
               detalhe TEXT
             );
             CREATE INDEX IF NOT EXISTS eventos_ts ON eventos(ts);
             CREATE TABLE IF NOT EXISTS aparelhos (
               id TEXT PRIMARY KEY,
               nome TEXT NOT NULL UNIQUE,
               chave BLOB NOT NULL,
               tipo TEXT NOT NULL,
               criado_em INTEGER NOT NULL,
               ultimo_uso INTEGER,
               revogado_em INTEGER
             );",
        )?;
        // Trilha encadeada: cada evento leva o hash do anterior.
        let tem_elo: bool = c
            .prepare("SELECT 1 FROM pragma_table_info('eventos') WHERE name = 'elo'")?
            .exists([])?;
        if !tem_elo {
            c.execute_batch("ALTER TABLE eventos ADD COLUMN elo TEXT;")?;
        }
        Ok(Db(Mutex::new(c)))
    }

    // ---------- aparelhos ----------

    /// (id, nome, chave pública) dos aparelhos não revogados.
    pub fn aparelhos_ativos(&self) -> Result<Vec<(String, String, Vec<u8>)>> {
        let c = self.0.lock().unwrap();
        let mut st = c.prepare("SELECT id, nome, chave FROM aparelhos WHERE revogado_em IS NULL")?;
        let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    pub fn inserir_aparelho(&self, nome: &str, chave: &[u8], tipo: &str) -> Result<String> {
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("sem aleatoriedade: {e}"))?;
        let id = hex::encode(b);
        let c = self.0.lock().unwrap();
        let ativo: bool = c
            .prepare("SELECT 1 FROM aparelhos WHERE nome = ?1 AND revogado_em IS NULL")?
            .exists([nome])?;
        if ativo {
            anyhow::bail!("já existe um aparelho ativo chamado {nome}");
        }
        c.execute("DELETE FROM aparelhos WHERE nome = ?1 AND revogado_em IS NOT NULL", [nome])?;
        c.execute(
            "INSERT INTO aparelhos (id, nome, chave, tipo, criado_em) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, nome, chave, tipo, garimpo_comum::tipos::agora()],
        )?;
        Ok(id)
    }

    pub fn tocar_aparelho(&self, id: &str, agora: i64) {
        let c = self.0.lock().unwrap();
        let _ = c.execute(
            "UPDATE aparelhos SET ultimo_uso = ?2 WHERE id = ?1 AND (ultimo_uso IS NULL OR ultimo_uso < ?2 - 60)",
            params![id, agora],
        );
    }

    pub fn revogar_aparelho(&self, nome: &str) -> Result<bool> {
        let c = self.0.lock().unwrap();
        let n = c.execute(
            "UPDATE aparelhos SET revogado_em = ?2 WHERE nome = ?1 AND revogado_em IS NULL",
            params![nome, garimpo_comum::tipos::agora()],
        )?;
        Ok(n > 0)
    }

    pub fn listar_aparelhos(&self) -> Result<Vec<Value>> {
        let c = self.0.lock().unwrap();
        let mut st = c.prepare("SELECT nome, tipo, criado_em, ultimo_uso, revogado_em FROM aparelhos ORDER BY criado_em")?;
        let v = st
            .query_map([], |r| {
                Ok(serde_json::json!({
                    "nome": r.get::<_, String>(0)?, "tipo": r.get::<_, String>(1)?,
                    "criado_em": r.get::<_, i64>(2)?, "ultimo_uso": r.get::<_, Option<i64>>(3)?,
                    "revogado_em": r.get::<_, Option<i64>>(4)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    fn linha(r: &rusqlite::Row<'_>) -> rusqlite::Result<Download> {
        Ok(Download {
            infohash: r.get(0)?,
            nome: r.get(1)?,
            destino: r.get(2)?,
            estado: r.get(3)?,
            tamanho: r.get(4)?,
            arquivos: r.get(5)?,
            criado_em: r.get(6)?,
            atualizado_em: r.get(7)?,
            travado: r.get::<_, i64>(8)? != 0,
            pausado: r.get::<_, i64>(9)? != 0,
            detalhe: r.get(10)?,
        })
    }

    const COLUNAS: &'static str =
        "infohash, nome, destino, estado, tamanho, arquivos, criado_em, atualizado_em, travado, pausado, detalhe";

    pub fn inserir(&self, d: &Download) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute(
            "INSERT INTO downloads (infohash, nome, destino, estado, tamanho, arquivos, criado_em, atualizado_em, travado, pausado, detalhe)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(infohash) DO UPDATE SET nome = ?2, destino = ?3, estado = ?4, tamanho = ?5, arquivos = ?6,
               atualizado_em = ?8, travado = ?9, pausado = ?10, detalhe = ?11",
            params![
                d.infohash, d.nome, d.destino, d.estado, d.tamanho, d.arquivos, d.criado_em, d.atualizado_em,
                d.travado as i64, d.pausado as i64, d.detalhe
            ],
        )?;
        Ok(())
    }

    pub fn um(&self, hash: &str) -> Result<Option<Download>> {
        let c = self.0.lock().unwrap();
        Ok(c.query_row(&format!("SELECT {} FROM downloads WHERE infohash = ?1", Self::COLUNAS), [hash], Self::linha)
            .optional()?)
    }

    pub fn todos(&self, limite: i64) -> Result<Vec<Download>> {
        let c = self.0.lock().unwrap();
        let mut st = c.prepare(&format!(
            "SELECT {} FROM downloads WHERE estado != 'removido' ORDER BY criado_em DESC LIMIT ?1",
            Self::COLUNAS
        ))?;
        let v = st.query_map([limite], Self::linha)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    pub fn por_estado(&self, estado: &str) -> Result<Vec<Download>> {
        let c = self.0.lock().unwrap();
        let mut st = c.prepare(&format!("SELECT {} FROM downloads WHERE estado = ?1", Self::COLUNAS))?;
        let v = st.query_map([estado], Self::linha)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    pub fn mudar(&self, hash: &str, estado: &str, detalhe: Option<&str>) -> Result<()> {
        let c = self.0.lock().unwrap();
        c.execute(
            "UPDATE downloads SET estado = ?2, detalhe = COALESCE(?3, detalhe), atualizado_em = ?4 WHERE infohash = ?1",
            params![hash, estado, detalhe, garimpo_comum::tipos::agora()],
        )?;
        Ok(())
    }

    pub fn marcar(&self, hash: &str, travado: Option<bool>, pausado: Option<bool>) -> Result<()> {
        let c = self.0.lock().unwrap();
        if let Some(t) = travado {
            c.execute("UPDATE downloads SET travado = ?2 WHERE infohash = ?1", params![hash, t as i64])?;
        }
        if let Some(p) = pausado {
            c.execute("UPDATE downloads SET pausado = ?2 WHERE infohash = ?1", params![hash, p as i64])?;
        }
        Ok(())
    }

    pub fn registrar(&self, aparelho: &str, acao: &str, hash: Option<&str>, detalhe: Option<&str>) {
        let c = self.0.lock().unwrap();
        let ts = garimpo_comum::tipos::agora();
        let anterior: String = c
            .query_row("SELECT COALESCE(elo, '') FROM eventos ORDER BY id DESC LIMIT 1", [], |r| r.get(0))
            .unwrap_or_default();
        let elo = elo(&anterior, ts, aparelho, acao, hash, detalhe);
        let r = c.execute(
            "INSERT INTO eventos (ts, aparelho, acao, infohash, detalhe, elo) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts, aparelho, acao, hash, detalhe, elo],
        );
        if let Err(e) = r {
            tracing::error!("auditoria falhou: {e}");
        }
        tracing::info!(aparelho, acao, hash, detalhe, "evento");
    }

    /// Refaz a corrente de hashes. Devolve (íntegra, id do primeiro evento adulterado).
    pub fn conferir_trilha(&self) -> Result<(bool, Option<i64>)> {
        let c = self.0.lock().unwrap();
        let mut st = c.prepare("SELECT id, ts, aparelho, acao, infohash, detalhe, elo FROM eventos ORDER BY id")?;
        let mut linhas = st.query([])?;
        let mut anterior = String::new();
        while let Some(r) = linhas.next()? {
            let id: i64 = r.get(0)?;
            let gravado: Option<String> = r.get(6)?;
            let Some(gravado) = gravado else {
                // Eventos de antes da corrente existir.
                anterior.clear();
                continue;
            };
            let esperado = elo(
                &anterior,
                r.get(1)?,
                &r.get::<_, String>(2)?,
                &r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?.as_deref(),
                r.get::<_, Option<String>>(5)?.as_deref(),
            );
            if esperado != gravado {
                return Ok((false, Some(id)));
            }
            anterior = gravado;
        }
        Ok((true, None))
    }

    pub fn eventos(&self, limite: i64) -> Result<Vec<Evento>> {
        let c = self.0.lock().unwrap();
        let mut st = c.prepare("SELECT ts, aparelho, acao, infohash, detalhe FROM eventos ORDER BY id DESC LIMIT ?1")?;
        let v = st
            .query_map([limite], |r| {
                Ok(Evento { ts: r.get(0)?, aparelho: r.get(1)?, acao: r.get(2)?, infohash: r.get(3)?, detalhe: r.get(4)? })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }
}
