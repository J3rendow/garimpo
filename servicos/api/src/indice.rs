//! Índice local: tudo o que as fontes já devolveram fica guardado no PC.
//!
//! Não é um robô que copia o catálogo dos sites: ele só cresce com as buscas
//! (e com as "novidades", se ligadas). Serve para três coisas:
//! - responder na hora o que já foi visto, enquanto as fontes ainda pensam;
//! - continuar buscando quando uma fonte cai, quando a rede do torrent está
//!   parada ou quando a guarda travou tudo (o índice não toca na rede);
//! - guardar quando cada torrent foi visto e quantos peers tinha.
//!
//! Fica num SQLite só dele (`/dados/indice.db`), com busca textual FTS5 que
//! ignora acento e caixa. Os títulos entram já limpos pelo mesmo filtro da
//! busca ao vivo; continuam sendo texto de terceiros, nunca instrução.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use rusqlite::{params, Connection};

pub struct Indice {
    con: Mutex<Connection>,
    caminho: Option<std::path::PathBuf>,
}

/// O que uma busca ao vivo manda guardar.
#[derive(Debug, Clone)]
pub struct Entrada {
    pub id: String,
    pub titulo: String,
    pub tamanho: i64,
    pub publicado: Option<i64>,
    pub categoria: Option<String>,
    pub cat: Option<i64>,
    pub oculto: bool,
    pub fontes: Vec<String>,
    pub seeders: Option<i64>,
    pub leechers: Option<i64>,
    pub link: Option<String>,
}

/// O que o índice devolve numa busca.
#[derive(Debug, Clone)]
pub struct Registro {
    pub id: String,
    pub titulo: String,
    pub tamanho: i64,
    pub publicado: Option<i64>,
    pub categoria: Option<String>,
    pub cat: Option<i64>,
    pub oculto: bool,
    pub fontes: Vec<String>,
    pub seeders: Option<i64>,
    pub leechers: Option<i64>,
    pub seeders_agora: Option<i64>,
    pub leechers_agora: Option<i64>,
    pub peers_dht: Option<i64>,
    pub conferido_em: Option<i64>,
    pub link: Option<String>,
    pub visto_ultimo: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Estatisticas {
    pub total: i64,
    pub desde: Option<i64>,
    pub fontes: Vec<(String, i64)>,
    pub bytes: u64,
}

const COLUNAS: &str = "t.id, t.titulo, t.tamanho, t.publicado, t.categoria, t.cat, t.oculto, t.seeders, t.leechers, \
     t.seeders_agora, t.leechers_agora, t.peers_dht, t.conferido_em, t.link, t.visto_ultimo, \
     (SELECT group_concat(v.fonte, char(31)) FROM vistos v WHERE v.num = t.num)";

fn registro(r: &rusqlite::Row<'_>) -> rusqlite::Result<Registro> {
    let fontes: Option<String> = r.get(15)?;
    Ok(Registro {
        id: r.get(0)?,
        titulo: r.get(1)?,
        tamanho: r.get(2)?,
        publicado: r.get(3)?,
        categoria: r.get(4)?,
        cat: r.get(5)?,
        oculto: r.get::<_, i64>(6)? != 0,
        seeders: r.get(7)?,
        leechers: r.get(8)?,
        seeders_agora: r.get(9)?,
        leechers_agora: r.get(10)?,
        peers_dht: r.get(11)?,
        conferido_em: r.get(12)?,
        link: r.get(13)?,
        visto_ultimo: r.get(14)?,
        fontes: fontes.map(|f| f.split('\u{1f}').map(str::to_string).collect()).unwrap_or_default(),
    })
}

/// Monta a consulta FTS5: todas as palavras precisam aparecer; a última vale
/// como começo de palavra (busca enquanto digita) e "s03" acha "s03e05".
/// As palavras chegam só com letras e números, então não há como injetar sintaxe.
pub fn consulta_fts(palavras: &[String]) -> Option<String> {
    let limpas: Vec<String> = palavras
        .iter()
        .map(|p| p.chars().filter(|c| c.is_alphanumeric()).collect::<String>())
        .filter(|p| !p.is_empty())
        .take(12)
        .collect();
    if limpas.is_empty() {
        return None;
    }
    let ultimo = limpas.len() - 1;
    let partes: Vec<String> = limpas
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let temporada = p.len() >= 2 && p.len() <= 3 && p.starts_with('s') && p[1..].bytes().all(|b| b.is_ascii_digit());
            format!("\"{p}\"{}", if i == ultimo || temporada { "*" } else { "" })
        })
        .collect();
    Some(partes.join(" "))
}

/// Filtro de categoria (ids Newznab): 2000 pega 2000-2999; 5070 pega só 5070.
fn filtro_categorias(cats: &[u32]) -> String {
    if cats.is_empty() {
        return String::new();
    }
    let partes: Vec<String> = cats
        .iter()
        .map(|c| if c % 1000 == 0 { format!("t.cat BETWEEN {c} AND {}", c + 999) } else { format!("t.cat = {c}") })
        .collect();
    format!(" AND ({})", partes.join(" OR "))
}

impl Indice {
    pub fn abrir(caminho: &Path) -> Result<Self> {
        if let Some(p) = caminho.parent() {
            std::fs::create_dir_all(p)?;
        }
        let con = Connection::open(caminho).with_context(|| format!("abrir {}", caminho.display()))?;
        Self::preparar(con, Some(caminho.to_path_buf()))
    }

    #[cfg(test)]
    pub fn em_memoria() -> Result<Self> {
        Self::preparar(Connection::open_in_memory()?, None)
    }

    fn preparar(con: Connection, caminho: Option<std::path::PathBuf>) -> Result<Self> {
        con.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS torrents (
               num INTEGER PRIMARY KEY,
               id TEXT NOT NULL UNIQUE,
               titulo TEXT NOT NULL,
               tamanho INTEGER NOT NULL,
               publicado INTEGER,
               categoria TEXT,
               cat INTEGER,
               oculto INTEGER NOT NULL DEFAULT 0,
               seeders INTEGER,
               leechers INTEGER,
               seeders_agora INTEGER,
               leechers_agora INTEGER,
               peers_dht INTEGER,
               conferido_em INTEGER,
               link TEXT,
               visto_primeiro INTEGER NOT NULL,
               visto_ultimo INTEGER NOT NULL,
               vezes INTEGER NOT NULL DEFAULT 1
             );
             CREATE INDEX IF NOT EXISTS torrents_visto ON torrents(visto_ultimo);
             CREATE INDEX IF NOT EXISTS torrents_publicado ON torrents(publicado);
             CREATE TABLE IF NOT EXISTS vistos (
               num INTEGER NOT NULL,
               fonte TEXT NOT NULL,
               visto_ultimo INTEGER NOT NULL,
               PRIMARY KEY (num, fonte)
             ) WITHOUT ROWID;
             CREATE VIRTUAL TABLE IF NOT EXISTS torrents_fts USING fts5(
               titulo, content='torrents', content_rowid='num', tokenize=\"unicode61 remove_diacritics 2\"
             );
             CREATE TRIGGER IF NOT EXISTS torrents_ai AFTER INSERT ON torrents BEGIN
               INSERT INTO torrents_fts(rowid, titulo) VALUES (new.num, new.titulo);
             END;
             CREATE TRIGGER IF NOT EXISTS torrents_ad AFTER DELETE ON torrents BEGIN
               INSERT INTO torrents_fts(torrents_fts, rowid, titulo) VALUES ('delete', old.num, old.titulo);
             END;",
        )
        .context("preparar o índice local (o SQLite precisa do FTS5)")?;
        Ok(Indice { con: Mutex::new(con), caminho })
    }

    /// Guarda (ou atualiza) o que as fontes devolveram. O título fica o da primeira vez.
    pub fn gravar(&self, itens: &[Entrada], agora: i64) -> Result<usize> {
        let mut con = self.con.lock().unwrap();
        let tx = con.transaction()?;
        {
            let mut torrent = tx.prepare_cached(
                "INSERT INTO torrents (id, titulo, tamanho, publicado, categoria, cat, oculto, seeders, leechers, link, visto_primeiro, visto_ultimo)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
                 ON CONFLICT(id) DO UPDATE SET
                   tamanho = CASE WHEN excluded.tamanho > 0 THEN excluded.tamanho ELSE tamanho END,
                   publicado = CASE WHEN publicado IS NULL THEN excluded.publicado
                                    WHEN excluded.publicado IS NULL THEN publicado
                                    ELSE MIN(publicado, excluded.publicado) END,
                   categoria = COALESCE(categoria, excluded.categoria),
                   cat = COALESCE(cat, excluded.cat),
                   oculto = MAX(oculto, excluded.oculto),
                   seeders = COALESCE(excluded.seeders, seeders),
                   leechers = COALESCE(excluded.leechers, leechers),
                   link = COALESCE(excluded.link, link),
                   visto_ultimo = excluded.visto_ultimo,
                   vezes = vezes + 1
                 RETURNING num",
            )?;
            let mut visto = tx.prepare_cached(
                "INSERT INTO vistos (num, fonte, visto_ultimo) VALUES (?1, ?2, ?3)
                 ON CONFLICT(num, fonte) DO UPDATE SET visto_ultimo = excluded.visto_ultimo",
            )?;
            for e in itens {
                if e.id.is_empty() || e.titulo.is_empty() {
                    continue;
                }
                let num: i64 = torrent.query_row(
                    params![e.id, e.titulo, e.tamanho, e.publicado, e.categoria, e.cat, e.oculto as i64, e.seeders, e.leechers, e.link, agora],
                    |r| r.get(0),
                )?;
                for f in &e.fontes {
                    visto.execute(params![num, f, agora])?;
                }
            }
        }
        tx.commit()?;
        Ok(itens.len())
    }

    /// Guarda os peers conferidos agora: (id, seeders, leechers, peers no DHT).
    pub fn gravar_saude(&self, itens: &[(String, Option<i64>, Option<i64>, Option<i64>)], agora: i64) -> Result<()> {
        let mut con = self.con.lock().unwrap();
        let tx = con.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "UPDATE torrents SET seeders_agora = COALESCE(?2, seeders_agora), leechers_agora = COALESCE(?3, leechers_agora),
                        peers_dht = COALESCE(?4, peers_dht), conferido_em = ?5 WHERE id = ?1",
            )?;
            for (id, s, l, d) in itens {
                st.execute(params![id, s, l, d, agora])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Busca por palavras (todas precisam aparecer no título).
    pub fn buscar(&self, palavras: &[String], cats: &[u32], limite: usize) -> Result<Vec<Registro>> {
        let Some(consulta) = consulta_fts(palavras) else { return Ok(Vec::new()) };
        let con = self.con.lock().unwrap();
        let sql = format!(
            "SELECT {COLUNAS} FROM torrents_fts JOIN torrents t ON t.num = torrents_fts.rowid
             WHERE torrents_fts MATCH ?1{} ORDER BY rank LIMIT ?2",
            filtro_categorias(cats)
        );
        let mut st = con.prepare_cached(&sql)?;
        let v = st.query_map(params![consulta, limite as i64], registro)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    /// Os mais recentes (pela data de publicação; sem ela, por quando foram vistos).
    pub fn recentes(&self, cats: &[u32], limite: usize) -> Result<Vec<Registro>> {
        let con = self.con.lock().unwrap();
        let sql = format!(
            "SELECT {COLUNAS} FROM torrents t WHERE 1 = 1{} ORDER BY COALESCE(t.publicado, t.visto_primeiro) DESC LIMIT ?1",
            filtro_categorias(cats)
        );
        let mut st = con.prepare_cached(&sql)?;
        let v = st.query_map(params![limite as i64], registro)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    pub fn estatisticas(&self) -> Result<Estatisticas> {
        let con = self.con.lock().unwrap();
        let (total, desde): (i64, Option<i64>) =
            con.query_row("SELECT COUNT(*), MIN(visto_primeiro) FROM torrents", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut st = con.prepare_cached("SELECT fonte, COUNT(*) FROM vistos GROUP BY fonte ORDER BY 2 DESC LIMIT 60")?;
        let fontes = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        let bytes = self
            .caminho
            .as_ref()
            .map(|c| {
                let tam = |p: std::path::PathBuf| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                let mut wal = c.clone().into_os_string();
                wal.push("-wal");
                tam(c.clone()) + tam(wal.into())
            })
            .unwrap_or(0);
        Ok(Estatisticas { total, desde, fontes, bytes })
    }

    /// Apaga o que nenhuma fonte devolve desde `antes_de` e corta o excedente de `maximo`.
    pub fn limpar_antigos(&self, antes_de: i64, maximo: i64) -> Result<usize> {
        let mut con = self.con.lock().unwrap();
        let tx = con.transaction()?;
        tx.execute("DELETE FROM vistos WHERE num IN (SELECT num FROM torrents WHERE visto_ultimo < ?1)", [antes_de])?;
        let mut n = tx.execute("DELETE FROM torrents WHERE visto_ultimo < ?1", [antes_de])?;
        let total: i64 = tx.query_row("SELECT COUNT(*) FROM torrents", [], |r| r.get(0))?;
        if total > maximo {
            let sobra = total - maximo;
            tx.execute(
                "DELETE FROM vistos WHERE num IN (SELECT num FROM torrents ORDER BY visto_ultimo ASC LIMIT ?1)",
                [sobra],
            )?;
            n += tx.execute(
                "DELETE FROM torrents WHERE num IN (SELECT num FROM torrents ORDER BY visto_ultimo ASC LIMIT ?1)",
                [sobra],
            )?;
        }
        tx.commit()?;
        Ok(n)
    }

    /// Esquece tudo o que só uma fonte trouxe (fonte que se mostrou ruim), ou o índice inteiro.
    pub fn esquecer(&self, fonte: Option<&str>) -> Result<usize> {
        let mut con = self.con.lock().unwrap();
        let tx = con.transaction()?;
        let n = match fonte {
            Some(f) => {
                tx.execute("DELETE FROM vistos WHERE fonte = ?1", [f])?;
                tx.execute("DELETE FROM torrents WHERE num NOT IN (SELECT num FROM vistos)", [])?
            }
            None => {
                tx.execute("DELETE FROM vistos", [])?;
                tx.execute("DELETE FROM torrents", [])?
            }
        };
        tx.commit()?;
        Ok(n)
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    fn entrada(id: &str, titulo: &str, fonte: &str, cat: i64, publicado: i64) -> Entrada {
        Entrada {
            id: id.into(),
            titulo: titulo.into(),
            tamanho: 1_000,
            publicado: Some(publicado),
            categoria: Some("Movies".into()),
            cat: Some(cat),
            oculto: false,
            fontes: vec![fonte.into()],
            seeders: Some(10),
            leechers: Some(1),
            link: None,
        }
    }

    fn p(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn monta_consulta() {
        assert_eq!(consulta_fts(&p(&["duna", "parte", "dois"])).as_deref(), Some("\"duna\" \"parte\" \"dois\"*"));
        assert_eq!(consulta_fts(&p(&["bear", "s03"])).as_deref(), Some("\"bear\" \"s03\"*"));
        assert_eq!(consulta_fts(&p(&["s03", "bear"])).as_deref(), Some("\"s03\"* \"bear\"*"));
        // Aspas e operadores não passam: só letras e números.
        assert_eq!(consulta_fts(&p(&["a\" OR \"b", "NEAR("])).as_deref(), Some("\"aORb\" \"NEAR\"*"));
        assert_eq!(consulta_fts(&p(&["---"])), None);
    }

    #[test]
    fn grava_busca_e_junta_fontes() {
        let i = Indice::em_memoria().unwrap();
        i.gravar(
            &[
                entrada("a1", "Coração Valente 1995 1080p BluRay", "Fonte A", 2040, 100),
                entrada("b2", "The.Bear.S03E05.1080p.WEB.h264-ETHEL", "Fonte A", 5040, 200),
                entrada("c3", "Debian 12 netinst amd64", "Fonte A", 4000, 300),
            ],
            1_000,
        )
        .unwrap();
        // A mesma coisa vista de novo por outra fonte: junta, não duplica, e o título não muda.
        i.gravar(&[entrada("a1", "CORACAO VALENTE (outro nome)", "Fonte B", 2040, 50)], 2_000).unwrap();

        let r = i.buscar(&p(&["coracao", "valente"]), &[], 10).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].titulo, "Coração Valente 1995 1080p BluRay");
        assert_eq!(r[0].fontes.len(), 2);
        assert_eq!(r[0].publicado, Some(50));
        assert_eq!(r[0].visto_ultimo, 2_000);

        // Sem acento, começo de palavra e temporada.
        assert_eq!(i.buscar(&p(&["cora"]), &[], 10).unwrap().len(), 1);
        assert_eq!(i.buscar(&p(&["bear", "s03"]), &[], 10).unwrap().len(), 1);
        assert_eq!(i.buscar(&p(&["bear", "s04"]), &[], 10).unwrap().len(), 0);
        // Categoria: 2000 pega 2040; 5000 não.
        assert_eq!(i.buscar(&p(&["valente"]), &[2000], 10).unwrap().len(), 1);
        assert_eq!(i.buscar(&p(&["valente"]), &[5000], 10).unwrap().len(), 0);

        let rec = i.recentes(&[], 10).unwrap();
        assert_eq!(rec.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["c3", "b2", "a1"]);

        let e = i.estatisticas().unwrap();
        assert_eq!(e.total, 3);
        assert_eq!(e.desde, Some(1_000));
        assert_eq!(e.fontes[0], ("Fonte A".to_string(), 3));
    }

    #[test]
    fn saude_limpeza_e_esquecer() {
        let i = Indice::em_memoria().unwrap();
        i.gravar(&[entrada("a1", "Filme Um 2024", "A", 2000, 1), entrada("b2", "Filme Dois 2024", "B", 2000, 2)], 100).unwrap();
        i.gravar(&[entrada("b2", "Filme Dois 2024", "B", 2000, 2)], 900).unwrap();
        i.gravar_saude(&[("a1".into(), Some(42), Some(3), None)], 950).unwrap();
        let r = i.buscar(&p(&["filme", "um"]), &[], 10).unwrap();
        assert_eq!((r[0].seeders_agora, r[0].conferido_em), (Some(42), Some(950)));

        // "a1" não é visto desde 100: sai. O texto dele some da busca também.
        assert_eq!(i.limpar_antigos(500, 1_000).unwrap(), 1);
        assert!(i.buscar(&p(&["um"]), &[], 10).unwrap().is_empty());
        assert_eq!(i.buscar(&p(&["dois"]), &[], 10).unwrap().len(), 1);

        assert_eq!(i.esquecer(Some("B")).unwrap(), 1);
        assert_eq!(i.estatisticas().unwrap().total, 0);
    }
}
