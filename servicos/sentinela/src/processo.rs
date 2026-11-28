//! Verificação de um torrent baixado: da quarentena para o destino ou a prisão.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use garimpo_comum::nomes;
use garimpo_comum::risco::{self, Nivel};
use garimpo_comum::tipos::*;
use tracing::{info, warn};

use crate::arquivos;
use crate::clamd::{Av, Clamd};
use crate::compactados;
use crate::decodifica;
use crate::sonda;
use crate::yara::Regras;
use crate::Config;

/// Ficha guardada junto de cada arquivo preso.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FichaPrisao {
    pub infohash: String,
    pub nome_torrent: String,
    pub destino: String,
    pub pasta_final: String,
    pub preso_em: i64,
    pub arquivos: Vec<ResultadoArquivo>,
    /// Caminho que cada arquivo terá no destino se for liberado.
    #[serde(default)]
    pub relativos: HashMap<u32, String>,
}

pub fn processar(cfg: &Config, clamd: &Clamd, regras: &Regras, destinos: &[Destino], pedido: PedidoVerificacao) -> Result<Relatorio> {
    if !garimpo_comum::infohash_valido(&pedido.infohash) {
        bail!("infohash inválido no pedido");
    }
    let destino = destinos
        .iter()
        .find(|d| d.id == pedido.destino)
        .with_context(|| format!("destino {} não cadastrado", pedido.destino))?;
    let hash = pedido.infohash.clone();
    let nome_limpo = nomes::limpar_texto(&pedido.nome_torrent, 200).texto;

    let mut rel = Relatorio {
        versao: VERSAO_FORMATO,
        infohash: hash.clone(),
        nome_torrent: nome_limpo.clone(),
        destino: destino.id.clone(),
        estado: EstadoRelatorio::Verificando,
        atualizado_em: agora(),
        erro: None,
        pasta_final: None,
        resumo: Resumo::default(),
        arquivos: Vec::new(),
        descartados: Vec::new(),
    };
    gravar_relatorio(cfg, &rel)?;

    let base = cfg.quarentena.join(&hash);
    let preparo = cfg.quarentena.join(".sentinela").join(&hash);
    fs::create_dir_all(&preparo)?;

    // 1. O que existe de fato na pasta, sem seguir links.
    let varredura = arquivos::varrer(&base, 250_000)?;
    let mut no_disco: HashMap<String, arquivos::Entrada> =
        varredura.arquivos.into_iter().map(|e| (e.relativo.clone(), e)).collect();
    for estranho in varredura.estranhos {
        rel.descartados.push(format!("{} (link ou arquivo especial)", nomes::limpar_texto(&estranho, 200).texto));
    }

    // 2. Cada arquivo pedido vai para um nome de preparo seguro antes de qualquer leitura.
    let mut preparados: Vec<(ArquivoEsperado, PathBuf)> = Vec::new();
    for esperado in &pedido.arquivos {
        match no_disco.remove(&esperado.caminho) {
            Some(e) => {
                let alvo = preparo.join(format!("{}.bin", esperado.indice));
                fs::rename(&e.caminho, &alvo).with_context(|| format!("preparar {}", esperado.indice))?;
                if e.tamanho != esperado.tamanho {
                    warn!(hash, indice = esperado.indice, "tamanho diferente do anunciado");
                }
                preparados.push((esperado.clone(), alvo));
            }
            None => rel.arquivos.push(resultado_ausente(esperado)),
        }
    }
    for (rel_path, _) in no_disco {
        rel.descartados.push(nomes::limpar_texto(&rel_path, 200).texto);
    }

    // 3. Verificar um por um.
    let mut resultados: Vec<(ResultadoArquivo, PathBuf)> = Vec::new();
    for (esperado, caminho) in preparados {
        let r = verificar_arquivo(cfg, clamd, regras, &esperado, &caminho)?;
        resultados.push((r, caminho));
    }

    // 4. Regras sobre o conjunto.
    let infectado = resultados.iter().any(|(r, _)| r.veredito == Veredito::Infectado);
    let tem_perigoso = resultados
        .iter()
        .any(|(r, _)| r.categoria.perigosa() || r.motivos.iter().any(|m| m.contains("disfarçado")));
    // Bloqueado pelo conteúdo: compactado com senha ou com executável, regra YARA, decodificador que caiu.
    let tem_bloqueado = resultados.iter().any(|(r, _)| r.veredito == Veredito::Bloqueado);
    for (r, _) in resultados.iter_mut() {
        if r.veredito == Veredito::Liberado && infectado {
            r.veredito = Veredito::Revisao;
            r.motivos.push("o torrent trouxe arquivo infectado: tudo dele fica preso".into());
        } else if r.veredito == Veredito::Liberado && tem_perigoso && r.categoria.e_midia() {
            r.veredito = Veredito::Revisao;
            r.motivos.push("veio junto com executável ou arquivo disfarçado, padrão de torrent falso".into());
        } else if r.veredito == Veredito::Liberado && tem_bloqueado && r.categoria.e_midia() {
            r.veredito = Veredito::Revisao;
            r.motivos.push("veio junto com arquivo bloqueado na verificação, padrão de torrent falso".into());
        }
    }

    // 5. Destino final ou prisão.
    let (raiz_comum, pasta_final) = pasta_do_torrent(&pedido);
    let pasta_destino = Path::new(&destino.caminho).join(&pasta_final);
    let mut presos = Vec::new();
    let mut relativos = HashMap::new();
    for (mut r, caminho) in resultados {
        let rel_final = caminho_relativo_final(&r.caminho, raiz_comum.as_deref());
        if r.veredito == Veredito::Liberado {
            let alvo = pasta_destino.join(&rel_final);
            match arquivos::copiar_para(&caminho, &alvo) {
                Ok(final_) => {
                    let _ = fs::remove_file(&caminho);
                    r.caminho_final = final_
                        .strip_prefix(&destino.caminho)
                        .ok()
                        .map(|p| p.to_string_lossy().into_owned());
                }
                Err(e) => {
                    r.veredito = Veredito::Revisao;
                    r.motivos.push(format!("não deu para copiar para o destino: {e}"));
                }
            }
        }
        if r.veredito != Veredito::Liberado {
            let alvo = cfg.prisao.join(&hash).join(format!("{}.bin", r.indice));
            arquivos::mover(&caminho, &alvo)?;
            relativos.insert(r.indice, rel_final.to_string_lossy().into_owned());
            presos.push(r.clone());
        }
        rel.arquivos.push(r);
    }
    rel.arquivos.sort_by_key(|a| a.indice);

    if !presos.is_empty() {
        let ficha = FichaPrisao {
            infohash: hash.clone(),
            nome_torrent: nome_limpo,
            destino: destino.id.clone(),
            pasta_final: pasta_final.clone(),
            preso_em: agora(),
            arquivos: presos,
            relativos,
        };
        arquivos::gravar_json(&cfg.prisao.join(&hash).join("ficha.json"), &ficha)?;
    }

    // 6. Limpar a quarentena deste torrent.
    let _ = fs::remove_dir_all(&preparo);
    if let Err(e) = fs::remove_dir_all(&base) {
        warn!(hash, "não apagou a pasta da quarentena: {e}");
    }

    rel.resumo = resumir(&rel.arquivos);
    rel.pasta_final = (rel.resumo.liberados > 0).then_some(pasta_final);
    rel.estado = EstadoRelatorio::Concluido;
    rel.atualizado_em = agora();
    gravar_relatorio(cfg, &rel)?;
    info!(hash, liberados = rel.resumo.liberados, revisao = rel.resumo.revisao,
          bloqueados = rel.resumo.bloqueados, infectados = rel.resumo.infectados, "verificado");
    Ok(rel)
}

/// Junta os achados de uma etapa: o nível sobe para o pior, os motivos se somam.
fn anotar(nivel: &mut Nivel, motivos: &mut Vec<String>, achados: impl IntoIterator<Item = (Nivel, String)>) {
    for (n, m) in achados {
        *nivel = (*nivel).max(n);
        motivos.push(m);
    }
}

/// Verifica um arquivo já no nome de preparo. Ordem: nome, conteúdo real,
/// índice de compactado, regras YARA, antivírus e teste de decodificação.
/// O veredito é o pior de todos.
pub fn verificar_arquivo(
    cfg: &Config,
    clamd: &Clamd,
    regras: &Regras,
    esperado: &ArquivoEsperado,
    caminho: &Path,
) -> Result<ResultadoArquivo> {
    let analise = risco::analisar_arquivo(esperado.indice, &esperado.caminho, esperado.tamanho);
    let ext = nomes::extensao(analise.caminho.rsplit('/').next().unwrap_or(""));
    let mut nivel = analise.nivel;
    let mut motivos = analise.motivos.clone();

    let tamanho_real = fs::symlink_metadata(caminho).map(|m| m.len()).unwrap_or(0);
    if tamanho_real != esperado.tamanho {
        nivel = nivel.max(Nivel::Revisao);
        motivos.push(format!("tamanho {} diferente do anunciado {}", tamanho_real, esperado.tamanho));
    }

    let sonda = sonda::sondar(caminho, analise.categoria, &ext, &cfg.ffprobe);
    anotar(&mut nivel, &mut motivos, sonda.problemas.iter().cloned());

    // Só o índice: nada é extraído.
    let mut conteudo = None;
    if let Some(indice) = compactados::inspecionar(caminho, analise.categoria, &ext) {
        anotar(&mut nivel, &mut motivos, indice.problemas);
        conteudo = Some(indice.itens).filter(|itens| !itens.is_empty());
    }

    anotar(&mut nivel, &mut motivos, regras.verificar(caminho, tamanho_real, analise.categoria, &ext));

    let sha256 = arquivos::sha256(caminho).ok();

    let av = clamd.verificar(caminho);
    let mut veredito = Veredito::from(nivel);
    let antivirus = match &av {
        Av::Limpo => Some("limpo".to_string()),
        Av::Ameaca(nome) => {
            veredito = Veredito::Infectado;
            motivos.push(format!("antivírus: {nome}"));
            Some(nome.clone())
        }
        Av::Heuristica(nome) => {
            veredito = veredito.max(Veredito::Bloqueado);
            motivos.push(explicar_heuristica(nome));
            Some(nome.clone())
        }
        Av::Limite(nome) => {
            if analise.categoria.e_midia() && sonda.midia_ok {
                motivos.push("arquivo grande: o antivírus leu só o começo; a mídia foi conferida pelo ffprobe".into());
            } else {
                veredito = veredito.max(Veredito::Revisao);
                motivos.push("arquivo grande demais para o antivírus ler inteiro".into());
            }
            Some(nome.clone())
        }
        Av::Erro(e) => {
            veredito = veredito.max(Veredito::Revisao);
            motivos.push(format!("antivírus não respondeu: {e}"));
            None
        }
    };

    // Decodificar de verdade só o que já abriu no ffprobe e ainda pode sair.
    if analise.categoria.e_midia() && sonda.midia_ok && veredito < Veredito::Bloqueado {
        if let Some((n, m)) = decodifica::testar(caminho, &cfg.ffmpeg) {
            veredito = veredito.max(Veredito::from(n));
            motivos.push(m);
        }
    }

    Ok(ResultadoArquivo {
        indice: esperado.indice,
        caminho: analise.caminho,
        tamanho: tamanho_real,
        sha256,
        categoria: analise.categoria,
        tipo_real: sonda.tipo_real,
        veredito,
        motivos,
        antivirus,
        caminho_final: None,
        conteudo,
    })
}

fn explicar_heuristica(nome: &str) -> String {
    if nome.contains("Encrypted") {
        "compactado ou documento com senha: o antivírus não consegue abrir, e é assim que muito malware chega".into()
    } else if nome.contains("OLE2.ContainsMacros") || nome.contains("Macro") {
        "documento com macro".into()
    } else if nome.starts_with("PUA.") {
        format!("programa potencialmente indesejado (crack, keygen, adware): {nome}")
    } else {
        format!("alerta heurístico do antivírus: {nome}")
    }
}

fn resultado_ausente(e: &ArquivoEsperado) -> ResultadoArquivo {
    let a = risco::analisar_arquivo(e.indice, &e.caminho, e.tamanho);
    ResultadoArquivo {
        indice: e.indice,
        caminho: a.caminho,
        tamanho: 0,
        sha256: None,
        categoria: a.categoria,
        tipo_real: None,
        veredito: Veredito::Revisao,
        motivos: vec!["o arquivo não estava na quarentena".into()],
        antivirus: None,
        caminho_final: None,
        conteudo: None,
    }
}

/// Pasta que o torrent ganha no destino, e a raiz comum que sai dos caminhos.
fn pasta_do_torrent(p: &PedidoVerificacao) -> (Option<String>, String) {
    let primeiros: Vec<&str> = p.arquivos.iter().map(|a| a.caminho.split('/').next().unwrap_or("")).collect();
    let todos_em_pasta = p.arquivos.iter().all(|a| a.caminho.contains('/'));
    let raiz = primeiros.first().copied().filter(|r| todos_em_pasta && primeiros.iter().all(|x| x == r));
    let base = raiz.unwrap_or(p.nome_torrent.as_str());
    let mut nome = nomes::componente_seguro(base).nome;
    // Uma pasta oculta no Windows esconde o que foi baixado.
    nome = nome.trim_start_matches('.').to_string();
    if nome.is_empty() {
        nome = p.infohash[..12].to_string();
    }
    (raiz.map(str::to_string), nome)
}

fn caminho_relativo_final(caminho_limpo: &str, raiz: Option<&str>) -> PathBuf {
    let mut partes: Vec<&str> = caminho_limpo.split('/').collect();
    if let Some(r) = raiz {
        let r_limpo = nomes::componente_seguro(r).nome;
        if partes.len() > 1 && partes[0] == r_limpo {
            partes.remove(0);
        }
    }
    partes.iter().collect()
}

fn resumir(arquivos: &[ResultadoArquivo]) -> Resumo {
    let mut r = Resumo::default();
    for a in arquivos {
        match a.veredito {
            Veredito::Liberado => r.liberados += 1,
            Veredito::Revisao => r.revisao += 1,
            Veredito::Bloqueado => r.bloqueados += 1,
            Veredito::Infectado => r.infectados += 1,
        }
    }
    r
}

pub fn gravar_relatorio(cfg: &Config, rel: &Relatorio) -> Result<()> {
    arquivos::gravar_json(&cfg.relatorios.join(format!("{}.json", rel.infohash)), rel)
}

/// Liberação manual, feita no PC pela CLI. Nunca pela API.
pub fn liberar(cfg: &Config, destinos: &[Destino], hash: &str, alvo: &str, forcar: bool) -> Result<Vec<String>> {
    if !garimpo_comum::infohash_valido(hash) {
        bail!("infohash inválido");
    }
    let pasta = cfg.prisao.join(hash);
    let caminho_ficha = pasta.join("ficha.json");
    let mut ficha: FichaPrisao = arquivos::ler_json(&caminho_ficha, 64 << 20)?;
    let destino = destinos.iter().find(|d| d.id == ficha.destino).context("destino da ficha não existe mais")?;
    let pasta_destino = Path::new(&destino.caminho).join(&ficha.pasta_final);
    let mut feitos = Vec::new();
    let mut restantes = Vec::new();
    for a in ficha.arquivos.drain(..) {
        let escolhido = alvo == "todos" || alvo == a.indice.to_string();
        if !escolhido {
            restantes.push(a);
            continue;
        }
        if a.veredito == Veredito::Infectado {
            feitos.push(format!("{}: infectado, não sai pelo garimpo", a.caminho));
            restantes.push(a);
            continue;
        }
        if a.veredito == Veredito::Bloqueado && !forcar {
            feitos.push(format!("{}: bloqueado; repita com --forcar se tiver certeza", a.caminho));
            restantes.push(a);
            continue;
        }
        let origem = pasta.join(format!("{}.bin", a.indice));
        let rel_final: PathBuf = match ficha.relativos.get(&a.indice) {
            Some(r) => PathBuf::from(r),
            None => a.caminho.rsplit('/').next().unwrap_or("arquivo").into(),
        };
        let final_ = arquivos::copiar_para(&origem, &pasta_destino.join(rel_final))?;
        fs::remove_file(&origem)?;
        feitos.push(format!("{} → {}", a.caminho, final_.display()));
        atualizar_relatorio_liberado(cfg, hash, a.indice, final_.strip_prefix(&destino.caminho).ok().map(|p| p.to_string_lossy().into_owned()));
    }
    ficha.arquivos = restantes;
    if ficha.arquivos.is_empty() {
        fs::remove_dir_all(&pasta)?;
    } else {
        arquivos::gravar_json(&caminho_ficha, &ficha)?;
    }
    Ok(feitos)
}

fn atualizar_relatorio_liberado(cfg: &Config, hash: &str, indice: u32, final_: Option<String>) {
    let caminho = cfg.relatorios.join(format!("{hash}.json"));
    let Ok(mut rel) = arquivos::ler_json::<Relatorio>(&caminho, 64 << 20) else { return };
    if let Some(a) = rel.arquivos.iter_mut().find(|a| a.indice == indice) {
        a.caminho_final = final_;
        a.motivos.push(format!("liberado manualmente no PC em {}", agora()));
    }
    rel.atualizado_em = agora();
    let _ = gravar_relatorio(cfg, &rel);
}
