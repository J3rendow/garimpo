//! Laço de fundo: trava pela guarda, porta da VPN, fim de download,
//! entrega para a sentinela e limpeza de prévias.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::Result;
use garimpo_comum::tipos::*;
use serde_json::json;
use tracing::{info, warn};

use crate::rotas::{ler_guarda, relatorio};
use crate::Estado;

pub async fn rodar(st: Estado) {
    let mut configurado = false;
    let mut travado_antes: Option<bool> = None;
    // Só registra quando o erro muda, para o log não repetir a cada 4 s.
    let mut ultimo_erro = String::new();
    let mut limpou_indice_em = 0i64;
    // A primeira puxada de novidades espera 3 min depois de subir.
    let intervalo_novidades = st.cfg.indice_novidades_horas * 3600;
    let mut novidades_em = agora() - intervalo_novidades + 180;
    loop {
        // Índice local: uma vez por dia, sai o que nenhuma fonte devolve há muito tempo.
        if agora() - limpou_indice_em >= 86_400 {
            limpou_indice_em = agora();
            let st2 = st.clone();
            let antes_de = agora() - st.cfg.indice_dias * 86_400;
            match tokio::task::spawn_blocking(move || st2.indice.limpar_antigos(antes_de, st2.cfg.indice_max)).await {
                Ok(Ok(n)) if n > 0 => info!(apagados = n, "índice local: limpeza"),
                Ok(Err(e)) => warn!("índice local: limpeza falhou: {e:#}"),
                _ => {}
            }
        }
        // Relatórios da sentinela não dependem do qBittorrent.
        if let Err(e) = atualizar_relatorios(&st) {
            warn!("relatórios: {e:#}");
        }
        if !configurado {
            match configurar_qbit(&st).await {
                Ok(()) => {
                    configurado = true;
                    ultimo_erro.clear();
                    info!("qBittorrent configurado");
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if msg != ultimo_erro {
                        warn!("qBittorrent indisponível (normal com a VPN desligada): {msg}");
                        ultimo_erro = msg;
                    }
                }
            }
        }
        let (liberado, motivo, _) = ler_guarda(&st);
        if travado_antes != Some(!liberado) {
            if liberado {
                info!("guarda liberou");
            } else {
                warn!("travado pela guarda: {motivo}");
            }
            travado_antes = Some(!liberado);
        }
        if configurado {
            if let Err(e) = ciclo(&st, liberado).await {
                warn!("ciclo: {e:#}");
                // Se o qBittorrent reiniciou, as preferências voltam ao padrão.
                configurado = false;
            }
        }
        // Novidades para o índice (opcional): um pedido por fonte, de tantas em tantas horas.
        if intervalo_novidades > 0 && liberado && configurado && agora() - novidades_em >= intervalo_novidades {
            novidades_em = agora();
            let n = crate::busca::puxar_novidades(&st).await;
            info!(novos = n, "novidades das fontes guardadas no índice local");
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
}

fn atualizar_relatorios(st: &Estado) -> Result<()> {
    for d in st.db.por_estado("verificando")? {
        if let Some(r) = relatorio(st, &d.infohash) {
            match r.estado {
                EstadoRelatorio::Concluido => {
                    let s = &r.resumo;
                    let detalhe = format!(
                        "{} liberado(s), {} em revisão, {} bloqueado(s), {} infectado(s)",
                        s.liberados, s.revisao, s.bloqueados, s.infectados
                    );
                    st.db.mudar(&d.infohash, "concluido", Some(&detalhe))?;
                    st.db.registrar("sentinela", "verificado", Some(&d.infohash), Some(&detalhe));
                }
                EstadoRelatorio::Erro => st.db.mudar(&d.infohash, "erro", r.erro.as_deref())?,
                EstadoRelatorio::Verificando => {}
            }
        }
    }
    Ok(())
}

/// Preferências que a API impõe ao qBittorrent sempre que ele sobe.
async fn configurar_qbit(st: &Estado) -> Result<()> {
    st.qbit.versao().await?;
    st.qbit
        .preferencias(json!({
            // Só pela interface da VPN: sem ela, nada sai. Vazio só no modo sem VPN.
            "current_network_interface": st.cfg.interface_torrent,
            "upnp": false,
            "random_port": false,
            // Nunca rodar programa ao terminar ou ao adicionar.
            "autorun_enabled": false,
            "autorun_on_torrent_added_enabled": false,
            // Executáveis e atalhos já entram desmarcados.
            "excluded_file_names_enabled": true,
            "excluded_file_names": "*.exe\n*.scr\n*.com\n*.pif\n*.bat\n*.cmd\n*.vbs\n*.vbe\n*.js\n*.jse\n*.wsf\n*.hta\n*.lnk\n*.url\n*.ps1\n*.msi\n*.dll\n*.cpl\n*.jar\n*.reg\n*.chm\n*.apk",
            "add_stopped_enabled": false,
            "auto_tmm_enabled": false,
            "incomplete_files_ext": false,
            "save_path": "/quarentena",
            "temp_path_enabled": false,
            "anonymous_mode": true,
            "dht": true,
            "pex": true,
            "lsd": false,
            "encryption": 0,
            "max_ratio_enabled": false,
            "web_ui_upnp": false,
            "bypass_local_auth": false,
            "bypass_auth_subnet_whitelist_enabled": false,
            "web_ui_clickjacking_protection_enabled": true,
            "web_ui_csrf_protection_enabled": true,
            "web_ui_host_header_validation_enabled": false,
            "web_ui_max_auth_fail_count": 5,
            "web_ui_ban_duration": 3600,
            "send_upload_piece_suggestions": false,
            "resolve_peer_countries": false,
            "max_active_downloads": 4,
            "max_active_torrents": 8,
            "max_active_uploads": 4,
        }))
        .await
}

async fn ciclo(st: &Estado, liberado: bool) -> Result<()> {
    let todos = st.qbit.torrents(Some("garimpo"), None).await?;
    let por_hash: HashMap<&str, &crate::qbit::Torrent> = todos.iter().map(|t| (t.hash.as_str(), t)).collect();

    // 1. Trava: VPN de trabalho ligada ou guarda parada → tudo para.
    if !liberado {
        let rodando: Vec<&str> = todos.iter().filter(|t| !t.parado()).map(|t| t.hash.as_str()).collect();
        if !rodando.is_empty() {
            st.qbit.parar(&rodando.join("|")).await?;
            for h in &rodando {
                st.db.marcar(h, Some(true), None)?;
            }
            warn!(quantos = rodando.len(), "torrents parados pela guarda");
        }
    } else {
        for d in st.db.por_estado("baixando")? {
            if d.travado {
                if !d.pausado {
                    st.qbit.iniciar(&d.infohash).await?;
                }
                st.db.marcar(&d.infohash, Some(false), None)?;
                info!(hash = d.infohash, "retomado depois da trava");
            }
        }
        // 2. Porta aberta pela VPN.
        sincronizar_porta(st).await;
    }

    // 3. Downloads terminados → sentinela.
    for d in st.db.por_estado("baixando")? {
        let Some(t) = por_hash.get(d.infohash.as_str()) else {
            st.db.mudar(&d.infohash, "removido", Some("sumiu do cliente de torrent"))?;
            continue;
        };
        if t.com_erro() {
            st.db.mudar(&d.infohash, "erro", Some(&format!("cliente de torrent: {}", t.state)))?;
            continue;
        }
        let terminou = t.progress >= 1.0 || (t.amount_left == 0 && t.size > 0);
        if !terminou {
            continue;
        }
        if st.cfg.semear_razao > 0.0 && t.ratio < st.cfg.semear_razao {
            continue;
        }
        entregar(st, &d, t).await?;
    }

    // 4. Prévias esquecidas.
    let prazo = agora() - st.cfg.previa_minutos * 60;
    for t in todos.iter().filter(|t| t.tags.split(',').any(|x| x.trim() == "previa")) {
        if t.added_on < prazo {
            st.qbit.apagar(&t.hash, true).await?;
            info!(hash = t.hash, "prévia expirada apagada");
        }
    }
    Ok(())
}

async fn entregar(st: &Estado, d: &crate::db::Download, t: &crate::qbit::Torrent) -> Result<()> {
    st.qbit.parar(&t.hash).await?;
    let arquivos = st.qbit.arquivos(&t.hash).await?;
    let pedido = PedidoVerificacao {
        versao: VERSAO_FORMATO,
        infohash: d.infohash.clone(),
        nome_torrent: d.nome.clone(),
        destino: d.destino.clone(),
        criado_em: agora(),
        arquivos: arquivos
            .iter()
            .filter(|a| a.priority > 0)
            .map(|a| ArquivoEsperado { indice: a.index, caminho: a.name.clone(), tamanho: a.size })
            .collect(),
    };
    // Tira do cliente antes de mexer nos arquivos; o que já baixou fica.
    st.qbit.apagar(&t.hash, false).await?;
    let tmp = st.cfg.fila.join(format!(".{}.tmp", d.infohash));
    let final_ = st.cfg.fila.join(format!("{}.json", d.infohash));
    tokio::fs::write(&tmp, serde_json::to_vec(&pedido)?).await?;
    tokio::fs::rename(&tmp, &final_).await?;
    st.db.mudar(&d.infohash, "verificando", None)?;
    info!(hash = d.infohash, arquivos = pedido.arquivos.len(), "entregue para a sentinela");
    Ok(())
}

async fn sincronizar_porta(st: &Estado) {
    let Ok(t) = tokio::fs::read_to_string(st.cfg.gluetun.join("forwarded_port")).await else { return };
    let Some(porta) = t.split(|c: char| !c.is_ascii_digit()).find_map(|p| p.parse::<u16>().ok()).filter(|p| *p > 1024) else {
        return;
    };
    let atual = *st.porta_vpn.lock().unwrap();
    if atual == Some(porta) {
        return;
    }
    match st.qbit.preferencias(json!({ "listen_port": porta })).await {
        Ok(()) => {
            *st.porta_vpn.lock().unwrap() = Some(porta);
            info!(porta, "porta da VPN aplicada no qBittorrent");
        }
        Err(e) => warn!("não aplicou a porta da VPN: {e:#}"),
    }
}
