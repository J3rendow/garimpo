//! Limpeza de texto e de nomes de arquivo vindos de fora.
//!
//! Os truques que isto desarma:
//! - controle bidirecional (U+202E) que faz `gpj.exe` aparecer como `exe.jpg`;
//! - caracteres invisíveis (largura zero, tags Unicode U+E0000, seletores de
//!   variação) usados para esconder instruções para agentes de IA ou para
//!   fazer dois nomes diferentes parecerem iguais;
//! - nomes reservados do Windows (`CON`, `NUL`, `COM1`), fluxo alternativo
//!   (`a.txt:b.exe`), ponto ou espaço no fim, `..` e separadores.

use unicode_normalization::UnicodeNormalization;

/// Caractere que não deve aparecer em nada que uma pessoa ou um agente vá ler.
pub fn caractere_oculto(c: char) -> bool {
    matches!(c,
        '\u{00AD}'                      // hífen suave
        | '\u{034F}'                    // junção de grafema
        | '\u{061C}'                    // marca de letra árabe (bidi)
        | '\u{115F}' | '\u{1160}'       // preenchimentos hangul
        | '\u{17B4}' | '\u{17B5}'
        | '\u{180B}'..='\u{180F}'       // seletores mongóis
        | '\u{200B}'..='\u{200F}'       // largura zero e marcas LTR/RTL
        | '\u{202A}'..='\u{202E}'       // embutir e sobrepor direção
        | '\u{2060}'..='\u{206F}'       // junção de palavra, isolamentos bidi
        | '\u{3164}'
        | '\u{FE00}'..='\u{FE0F}'       // seletores de variação
        | '\u{FEFF}'                    // BOM / largura zero
        | '\u{FFA0}'
        | '\u{FFF0}'..='\u{FFFB}'       // âncoras de anotação
        | '\u{1D173}'..='\u{1D17A}'
        | '\u{E0000}'..='\u{E007F}'     // tags Unicode (texto invisível)
        | '\u{E0100}'..='\u{E01EF}'     // seletores de variação suplementares
    ) || (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || ('\u{F0000}'..='\u{10FFFF}').contains(&c) // uso privado
}

/// Resultado de uma limpeza: o texto pronto e o que foi encontrado nele.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limpo {
    pub texto: String,
    /// Havia caracteres invisíveis ou de controle de direção.
    pub tinha_ocultos: bool,
    /// O texto foi cortado por tamanho.
    pub cortado: bool,
}

/// Limpa texto para exibição (título, nome de fonte). Nunca falha.
pub fn limpar_texto(entrada: &str, max_chars: usize) -> Limpo {
    let mut tinha_ocultos = false;
    let mut saida = String::with_capacity(entrada.len().min(max_chars * 4));
    let mut ultimo_espaco = true;
    let mut n = 0usize;
    let mut cortado = false;
    for c in entrada.nfc() {
        if caractere_oculto(c) {
            tinha_ocultos = true;
            continue;
        }
        let c = if c.is_whitespace() { ' ' } else { c };
        if c == ' ' {
            if ultimo_espaco {
                continue;
            }
            ultimo_espaco = true;
        } else {
            ultimo_espaco = false;
        }
        if n >= max_chars {
            cortado = true;
            break;
        }
        saida.push(c);
        n += 1;
    }
    let texto = saida.trim_end().to_string();
    Limpo { texto, tinha_ocultos, cortado }
}

const RESERVADOS_WINDOWS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2",
    "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

/// Problemas que um nome de arquivo pode ter. Cada um vira motivo no relatório.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alerta {
    CaracteresOcultos,
    NomeReservadoWindows,
    SeparadorOuDoisPontos,
    PontoOuEspacoNoFim,
    EspacosParaEsconder,
    ExtensaoNaoAscii,
    ExtensaoDupla,
    Cortado,
}

impl Alerta {
    pub fn descricao(self) -> &'static str {
        match self {
            Alerta::CaracteresOcultos => "nome com caracteres invisíveis ou que invertem o texto",
            Alerta::NomeReservadoWindows => "nome reservado do Windows",
            Alerta::SeparadorOuDoisPontos => "nome com barra, dois-pontos ou caractere proibido",
            Alerta::PontoOuEspacoNoFim => "nome terminando em ponto ou espaço",
            Alerta::EspacosParaEsconder => "muitos espaços seguidos, truque para esconder a extensão",
            Alerta::ExtensaoNaoAscii => "extensão com letras que imitam outras (ex.: cirílico)",
            Alerta::ExtensaoDupla => "extensão dupla, como .pdf.exe",
            Alerta::Cortado => "nome longo demais, foi encurtado",
        }
    }

    /// Alertas que, sozinhos, já indicam tentativa de enganar.
    pub fn e_engano(self) -> bool {
        matches!(
            self,
            Alerta::CaracteresOcultos
                | Alerta::EspacosParaEsconder
                | Alerta::ExtensaoNaoAscii
                | Alerta::ExtensaoDupla
        )
    }
}

/// Um componente de caminho limpo, pronto para virar nome no Windows e no Linux.
#[derive(Debug, Clone)]
pub struct NomeSeguro {
    pub nome: String,
    pub alertas: Vec<Alerta>,
}

const MAX_COMPONENTE: usize = 120;

/// Limpa um único componente de caminho (sem barras).
pub fn componente_seguro(entrada: &str) -> NomeSeguro {
    let mut alertas = Vec::new();
    let mut s = String::with_capacity(entrada.len());
    let mut espacos_seguidos = 0usize;
    for c in entrada.nfc() {
        if caractere_oculto(c) {
            push_unico(&mut alertas, Alerta::CaracteresOcultos);
            continue;
        }
        if c == ' ' || c.is_whitespace() {
            espacos_seguidos += 1;
            if espacos_seguidos >= 4 {
                push_unico(&mut alertas, Alerta::EspacosParaEsconder);
            }
            if espacos_seguidos > 1 {
                continue;
            }
            s.push(' ');
            continue;
        }
        espacos_seguidos = 0;
        match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => {
                push_unico(&mut alertas, Alerta::SeparadorOuDoisPontos);
                s.push('_');
            }
            _ => s.push(c),
        }
    }

    let sem_fim: &str = s.trim_end_matches(['.', ' ']);
    if sem_fim.len() != s.len() && !sem_fim.is_empty() {
        push_unico(&mut alertas, Alerta::PontoOuEspacoNoFim);
    }
    let mut nome = sem_fim.trim_start().to_string();
    if nome.is_empty() || nome == "." || nome == ".." {
        nome = "_".to_string();
    }

    let haste = nome.split('.').next().unwrap_or("").trim_end().to_uppercase();
    if RESERVADOS_WINDOWS.contains(&haste.as_str()) {
        push_unico(&mut alertas, Alerta::NomeReservadoWindows);
        nome.insert(0, '_');
    }

    let exts = extensoes(&nome);
    if let Some(ultima) = exts.last() {
        let normal: String = ultima.nfkc().collect();
        if !normal.is_ascii() || !ultima.is_ascii() {
            push_unico(&mut alertas, Alerta::ExtensaoNaoAscii);
        }
    }
    if exts.len() >= 2 {
        let ultima = crate::risco::categoria_por_extensao(exts[exts.len() - 1].as_str());
        let penultima = crate::risco::categoria_por_extensao(exts[exts.len() - 2].as_str());
        if ultima.perigosa() && penultima != crate::risco::Categoria::Desconhecido {
            push_unico(&mut alertas, Alerta::ExtensaoDupla);
        }
    }

    if nome.chars().count() > MAX_COMPONENTE {
        push_unico(&mut alertas, Alerta::Cortado);
        nome = encurtar_mantendo_extensao(&nome, MAX_COMPONENTE);
    }
    NomeSeguro { nome, alertas }
}

/// Caminho relativo seguro a partir de um caminho com `/` vindo do torrent.
/// Componentes vazios, `.` e `..` são descartados.
pub fn caminho_seguro(relativo: &str) -> (Vec<String>, Vec<Alerta>) {
    let mut partes = Vec::new();
    let mut alertas = Vec::new();
    for parte in relativo.split(['/', '\\']) {
        if parte.is_empty() || parte == "." || parte == ".." {
            continue;
        }
        let limpo = componente_seguro(parte);
        for a in limpo.alertas {
            push_unico(&mut alertas, a);
        }
        partes.push(limpo.nome);
    }
    if partes.is_empty() {
        partes.push("_".to_string());
    }
    (partes, alertas)
}

/// Extensões em minúsculas, da primeira à última: `a.Tar.GZ` → `["tar", "gz"]`.
/// Um nome que começa com ponto (`.bashrc`) não tem extensão.
pub fn extensoes(nome: &str) -> Vec<String> {
    let base = nome.trim_start_matches('.');
    let mut partes: Vec<&str> = base.split('.').collect();
    if partes.len() <= 1 {
        return Vec::new();
    }
    partes.remove(0);
    partes
        .into_iter()
        .filter(|p| !p.is_empty() && p.chars().count() <= 12 && !p.contains(' '))
        .map(|p| p.to_lowercase())
        .collect()
}

/// Última extensão em minúsculas, ou vazio.
pub fn extensao(nome: &str) -> String {
    extensoes(nome).pop().unwrap_or_default()
}

fn encurtar_mantendo_extensao(nome: &str, max: usize) -> String {
    let ext = extensao(nome);
    let sufixo = if ext.is_empty() { String::new() } else { format!(".{ext}") };
    let haste_max = max.saturating_sub(sufixo.chars().count()).max(1);
    let haste: String = nome
        .strip_suffix(sufixo.as_str())
        .unwrap_or(nome)
        .chars()
        .take(haste_max)
        .collect();
    format!("{}{}", haste.trim_end_matches(['.', ' ']), sufixo)
}

fn push_unico(v: &mut Vec<Alerta>, a: Alerta) {
    if !v.contains(&a) {
        v.push(a);
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn tira_bidi_e_marca() {
        let n = componente_seguro("foto\u{202E}gpj.exe");
        assert_eq!(n.nome, "fotogpj.exe");
        assert!(n.alertas.contains(&Alerta::CaracteresOcultos));
    }

    #[test]
    fn tags_unicode_somem_do_titulo() {
        // "ignore" escrito com tags invisíveis no meio do título.
        let titulo = "Filme\u{E0069}\u{E0067}\u{E006E} 1080p";
        let l = limpar_texto(titulo, 200);
        assert_eq!(l.texto, "Filme 1080p");
        assert!(l.tinha_ocultos);
    }

    #[test]
    fn reservado_e_fim_com_ponto() {
        let n = componente_seguro("con.txt");
        assert_eq!(n.nome, "_con.txt");
        let n = componente_seguro("arquivo.txt. . ");
        assert_eq!(n.nome, "arquivo.txt");
        assert!(n.alertas.contains(&Alerta::PontoOuEspacoNoFim));
    }

    #[test]
    fn dois_pontos_vira_sublinhado() {
        let n = componente_seguro("a.txt:evil.exe");
        assert_eq!(n.nome, "a.txt_evil.exe");
        assert!(n.alertas.contains(&Alerta::SeparadorOuDoisPontos));
    }

    #[test]
    fn extensao_dupla_e_espacos() {
        let n = componente_seguro("contrato.pdf.exe");
        assert!(n.alertas.contains(&Alerta::ExtensaoDupla));
        let n = componente_seguro("foto.jpg                .scr");
        assert!(n.alertas.contains(&Alerta::EspacosParaEsconder));
        let n = componente_seguro("serie.s01e01.mkv");
        assert!(!n.alertas.contains(&Alerta::ExtensaoDupla));
    }

    #[test]
    fn extensao_cirilica() {
        // "е" cirílico no lugar do "e" latino.
        let n = componente_seguro("setup.\u{0435}xe");
        assert!(n.alertas.contains(&Alerta::ExtensaoNaoAscii));
    }

    #[test]
    fn caminho_sem_subir_pasta() {
        let (p, _) = caminho_seguro("../../etc/passwd");
        assert_eq!(p, vec!["etc", "passwd"]);
        let (p, _) = caminho_seguro("Pasta\\..\\x.mkv");
        assert_eq!(p, vec!["Pasta", "x.mkv"]);
    }

    #[test]
    fn encurta_mantendo_extensao() {
        let longo = format!("{}.mkv", "a".repeat(300));
        let n = componente_seguro(&longo);
        assert!(n.nome.ends_with(".mkv"));
        assert!(n.nome.chars().count() <= MAX_COMPONENTE);
    }
}
