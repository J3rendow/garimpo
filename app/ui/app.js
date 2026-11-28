// Tela do garimpo. Regra: texto que vem do servidor (títulos, nomes de
// arquivo, motivos) só entra na página como texto, nunca como HTML.
'use strict';

const { invoke, Channel } = window.__TAURI__.core;
const tela = document.getElementById('tela');
const camada = document.getElementById('camada');
const abas = document.getElementById('abas');
const selo = document.getElementById('selo');

// ---------------------------------------------------------------- utilidades

function el(tag, props, ...filhos) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'value') e.value = v;
    else if (k === 'checked') e.checked = !!v;
    else if (k === 'style') e.style.cssText = v;
    else e.setAttribute(k, v === true ? '' : String(v));
  }
  for (const f of filhos.flat(Infinity)) {
    if (f == null || f === false) continue;
    e.append(f instanceof Node ? f : document.createTextNode(String(f)));
  }
  return e;
}

function trocar(alvo, ...filhos) { alvo.replaceChildren(...filhos.flat(Infinity).filter(Boolean)); }

function bytes(n) {
  if (n == null || n < 0) return '?';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(n >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
const velocidade = (n) => (n > 0 ? `${bytes(n)}/s` : '');
function duracao(s) {
  if (s == null || s < 0) return '';
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)}h${String(Math.round((s % 3600) / 60)).padStart(2, '0')}`;
  return `${Math.round(s / 86400)} d`;
}
function quando(ts) {
  if (!ts) return '';
  const d = Math.max(0, Date.now() / 1000 - ts);
  if (d < 3600) return 'agora há pouco';
  if (d < 86400) return `há ${Math.floor(d / 3600)} h`;
  if (d < 86400 * 30) return `há ${Math.floor(d / 86400)} d`;
  if (d < 86400 * 365) { const m = Math.floor(d / (86400 * 30)); return m === 1 ? 'há 1 mês' : `há ${m} meses`; }
  const a = Math.floor(d / (86400 * 365));
  return a === 1 ? 'há 1 ano' : `há ${a} anos`;
}
const dataCurta = (ts) => new Date(ts * 1000).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

let toastTimer;
function aviso(texto) {
  document.querySelector('.toast')?.remove();
  const t = el('div', { class: 'toast' }, texto);
  document.body.append(t);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), 4500);
}

function confirmar(titulo, texto, rotuloSim = 'Confirmar', perigo = false) {
  return new Promise((ok) => {
    const fundo = el('div', { class: 'modal-fundo' });
    const fechar = (v) => { fundo.remove(); ok(v); };
    fundo.append(el('div', { class: 'modal' },
      el('h2', {}, titulo),
      el('div', { class: 'pequeno', style: 'font-size:14px' }, texto),
      el('button', { class: perigo ? 'botao perigo' : 'botao', onclick: () => fechar(true) }, rotuloSim),
      el('button', { class: 'botao secundario', onclick: () => fechar(false) }, 'Cancelar')));
    fundo.addEventListener('click', (e) => { if (e.target === fundo) fechar(false); });
    document.body.append(fundo);
  });
}

class ErroApi extends Error {
  constructor(status, msg) { super(msg); this.status = status; }
}

async function aoPerderAcesso() {
  await invoke('esquecer');
  telaPareamento('O acesso deste aparelho foi revogado no PC. Pareie de novo.');
}

async function api(metodo, rota, corpo) {
  let r;
  try {
    r = await invoke('chamar', { metodo, rota, corpo: corpo ?? null });
  } catch (e) {
    throw new ErroApi(0, String(e));
  }
  if (r.status === 401) {
    const motivo = r.dados?.erro || '';
    if (/revogado|não pareado/.test(motivo)) await aoPerderAcesso();
    throw new ErroApi(401, motivo || 'não autorizado');
  }
  if (r.status >= 400) throw new ErroApi(r.status, r.dados?.erro || `erro ${r.status}`);
  return r.dados;
}

const NIVEL = {
  livre: ['etq-livre', 'vai para a pasta'],
  revisao: ['etq-revisao', 'fica presa'],
  bloqueado: ['etq-bloqueado', 'bloqueado'],
};
const VEREDITO = {
  liberado: ['etq-livre', 'liberado'],
  revisao: ['etq-revisao', 'preso: revisão'],
  bloqueado: ['etq-bloqueado', 'preso: bloqueado'],
  infectado: ['etq-infectado', 'infectado'],
};
const etiqueta = ([classe, texto]) => el('span', { class: `etq ${classe}` }, texto);

// ---------------------------------------------------------------- selo de estado

let ultimaProcura = 0, aprendeu = false;
async function atualizarSelo() {
  try {
    const e = await api('GET', '/v1/estado');
    // Em casa, o app aprende o nome do PC no Tailscale para usar quando sair do Wi-Fi.
    if (!aprendeu && Array.isArray(e.enderecos)) {
      aprendeu = true;
      if (e.enderecos.length) invoke('lembrar_enderecos', { lista: e.enderecos }).catch(() => {});
    }
    if (!e.guarda.liberado) {
      selo.className = 'selo selo-alerta';
      selo.textContent = `travado: ${e.guarda.motivo}`;
    } else if (e.guarda.sem_vpn) {
      selo.className = 'selo selo-erro';
      selo.textContent = 'SEM VPN · seu IP aparece';
    } else if (!e.torrent) {
      selo.className = 'selo selo-erro';
      selo.textContent = 'VPN fora do ar';
    } else {
      const pais = e.vpn?.saida?.pais;
      selo.className = 'selo selo-ok';
      selo.textContent = `protegido${pais ? ` · ${pais}` : ''}`;
    }
    return e;
  } catch (err) {
    if (err.status !== 401) {
      selo.className = 'selo selo-erro'; selo.textContent = 'sem conexão com o PC · toque aqui';
      // Saiu de casa ou o roteador deu outro IP ao PC: tenta o Tailscale e depois
      // procura no Wi-Fi (no máximo 1 vez a cada 30 s).
      if (err.status === 0 && Date.now() - ultimaProcura > 30000) {
        ultimaProcura = Date.now();
        selo.textContent = 'procurando o PC...';
        try {
          if (await invoke('reconectar')) return atualizarSelo();
        } catch (e) { /* segue sem conexão */ }
        selo.textContent = 'sem conexão com o PC · toque aqui';
      }
    }
    return null;
  }
}

// Toque no selo: mostra e troca o endereço do PC (fora de casa, o nome no Tailscale).
async function abrirEndereco() {
  const cfg = await invoke('configuracao');
  if (!cfg || !camada.hidden) return;
  camada.hidden = false;
  window.scrollTo(0, 0);
  const fechar = () => { camada.hidden = true; trocar(camada); atualizarSelo(); };
  const campo = el('input', { class: 'cheio', value: '', placeholder: 'nome-do-pc.xxxx.ts.net:8797', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' });
  const msg = el('div', { class: 'pequeno', style: 'margin:6px 2px 0' });
  const usar = async (end) => {
    msg.className = 'pequeno'; msg.textContent = 'Testando...';
    try { await invoke('trocar_endereco', { endereco: end }); msg.className = 'pequeno sobe'; msg.textContent = 'Pronto, usando este endereço.'; setTimeout(fechar, 800); }
    catch (e) { msg.className = 'aviso aviso-revisao'; msg.textContent = String(e); }
  };
  const reservas = (cfg.reservas || []).map(r => el('button', { class: 'botao secundario', style: 'margin-top:6px', onclick: () => usar(r) }, `Usar ${r.replace(/^https?:\/\//, '')}`));
  trocar(camada,
    el('div', { class: 'cabeca-camada' }, el('button', { class: 'voltar', onclick: fechar }, '‹ Voltar')),
    el('h2', { style: 'margin:4px 0 8px' }, 'Endereço do PC'),
    el('div', { class: 'pequeno' }, `Agora: ${cfg.endereco.replace(/^https?:\/\//, '')}`),
    el('div', { class: 'pequeno', style: 'margin:8px 0' }, 'Fora de casa, ligue o Tailscale no celular e use o nome do PC no Tailscale. Em casa o app acha o PC sozinho.'),
    ...reservas,
    el('div', { style: 'margin-top:12px' }, campo),
    el('button', { class: 'botao', style: 'margin-top:8px', onclick: () => campo.value.trim() && usar(campo.value.trim()) }, 'Testar e usar'),
    el('button', { class: 'botao secundario', style: 'margin-top:8px', onclick: async () => {
      msg.className = 'pequeno'; msg.textContent = 'Procurando...';
      try { const r = await invoke('reconectar'); if (r) { msg.className = 'pequeno sobe'; msg.textContent = `Achei: ${r.replace(/^https?:\/\//, '')}`; setTimeout(fechar, 800); } else { msg.className = 'aviso aviso-revisao'; msg.textContent = 'Não achei o PC. Fora de casa, confira se o Tailscale está ligado.'; } }
      catch (e) { msg.className = 'aviso aviso-revisao'; msg.textContent = String(e); }
    } }, 'Procurar de novo'),
    msg);
}
selo.addEventListener('click', () => { if (!abas.hidden) abrirEndereco(); });

// ---------------------------------------------------------------- pareamento

function telaPareamento(msg) {
  abas.hidden = true;
  camada.hidden = true;
  selo.className = 'selo selo-neutro';
  selo.textContent = 'não pareado';
  // Em casa o app acha o PC sozinho no Wi-Fi. Fora de casa, digite o nome do PC no Tailscale.
  let mexeu = false, tentouLivre = false;
  const endereco = el('input', { class: 'cheio', value: '', placeholder: 'achado sozinho no Wi-Fi (ou nome-do-pc.ts.net:8797)', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' });
  endereco.addEventListener('input', () => { mexeu = true; });
  const codigo = el('input', { class: 'cheio', inputmode: 'numeric', maxlength: '6', placeholder: '000000', autocomplete: 'one-time-code', style: 'font-size:24px;letter-spacing:6px;text-align:center' });
  const erro = el('div', { class: 'aviso aviso-bloqueado', hidden: true });
  const botao = el('button', { class: 'botao' }, 'Parear');
  // Diz na hora se o celular alcança o PC, antes de a pessoa digitar o código.
  const alcance = el('div', { class: 'pequeno', style: 'margin:6px 2px 0' }, 'Procurando o PC...');
  let sondando = true;
  let sondaTimer;
  const sondar = async () => {
    if (!sondando) return;
    let lista = mexeu || endereco.value ? [endereco.value] : [];
    if (!mexeu) {
      alcance.className = 'pequeno'; alcance.textContent = 'Procurando o PC no Wi-Fi...';
      try { lista = [...(await invoke('descobrir')), ...lista]; } catch (e) { /* sem Wi-Fi */ }
    }
    let achou = false, outro = false;
    for (const end of lista) {
      try {
        if (await invoke('sondar', { endereco: end })) { achou = true; endereco.value = end; break; }
        outro = true;
      } catch (e) { /* tenta o próximo */ }
    }
    if (achou && !tentouLivre) {
      // Se o PC aceitar entrada sem código, o app entra sozinho e a tela some.
      tentouLivre = true;
      alcance.className = 'pequeno'; alcance.textContent = 'PC encontrado. Entrando...';
      try {
        await invoke('parear', { endereco: endereco.value, codigo: '' });
        sondando = false;
        aviso('Pronto. Este celular já pode usar o garimpo.');
        iniciar();
        return;
      } catch (e) { /* o PC pede código: segue a tela normal */ }
    }
    if (achou) {
      alcance.className = 'pequeno sobe';
      alcance.textContent = endereco.value.includes('.ts.net') ? 'PC encontrado pelo Tailscale. Pode digitar o código.' : 'PC encontrado no Wi-Fi de casa. Pode digitar o código.';
    } else {
      alcance.className = 'aviso aviso-revisao';
      alcance.textContent = outro ? 'O endereço respondeu, mas não é o garimpo.' : 'Não alcancei o PC. Em casa, confira se o celular está no mesmo Wi-Fi; fora, ligue o Tailscale.';
    }
    if (sondando) sondaTimer = setTimeout(sondar, achou ? 6000 : 8000);
  };
  endereco.addEventListener('change', () => { clearTimeout(sondaTimer); sondar(); });
  if (pararAba) pararAba();
  pararAba = () => { sondando = false; clearTimeout(sondaTimer); };
  sondar();
  botao.addEventListener('click', async () => {
    botao.disabled = true; erro.hidden = true;
    botao.textContent = 'Criando a chave do aparelho...';
    try {
      const r = await invoke('parear', { endereco: endereco.value, codigo: codigo.value });
      aviso(r.tipo === 'software' ? 'Pareado. Este aparelho não tem cofre de chaves: a chave ficou no armazenamento do app.' : `Pareado. A chave ficou no ${r.tipo === 'strongbox' ? 'chip StrongBox' : 'cofre de hardware'} do celular.`);
      iniciar();
    } catch (e) {
      erro.textContent = String(e); erro.hidden = false;
    } finally { botao.disabled = false; botao.textContent = 'Parear'; }
  });
  trocar(tela,
    el('h2', {}, 'Parear com o PC'),
    msg ? el('div', { class: 'aviso aviso-revisao' }, msg) : null,
    el('ol', { class: 'passos' },
      el('li', {}, 'Em casa, basta o Wi-Fi. Fora de casa, ligue o Tailscale.'),
      el('li', {}, 'No PC, rode: garimpo.ps1 parear celular'),
      el('li', {}, 'Digite abaixo o código de 6 dígitos que aparecer.')),
    el('label', { class: 'rotulo' }, 'Código de 6 dígitos'), codigo,
    erro, botao,
    el('label', { class: 'rotulo' }, 'Endereço do PC'), endereco, alcance,
    el('p', { class: 'pequeno', style: 'margin-top:16px' }, 'É uma vez só. O app cria uma chave no cofre de hardware do celular e o PC passa a aceitar só este aparelho. A chave não sai do celular, e não existe senha que possa vazar.'));
}

// ---------------------------------------------------------------- abas

let abaAtual = 'buscar';
let pararAba = null;

function irPara(aba) {
  abaAtual = aba;
  for (const b of abas.querySelectorAll('button')) b.classList.toggle('ativa', b.dataset.aba === aba);
  if (pararAba) { pararAba(); pararAba = null; }
  ({ buscar: telaBusca, downloads: telaDownloads, estado: telaEstado })[aba]();
}
abas.addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) irPara(b.dataset.aba); });

// ---------------------------------------------------------------- busca: estado

const CATEGORIAS = [['todos', 'Tudo'], ['filmes', 'Filmes'], ['series', 'Séries'], ['anime', 'Anime'], ['musica', 'Música'], ['livros', 'Livros'], ['software', 'Software'], ['jogos', 'Jogos'], ['outros', 'Outros']];
const PERIODOS = [['qualquer', 'Qualquer data', 0], ['1', '24 h', 1], ['7', '7 dias', 7], ['30', '30 dias', 30], ['365', '1 ano', 365]];
const ORDENS = [['melhor', 'Melhor'], ['seeders', 'Mais seeders'], ['recentes', 'Mais recentes'], ['maior', 'Maior'], ['menor', 'Menor']];
// Nome que a API dá à fonte de id 0: o que já foi visto em buscas passadas.
const NOME_INDICE = 'Índice local';

function filtrosVazios() {
  return { periodo: 'qualquer', minSeeders: 0, tamMaxGb: '', resolucoes: new Set(), fontesVideo: new Set(), codecs: new Set(), idiomas: new Set(), hdr: false, semCam: false, soComPeers: false, foraIndexadores: new Set() };
}

const busca = {
  q: '', categoria: 'todos', modo: 'busca',
  itens: new Map(), fontes: new Map(), consulta: null, avisos: [],
  fase: 'parado', erro: null, inicio: 0,
  filtros: filtrosVazios(), ordem: 'melhor', agrupar: true,
  abertos: new Set(), mostrar: 40, rolagem: 0,
};
let buscaSeq = 0;
let ui = null; // nós da tela de busca enquanto ela está aberta

const HIST = 'garimpo.historico';
function historico() { try { return JSON.parse(localStorage.getItem(HIST) || '[]'); } catch { return []; } }
function lembrar(q, categoria) {
  const h = historico().filter((x) => !(x.q === q && x.categoria === categoria));
  h.unshift({ q, categoria, em: Date.now() });
  localStorage.setItem(HIST, JSON.stringify(h.slice(0, 20)));
}

function seedersAgora(it) {
  if (it.saude?.seeders != null) return it.saude.seeders;
  return null;
}
function seedersMelhor(it) {
  const a = seedersAgora(it);
  return a != null ? a : (it.seeders ?? 0);
}

function passa(it, f, ignorar) {
  const l = it.lancamento || {};
  if (f.periodo !== 'qualquer') {
    const dias = Number(f.periodo);
    if (!it.publicado || it.publicado < Date.now() / 1000 - dias * 86400) return false;
  }
  if (seedersMelhor(it) < f.minSeeders) return false;
  if (f.tamMaxGb && it.tamanho > Number(f.tamMaxGb) * 1024 ** 3) return false;
  if (f.semCam && l.cam) return false;
  if (f.soComPeers && it.saude && (it.saude.seeders ?? 0) === 0 && (it.saude.peers_dht ?? 0) === 0) return false;
  if (f.foraIndexadores.size) {
    // O chip "Índice local" esconde o que nenhuma fonte devolveu nesta busca.
    if (it.do_indice && f.foraIndexadores.has(NOME_INDICE)) return false;
    if (it.fontes.length && it.fontes.every((x) => f.foraIndexadores.has(x))) return false;
  }
  if (ignorar !== 'res' && f.resolucoes.size && !f.resolucoes.has(l.resolucao || 'outra')) return false;
  if (ignorar !== 'fonte' && f.fontesVideo.size && !f.fontesVideo.has(l.fonte || 'outra')) return false;
  if (ignorar !== 'codec' && f.codecs.size && !f.codecs.has(l.codec || 'outro')) return false;
  if (ignorar !== 'idioma' && f.idiomas.size && !(l.idiomas || []).some((i) => f.idiomas.has(i))) return false;
  if (f.hdr && !(l.hdr || []).length) return false;
  return true;
}

function ordenar(lista) {
  const o = busca.ordem;
  const chave = {
    melhor: (a, b) => b.pontuacao - a.pontuacao,
    seeders: (a, b) => seedersMelhor(b) - seedersMelhor(a),
    recentes: (a, b) => (b.publicado || 0) - (a.publicado || 0),
    maior: (a, b) => b.tamanho - a.tamanho,
    menor: (a, b) => a.tamanho - b.tamanho,
  }[o];
  return lista.sort(chave);
}

// Ordem fixa onde ela tem sentido, para os chips não pularem enquanto os resultados chegam.
const ORDEM_FIXA = { res: ['4320p', '2160p', '1440p', '1080p', '720p', '576p', '480p', '360p', 'outra'] };

function facetas(lista, campo, extrair, ignorar) {
  const conta = new Map();
  for (const it of lista) {
    if (!passa(it, busca.filtros, ignorar)) continue;
    for (const v of extrair(it)) conta.set(v, (conta.get(v) || 0) + 1);
  }
  const fixa = ORDEM_FIXA[campo];
  const pos = (v) => { const i = fixa ? fixa.indexOf(v) : -1; return i < 0 ? 99 : i; };
  return [...conta.entries()].sort((a, b) => (fixa ? pos(a[0]) - pos(b[0]) : 0) || b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
}

// ---------------------------------------------------------------- busca: tela

function telaBusca() {
  const entrada = el('input', { type: 'search', placeholder: 'Buscar, ou colar magnet', value: busca.q, enterkeyhint: 'search', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' });
  const sugestoes = el('div');
  const detectados = el('div', { class: 'chips' });
  const status = el('div', { class: 'fontes-barra' });
  const facetasBox = el('div');
  const lista = el('div');
  const arquivo = el('input', { type: 'file', accept: '.torrent,application/x-bittorrent', hidden: true });
  arquivo.addEventListener('change', () => { if (arquivo.files[0]) enviarArquivoTorrent(arquivo.files[0]); arquivo.value = ''; });

  const chips = el('div', { class: 'chips' }, CATEGORIAS.map(([id, nome]) =>
    el('button', { class: `chip${busca.categoria === id ? ' ativo' : ''}`, onclick: () => { busca.categoria = id; telaBusca(); if (busca.q || busca.modo === 'novidades') iniciarBusca(); } }, nome)));

  const linhaAcoes = el('div', { class: 'linha-acoes' },
    el('button', { class: `chip${busca.modo === 'novidades' ? ' ativo' : ''}`, onclick: () => { busca.modo = 'novidades'; busca.q = ''; busca.ordem = 'recentes'; telaBusca(); iniciarBusca(); } }, 'Novidades'),
    el('button', { class: 'chip', onclick: () => abrirFiltros() }, 'Filtros', contagemFiltros() ? ` (${contagemFiltros()})` : ''),
    el('select', { class: 'chip seletor', onchange: (e) => { busca.ordem = e.target.value; desenharResultados(); } },
      ORDENS.map(([v, t]) => el('option', { value: v, selected: busca.ordem === v }, t))),
    el('button', { class: `chip${busca.agrupar ? ' ativo' : ''}`, onclick: (e) => { busca.agrupar = !busca.agrupar; e.currentTarget.classList.toggle('ativo', busca.agrupar); desenharResultados(); } }, 'Agrupar'),
    el('button', { class: 'chip', onclick: () => arquivo.click() }, '.torrent'));

  let atraso;
  const mostrarSugestoes = () => {
    const txt = entrada.value.trim();
    const colado = magnetOuHash(txt);
    if (colado) {
      trocar(sugestoes, el('div', { class: 'cartao clicavel', role: 'button', onclick: () => abrirPrevia({ magnet: colado.magnet, titulo: colado.titulo }) },
        el('div', { class: 'titulo' }, 'Abrir este link'), el('div', { class: 'meta' }, colado.titulo)));
      return;
    }
    if (txt || document.activeElement !== entrada) { trocar(sugestoes); return; }
    const h = historico();
    trocar(sugestoes, h.length ? el('div', { class: 'historico' },
      h.slice(0, 8).map((x) => el('button', { class: 'chip', onclick: () => { entrada.value = x.q; busca.q = x.q; busca.categoria = x.categoria || 'todos'; busca.modo = 'busca'; telaBusca(); iniciarBusca(); } }, x.q)),
      el('button', { class: 'chip fraco', onclick: () => { localStorage.removeItem(HIST); trocar(sugestoes); } }, 'limpar histórico')) : null);
  };
  entrada.addEventListener('focus', mostrarSugestoes);
  entrada.addEventListener('blur', () => setTimeout(mostrarSugestoes, 150));
  entrada.addEventListener('input', () => {
    mostrarSugestoes();
    clearTimeout(atraso);
    const txt = entrada.value.trim();
    if (magnetOuHash(txt)) return;
    atraso = setTimeout(() => { if (txt.length >= 3 && txt !== busca.q) { busca.q = txt; busca.modo = 'busca'; iniciarBusca(); } }, 700);
  });
  entrada.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    clearTimeout(atraso);
    const txt = entrada.value.trim();
    const colado = magnetOuHash(txt);
    if (colado) { abrirPrevia({ magnet: colado.magnet, titulo: colado.titulo }); return; }
    if (txt.length >= 2) { busca.q = txt; busca.modo = 'busca'; iniciarBusca(); entrada.blur(); }
  });

  trocar(tela, el('div', { class: 'campo' }, entrada), sugestoes, chips, linhaAcoes, detectados, status, facetasBox, lista, arquivo);
  ui = { entrada, detectados, status, facetasBox, lista };
  desenharTudo();
  if (busca.itens.size) window.scrollTo(0, busca.rolagem);
  const salvarRolagem = () => { busca.rolagem = window.scrollY; };
  window.addEventListener('scroll', salvarRolagem, { passive: true });
  pararAba = () => { window.removeEventListener('scroll', salvarRolagem); ui = null; };
}

function magnetOuHash(t) {
  if (/^magnet:\?/i.test(t)) {
    const dn = (() => { try { return new URLSearchParams(t.slice(8)).get('dn'); } catch { return null; } })();
    return { magnet: t, titulo: dn || 'link magnet' };
  }
  if (/^[0-9a-f]{40}$/i.test(t) || /^[a-z2-7]{32}$/i.test(t)) return { magnet: `magnet:?xt=urn:btih:${t}`, titulo: `infohash ${t.slice(0, 12)}…` };
  return null;
}

function contagemFiltros() {
  const f = busca.filtros;
  return (f.periodo !== 'qualquer') + (f.minSeeders > 0) + !!f.tamMaxGb + f.resolucoes.size + f.fontesVideo.size + f.codecs.size + f.idiomas.size + f.hdr + f.semCam + f.soComPeers + f.foraIndexadores.size;
}

function iniciarBusca() {
  const seq = ++buscaSeq;
  Object.assign(busca, { itens: new Map(), fontes: new Map(), consulta: null, avisos: [], fase: 'buscando', erro: null, inicio: Date.now(), duracao: null, abertos: new Set(), mostrar: 40, rolagem: 0 });
  // Busca nova começa sem filtro: nada some sem você pedir nesta busca.
  busca.filtros = filtrosVazios();
  if (busca.modo === 'busca') lembrar(busca.q, busca.categoria);
  desenharTudo();
  const p = new URLSearchParams({ q: busca.q, categoria: busca.categoria });
  if (busca.modo === 'novidades') p.set('modo', 'novidades');
  const canal = new Channel();
  canal.onmessage = (ev) => { if (seq === buscaSeq) tratarEvento(ev); };
  invoke('buscar_ao_vivo', { rota: `/v1/busca/ao-vivo?${p}`, canal })
    .then(() => { if (seq === buscaSeq && busca.fase !== 'pronto') { busca.fase = 'pronto'; agendarDesenho(); } })
    .catch((e) => { if (seq === buscaSeq) { busca.erro = String(e); busca.fase = 'pronto'; agendarDesenho(); ultimaProcura = 0; atualizarSelo(); } });
}

function tratarEvento(ev) {
  switch (ev.tipo) {
    case 'inicio': {
      busca.consulta = ev.consulta;
      for (const f of ev.fontes || []) busca.fontes.set(f.id, { nome: f.nome, estado: 'buscando' });
      // O que a busca entendeu vira filtro ligado (dá para desligar no chip).
      const c = ev.consulta || {};
      if (c.resolucao) busca.filtros.resolucoes.add(c.resolucao);
      for (const i of c.idiomas || []) busca.filtros.idiomas.add(i);
      if (c.codec) busca.filtros.codecs.add(c.codec);
      if (c.fonte) busca.filtros.fontesVideo.add(c.fonte);
      if (c.hdr) busca.filtros.hdr = true;
      break;
    }
    case 'aviso': if (ev.texto && !busca.avisos.includes(ev.texto)) busca.avisos.push(ev.texto); break;
    case 'fonte': busca.fontes.set(ev.id, { nome: ev.nome, estado: ev.estado, itens: ev.itens, ms: ev.ms, erro: ev.erro }); break;
    case 'itens': for (const it of ev.itens) { const antigo = busca.itens.get(it.id); if (antigo?.saude && !it.saude) it.saude = antigo.saude; busca.itens.set(it.id, it); } break;
    case 'buscas_fim': busca.fase = 'conferindo'; break;
    case 'saude':
      for (const [id, v] of Object.entries(ev.saude || {})) {
        const it = busca.itens.get(id);
        if (it) { it.saude = v.saude; it.pontuacao = v.pontuacao; }
      }
      break;
    case 'fim': busca.fase = 'pronto'; busca.duracao = Date.now() - busca.inicio; break;
    case 'erro': busca.erro = ev.erro; busca.fase = 'pronto'; busca.duracao = Date.now() - busca.inicio; break;
    default: break;
  }
  agendarDesenho();
}

let desenhoPendente = false;
let ultimoDesenho = 0;
function agendarDesenho() {
  if (desenhoPendente) return;
  desenhoPendente = true;
  const espera = Math.max(0, 180 - (Date.now() - ultimoDesenho));
  setTimeout(() => requestAnimationFrame(() => { desenhoPendente = false; ultimoDesenho = Date.now(); desenharTudo(); }), espera);
}

function desenharTudo() {
  if (!ui) return;
  desenharDetectados();
  desenharStatus();
  desenharResultados();
}

function desenharDetectados() {
  const f = busca.filtros;
  const ch = [];
  const tirar = (rotulo, fn) => ch.push(el('button', { class: 'chip ativo', onclick: () => { fn(); desenharTudo(); } }, rotulo, ' ✕'));
  for (const r of f.resolucoes) tirar(r, () => f.resolucoes.delete(r));
  for (const i of f.idiomas) tirar(i, () => f.idiomas.delete(i));
  for (const c of f.codecs) tirar(c, () => f.codecs.delete(c));
  for (const x of f.fontesVideo) tirar(x, () => f.fontesVideo.delete(x));
  if (f.hdr) tirar('HDR', () => { f.hdr = false; });
  if (f.periodo !== 'qualquer') tirar(PERIODOS.find((p) => p[0] === f.periodo)[1], () => { f.periodo = 'qualquer'; });
  if (f.minSeeders) tirar(`${f.minSeeders}+ seeders`, () => { f.minSeeders = 0; });
  if (f.tamMaxGb) tirar(`até ${f.tamMaxGb} GB`, () => { f.tamMaxGb = ''; });
  if (f.soComPeers) tirar('com peers agora', () => { f.soComPeers = false; });
  trocar(ui.detectados, ch);
  ui.detectados.hidden = ch.length === 0;
}

function desenharStatus() {
  if (busca.fase === 'parado') { trocar(ui.status); return; }
  const fontes = [...busca.fontes.values()];
  const prontas = fontes.filter((f) => f.estado !== 'buscando').length;
  const fase = {
    buscando: `buscando em ${fontes.length || '...'} fontes · ${prontas} responderam`,
    conferindo: 'conferindo peers agora, pela VPN...',
    pronto: `${busca.itens.size} resultado(s) · ${((busca.duracao ?? (Date.now() - busca.inicio)) / 1000).toFixed(1)} s`,
  }[busca.fase] || '';
  trocar(ui.status,
    el('div', { class: 'pequeno', style: 'margin-bottom:6px' }, busca.modo === 'novidades' ? 'Novidades · ' : '', fase),
    busca.fase !== 'pronto' ? el('div', { class: 'barra' }, el('i', { style: `width:${fontes.length ? Math.round((prontas / fontes.length) * 100) : 5}%` })) : null,
    el('div', { class: 'chips fontes' }, fontes.map((f) => {
      const cls = { buscando: 'fonte-esperando', ok: 'fonte-ok', erro: 'fonte-erro', tempo: 'fonte-erro', cache: 'fonte-ok' }[f.estado] || '';
      const fora = busca.filtros.foraIndexadores.has(f.nome);
      return el('button', {
        class: `chip ${cls}${fora ? ' riscado' : ''}`,
        onclick: () => {
          if (f.erro) aviso(`${f.nome}: ${f.erro}`);
          else { fora ? busca.filtros.foraIndexadores.delete(f.nome) : busca.filtros.foraIndexadores.add(f.nome); desenharTudo(); }
        },
      }, f.nome, f.estado === 'buscando' ? ' …' : f.itens != null ? ` ${f.itens}` : '', f.estado === 'erro' || f.estado === 'tempo' ? ' !' : '');
    }), el('button', { class: 'chip fraco', onclick: () => abrirFontes() }, 'fontes...')),
    busca.avisos.map((a) => el('div', { class: 'aviso aviso-revisao' }, a)),
    busca.erro ? el('div', { class: 'aviso aviso-bloqueado' }, busca.erro) : null);
}

function badgesLancamento(l) {
  const b = [];
  if (l.resolucao) b.push(el('span', { class: 'etq etq-res' }, l.resolucao));
  for (const h of l.hdr || []) b.push(el('span', { class: 'etq etq-hdr' }, h));
  if (l.codec) b.push(el('span', { class: 'etq etq-info' }, l.codec));
  if (l.fonte) b.push(el('span', { class: 'etq etq-info' }, l.fonte));
  for (const i of l.idiomas || []) b.push(el('span', { class: 'etq etq-idioma' }, i));
  if ((l.audio || []).length) b.push(el('span', { class: 'etq etq-info' }, l.audio.slice(0, 2).join(' ')));
  if (l.cam) b.push(el('span', { class: 'etq etq-revisao' }, 'gravação de cinema'));
  return b;
}

function rotuloObra(l) {
  const ep = l.temporada != null ? ` S${String(l.temporada).padStart(2, '0')}${l.episodio != null ? `E${String(l.episodio).padStart(2, '0')}` : ''}` : l.episodio != null ? ` ep. ${l.episodio}` : '';
  return `${l.obra || '?'}${l.ano ? ` (${l.ano})` : ''}${ep}${l.temporada_completa ? ' · completa' : ''}`;
}

function peersTexto(it) {
  const agora = seedersAgora(it);
  if (agora != null) {
    return el('span', { class: agora > 0 ? 'sobe' : 'erro' }, `${agora} seeders agora`, it.saude.leechers ? ` · ${it.saude.leechers} baixando` : '');
  }
  if (it.saude?.peers_dht != null) return el('span', { class: it.saude.peers_dht > 0 ? 'sobe' : 'erro' }, `${it.saude.peers_dht} peers no DHT agora`);
  const conferindo = busca.fase === 'conferindo' && /^[0-9a-f]{40}$/.test(it.id);
  // No que veio só do índice, o número é o de quando alguma fonte devolveu o torrent.
  const origem = it.do_indice ? 'quando foi visto' : '(indexador)';
  return el('span', { class: 'desce' }, `${it.seeders ?? '?'} seeders ${origem}`, conferindo ? ' · conferindo…' : '');
}

function cartaoResultado(it, extra) {
  const l = it.lancamento || {};
  // Suspeito não some: ganha uma borda vermelha fina e uma linha pequena com o motivo.
  const suspeito = it.alertas.length > 0;
  return el('div', { class: `cartao clicavel${suspeito ? ' suspeito' : ''}`, role: 'button', onclick: () => abrirPrevia({ id: it.id, titulo: it.titulo, item: it }) },
    el('div', { class: 'titulo' }, rotuloObra(l)),
    el('div', { class: 'subtitulo' }, it.titulo),
    el('div', { class: 'etiquetas' }, badgesLancamento(l)),
    el('div', { class: 'meta' },
      el('span', {}, bytes(it.tamanho)),
      peersTexto(it),
      it.publicado ? el('span', {}, quando(it.publicado)) : null,
      it.do_indice
        ? el('span', { class: 'do-indice' }, `do índice · visto ${quando(it.visto_em) || 'antes'}`)
        : el('span', {}, it.fontes.length > 1 ? `${it.fontes.length} fontes` : it.fontes[0])),
    suspeito ? el('div', { class: 'risco' }, `pode ser golpe · ${it.alertas.join(' · ')}`) : null,
    extra || null);
}

function desenharResultados() {
  if (!ui) return;
  const todos = [...busca.itens.values()];
  desenharFacetas(todos);
  const visiveis = ordenar(todos.filter((it) => passa(it, busca.filtros)));
  const frag = document.createDocumentFragment();

  if (busca.fase === 'parado') {
    frag.append(el('div', { class: 'vazio' }, 'Busque por nome, ano, temporada e qualidade: "duna 2024 4k dublado", "the bear s03". A busca consulta todas as fontes em paralelo e confere quantos peers cada torrent tem agora. O que as fontes já devolveram fica no índice local do PC e aparece na hora.'));
  } else if (!visiveis.length) {
    if (busca.fase === 'pronto') {
      frag.append(el('div', { class: 'vazio' }, todos.length ? `Nenhum dos ${todos.length} resultados passa nos filtros.` : 'Nada encontrado.'));
      if (todos.length) frag.append(el('button', { class: 'botao secundario', onclick: () => { busca.filtros = filtrosVazios(); telaBusca(); } }, `Tirar os filtros e ver os ${todos.length}`));
    }
    else for (let i = 0; i < 4; i++) frag.append(el('div', { class: 'cartao esqueleto' }, el('div'), el('div'), el('div')));
  } else {
    let blocos;
    if (busca.agrupar) {
      const grupos = new Map();
      for (const it of visiveis) {
        const k = it.lancamento?.chave || it.id;
        if (!grupos.has(k)) grupos.set(k, []);
        grupos.get(k).push(it);
      }
      blocos = [...grupos.entries()];
    } else {
      blocos = visiveis.map((it) => [it.id, [it]]);
    }
    for (const [k, itens] of blocos.slice(0, busca.mostrar)) {
      const [melhor, ...outros] = itens;
      if (!outros.length) { frag.append(cartaoResultado(melhor)); continue; }
      const aberto = busca.abertos.has(k);
      frag.append(cartaoResultado(melhor, el('button', {
        class: 'botao secundario fino',
        onclick: (e) => { e.stopPropagation(); aberto ? busca.abertos.delete(k) : busca.abertos.add(k); desenharResultados(); },
      }, aberto ? 'Esconder as outras versões' : `+ ${outros.length} versão(ões)`)));
      if (aberto) frag.append(el('div', { class: 'versoes' }, outros.map((o) => cartaoResultado(o))));
    }
    if (blocos.length > busca.mostrar) {
      const mais = el('button', { class: 'botao secundario', onclick: () => { busca.mostrar += 40; desenharResultados(); } }, `Mostrar mais (${blocos.length - busca.mostrar})`);
      frag.append(mais);
      const obs = new IntersectionObserver((ent) => { if (ent[0].isIntersecting) { obs.disconnect(); busca.mostrar += 40; desenharResultados(); } });
      requestAnimationFrame(() => obs.observe(mais));
    }
  }
  trocar(ui.lista, frag);
}

function desenharFacetas(todos) {
  if (!todos.length) { trocar(ui.facetasBox); return; }
  const f = busca.filtros;
  const grupo = (rotulo, pares, conjunto, chave) => (pares.length < 2 && !conjunto.size) ? null : el('div', { class: 'faceta' },
    el('span', { class: 'pequeno' }, rotulo),
    el('div', { class: 'chips' }, pares.slice(0, 8).map(([v, n]) => el('button', {
      class: `chip${conjunto.has(v) ? ' ativo' : ''}`,
      onclick: () => { conjunto.has(v) ? conjunto.delete(v) : conjunto.add(v); desenharTudo(); },
    }, v, el('span', { class: 'conta' }, ` ${n}`)))));
  trocar(ui.facetasBox,
    grupo('Qualidade', facetas(todos, 'res', (it) => [it.lancamento?.resolucao || 'outra'], 'res'), f.resolucoes),
    grupo('Idioma', facetas(todos, 'idioma', (it) => it.lancamento?.idiomas || [], 'idioma'), f.idiomas),
    grupo('Origem', facetas(todos, 'fonte', (it) => [it.lancamento?.fonte || 'outra'], 'fonte'), f.fontesVideo));
}

function abrirFiltros() {
  const f = busca.filtros;
  const fundo = el('div', { class: 'modal-fundo' });
  const fechar = () => { fundo.remove(); if (ui) { telaBusca(); } };
  const periodo = el('div', { class: 'chips' }, PERIODOS.map(([v, t]) => el('button', { class: `chip${f.periodo === v ? ' ativo' : ''}`, onclick: (e) => { f.periodo = v; for (const b of e.currentTarget.parentNode.children) b.classList.remove('ativo'); e.currentTarget.classList.add('ativo'); } }, t)));
  const minSeed = el('input', { type: 'number', min: '0', value: f.minSeeders, inputmode: 'numeric', class: 'cheio' });
  const tamMax = el('input', { type: 'number', min: '0', value: f.tamMaxGb, placeholder: 'sem limite', inputmode: 'decimal', class: 'cheio' });
  const todos = [...busca.itens.values()];
  const codecs = facetas(todos, 'codec', (it) => [it.lancamento?.codec || 'outro'], 'codec');
  const marca = (rotulo, valor, aoMudar) => el('label', { class: 'marca' }, el('input', { type: 'checkbox', checked: valor, onchange: (e) => aoMudar(e.target.checked) }), rotulo);
  fundo.append(el('div', { class: 'modal' },
    el('h2', {}, 'Filtros'),
    el('h3', {}, 'Publicado'), periodo,
    el('div', { class: 'filtros' },
      el('label', {}, 'Seeders mín.', minSeed),
      el('label', {}, 'Tamanho máx. (GB)', tamMax)),
    codecs.length > 1 ? el('h3', {}, 'Codec') : null,
    codecs.length > 1 ? el('div', { class: 'chips' }, codecs.map(([v, n]) => el('button', { class: `chip${f.codecs.has(v) ? ' ativo' : ''}`, onclick: (e) => { f.codecs.has(v) ? f.codecs.delete(v) : f.codecs.add(v); e.currentTarget.classList.toggle('ativo'); } }, `${v} ${n}`))) : null,
    marca('Só HDR', f.hdr, (v) => { f.hdr = v; }),
    marca('Esconder gravação de cinema (CAM, TS)', f.semCam, (v) => { f.semCam = v; }),
    marca('Só com peers confirmados agora', f.soComPeers, (v) => { f.soComPeers = v; }),
    el('button', { class: 'botao', onclick: () => { f.minSeeders = Number(minSeed.value || 0); f.tamMaxGb = tamMax.value; fechar(); } }, 'Aplicar'),
    el('button', { class: 'botao secundario', onclick: () => { busca.filtros = filtrosVazios(); fechar(); } }, 'Limpar filtros')));
  fundo.addEventListener('click', (e) => { if (e.target === fundo) fechar(); });
  document.body.append(fundo);
}

async function enviarArquivoTorrent(arquivo) {
  if (arquivo.size > 8 * 1024 * 1024) { aviso('Arquivo grande demais para um .torrent.'); return; }
  const buf = new Uint8Array(await arquivo.arrayBuffer());
  let bin = '';
  for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
  try {
    const r = await invoke('enviar_torrent', { dados: btoa(bin) });
    if (r.status >= 400) throw new Error(r.dados?.erro || `erro ${r.status}`);
    abrirPrevia({ infohash: r.dados.infohash, titulo: arquivo.name });
  } catch (e) { aviso(String(e.message || e)); }
}

// ---------------------------------------------------------------- prévia

async function abrirPrevia(origem) {
  camada.hidden = false;
  window.scrollTo(0, 0);
  let hash = origem.infohash || null;
  let fechado = false;
  let baixou = false;
  const corpo = el('div', {}, el('div', { class: 'carregando' }, 'Pedindo a lista de arquivos aos peers, pela VPN...'));
  const fechar = async () => {
    fechado = true;
    camada.hidden = true;
    trocar(camada);
    if (hash && !baixou) api('DELETE', `/v1/previa/${hash}`).catch(() => {});
  };
  const it = origem.item;
  trocar(camada,
    el('div', { class: 'cabeca-camada' }, el('button', { class: 'voltar', onclick: fechar }, '‹ Voltar')),
    el('div', { class: 'titulo', style: '-webkit-line-clamp:unset;margin-bottom:4px' }, it ? rotuloObra(it.lancamento) : origem.titulo),
    it ? el('div', { class: 'subtitulo' }, it.titulo) : null,
    it ? el('div', { class: 'etiquetas' }, badgesLancamento(it.lancamento)) : null,
    it ? el('div', { class: 'meta', style: 'margin:6px 0 10px' }, el('span', {}, bytes(it.tamanho)), peersTexto(it), el('span', {}, it.fontes.join(', '))) : null,
    corpo);

  if (!hash) {
    try {
      const r = await api('POST', '/v1/previa', origem.id ? { id: origem.id } : { magnet: origem.magnet });
      hash = r.infohash;
    } catch (e) {
      trocar(corpo, el('div', { class: 'aviso aviso-bloqueado' }, e.message));
      return;
    }
  }

  const destinosP = api('GET', '/v1/destinos').catch(() => []);
  for (let i = 0; !fechado; i++) {
    let p;
    try { p = await api('GET', `/v1/previa/${hash}`); } catch (e) { trocar(corpo, el('div', { class: 'aviso aviso-bloqueado' }, e.message)); return; }
    if (p.estado === 'pronto') { desenharPrevia(corpo, p, await destinosP, () => { baixou = true; }); return; }
    const espera = p.aguardando_s ?? i;
    trocar(corpo,
      el('div', { class: 'carregando' }, `Buscando a lista de arquivos... ${p.conectados} peer(s) conectado(s), ${duracao(espera)}`),
      espera > 90 ? el('div', { class: 'aviso aviso-revisao' }, 'Nenhum peer entregou a lista ainda. O torrent pode estar sem ninguém compartilhando.') : null);
    await new Promise((ok) => setTimeout(ok, 1500));
  }
}

function desenharPrevia(corpo, p, destinos, aoBaixar) {
  const marcados = new Map(p.arquivos.map((a) => [a.indice, a.marcado]));
  const resumo = el('div', { class: 'pequeno', style: 'margin-top:8px' });
  const botao = el('button', { class: 'botao' }, 'Baixar');
  const atualizar = () => {
    const sel = p.arquivos.filter((a) => marcados.get(a.indice));
    const total = sel.reduce((s, a) => s + a.tamanho, 0);
    const presos = sel.filter((a) => a.nivel !== 'livre').length;
    botao.disabled = sel.length === 0;
    botao.textContent = sel.length ? `Baixar ${sel.length} arquivo(s), ${bytes(total)}` : 'Escolha pelo menos um arquivo';
    resumo.textContent = presos ? `${presos} arquivo(s) escolhido(s) vão ficar presos na quarentena até você liberar no PC.` : 'Tudo o que foi escolhido pode ir para a pasta final, se passar na verificação.';
  };

  const arquivos = el('div', { class: 'cartao' }, p.arquivos.map((a) => {
    const caixa = el('input', { type: 'checkbox', checked: a.marcado });
    caixa.addEventListener('change', () => { marcados.set(a.indice, caixa.checked); atualizar(); });
    return el('label', { class: 'arquivo' }, caixa,
      el('div', {},
        el('div', { class: 'caminho' }, a.caminho),
        el('div', { class: 'etiquetas' }, etiqueta(NIVEL[a.nivel]), el('span', { class: 'etq etq-info' }, bytes(a.tamanho))),
        a.motivos.map((m) => el('div', { class: 'motivo' }, m))));
  }));

  const destino = el('select', { class: 'cheio' }, destinos.map((d) => el('option', { value: d.id }, `${d.nome}${d.livre != null ? ` (${bytes(d.livre)} livres)` : ''}`)));
  const marcarTodos = (filtro) => {
    for (const a of p.arquivos) marcados.set(a.indice, filtro(a));
    for (const [i, c] of [...arquivos.querySelectorAll('input')].entries()) c.checked = marcados.get(p.arquivos[i].indice);
    atualizar();
  };

  botao.addEventListener('click', async () => {
    const escolhidos = p.arquivos.filter((a) => marcados.get(a.indice)).map((a) => a.indice);
    const pedir = (incluir) => api('POST', '/v1/downloads', { infohash: p.infohash, destino: destino.value, arquivos: escolhidos, incluir_bloqueados: incluir });
    botao.disabled = true;
    try {
      try { await pedir(false); }
      catch (e) {
        if (e.status !== 422) throw e;
        const sim = await confirmar('Baixar arquivos bloqueados?', `${e.message}. Eles não saem da prisão pelo celular: só no PC, com confirmação.`, 'Baixar mesmo assim', true);
        if (!sim) { botao.disabled = false; return; }
        await pedir(true);
      }
      aoBaixar();
      camada.hidden = true;
      trocar(camada);
      aviso('Download iniciado. A verificação começa quando terminar.');
      irPara('downloads');
    } catch (e) { aviso(e.message); botao.disabled = false; }
  });

  const cor = (g) => (g === 'bloqueado' ? 'aviso aviso-bloqueado' : 'aviso aviso-revisao');
  trocar(corpo,
    el('div', { class: 'meta', style: 'margin-bottom:10px' },
      el('span', { class: 'sobe' }, `${p.semeadores_conectados} seeder(s) conectado(s)`),
      el('span', {}, `${p.semeadores_tracker >= 0 ? p.semeadores_tracker : '?'} no tracker`),
      el('span', {}, `total ${bytes(p.tamanho_total)}`)),
    p.ja_baixando ? el('div', { class: 'aviso aviso-revisao' }, 'Este torrent já está na sua lista de downloads.') : null,
    p.alertas.map((a) => el('div', { class: cor(a.gravidade) }, a.texto)),
    p.alertas.length ? null : el('div', { class: 'aviso aviso-ok' }, 'Nenhum sinal de golpe nos nomes e tamanhos. O conteúdo ainda passa pela verificação depois de baixar.'),
    el('div', { class: 'linha-botoes' },
      el('button', { class: 'botao secundario', onclick: () => marcarTodos((a) => a.nivel === 'livre') }, 'Só os seguros'),
      el('button', { class: 'botao secundario', onclick: () => marcarTodos(() => false) }, 'Nenhum')),
    el('h3', {}, `Arquivos (${p.arquivos.length})`),
    arquivos,
    el('h3', {}, 'Destino'), destino,
    resumo, botao);
  atualizar();
}

// ---------------------------------------------------------------- downloads

function telaDownloads() {
  const lista = el('div', {}, el('div', { class: 'carregando' }, 'Carregando...'));
  trocar(tela,
    el('div', { class: 'cabeca-camada' }, el('h2', { style: 'margin:0' }, 'Downloads'),
      el('button', { class: 'chip', style: 'margin-left:auto', onclick: () => abrirPasta('principal', '') }, 'Abrir pasta do HD')),
    lista);
  let vivo = true;
  let timer;
  const ciclo = async () => {
    if (!vivo) return;
    if (document.visibilityState === 'visible' && camada.hidden) {
      try { desenharDownloads(lista, await api('GET', '/v1/downloads')); }
      catch (e) { trocar(lista, el('div', { class: 'aviso aviso-bloqueado' }, e.message)); }
    }
    timer = setTimeout(ciclo, 2500);
  };
  ciclo();
  pararAba = () => { vivo = false; clearTimeout(timer); };
}

const ESTADO_DL = { baixando: 'baixando', verificando: 'verificando na quarentena', concluido: 'verificado', erro: 'erro' };

function desenharDownloads(lista, itens) {
  if (!itens.length) { trocar(lista, el('div', { class: 'vazio' }, 'Nenhum download ainda.')); return; }
  trocar(lista, itens.map((d) => {
    const pct = Math.round((d.progresso ?? 0) * 100);
    const r = d.resumo;
    let estado = ESTADO_DL[d.estado] || d.estado;
    if (d.estado === 'baixando') estado = d.travado ? 'parado pela guarda' : d.pausado ? 'pausado' : `baixando ${pct}%`;
    const acoes = [];
    if (d.estado === 'baixando') {
      acoes.push(d.pausado
        ? el('button', { class: 'botao secundario', onclick: (e) => { e.stopPropagation(); api('POST', `/v1/downloads/${d.infohash}/retomar`).catch((x) => aviso(x.message)); } }, 'Retomar')
        : el('button', { class: 'botao secundario', onclick: (e) => { e.stopPropagation(); api('POST', `/v1/downloads/${d.infohash}/pausar`).catch((x) => aviso(x.message)); } }, 'Pausar'));
    }
    if (d.pasta_final) {
      acoes.push(el('button', { class: 'botao', onclick: (e) => { e.stopPropagation(); abrirPasta(d.destino || 'principal', d.pasta_final); } }, 'Abrir pasta'));
    }
    if (d.estado !== 'verificando') {
      acoes.push(el('button', { class: 'botao perigo', onclick: async (e) => {
        e.stopPropagation();
        const txt = d.estado === 'baixando' ? 'O que já baixou é apagado da quarentena.' : 'Só some da lista. Os arquivos na pasta final e na prisão continuam lá.';
        if (await confirmar('Remover da lista?', txt, 'Remover', true)) api('DELETE', `/v1/downloads/${d.infohash}`).catch((x) => aviso(x.message));
      } }, 'Remover'));
    }
    return el('div', { class: 'cartao clicavel', role: 'button', onclick: () => abrirRelatorio(d.infohash) },
      el('div', { class: 'titulo' }, d.nome),
      el('div', { class: 'meta' },
        el('span', {}, estado),
        el('span', {}, bytes(d.tamanho)),
        d.baixando_bps ? el('span', { class: 'sobe' }, velocidade(d.baixando_bps)) : null,
        d.eta_s ? el('span', {}, `falta ${duracao(d.eta_s)}`) : null,
        d.estado === 'baixando' && d.conectados != null ? el('span', {}, `${d.conectados} peer(s)`) : null),
      d.estado === 'baixando' ? el('div', { class: 'barra' }, el('i', { style: `width:${pct}%` })) : null,
      r ? el('div', { class: 'etiquetas' },
        r.liberados ? etiqueta(['etq-livre', `${r.liberados} liberado(s)`]) : null,
        r.revisao ? etiqueta(['etq-revisao', `${r.revisao} em revisão`]) : null,
        r.bloqueados ? etiqueta(['etq-bloqueado', `${r.bloqueados} bloqueado(s)`]) : null,
        r.infectados ? etiqueta(['etq-infectado', `${r.infectados} infectado(s)`]) : null) : null,
      d.estado === 'erro' && d.detalhe ? el('div', { class: 'motivo' }, d.detalhe) : null,
      acoes.length ? el('div', { class: 'linha-botoes' }, acoes) : null);
  }));
}

async function abrirRelatorio(hash) {
  camada.hidden = false;
  const corpo = el('div', {}, el('div', { class: 'carregando' }, 'Carregando...'));
  trocar(camada, el('div', { class: 'cabeca-camada' }, el('button', { class: 'voltar', onclick: () => { camada.hidden = true; trocar(camada); } }, '‹ Voltar')), corpo);
  try {
    const d = await api('GET', `/v1/downloads/${hash}`);
    const rel = d.relatorio;
    const presos = rel ? rel.arquivos.filter((a) => a.veredito !== 'liberado' && !a.caminho_final) : [];
    trocar(corpo,
      el('div', { class: 'titulo', style: '-webkit-line-clamp:unset' }, d.nome),
      el('div', { class: 'meta', style: 'margin-bottom:10px' }, el('span', {}, ESTADO_DL[d.estado] || d.estado), el('span', {}, bytes(d.tamanho))),
      rel?.pasta_final ? el('div', { class: 'aviso aviso-ok' }, `Na pasta final: ${rel.pasta_final}`) : null,
      rel?.pasta_final ? el('button', { class: 'botao', onclick: () => abrirPasta(d.destino || 'principal', rel.pasta_final) }, 'Abrir pasta') : null,
      presos.length ? el('div', { class: 'aviso aviso-revisao' },
        `${presos.length} arquivo(s) presos. Para liberar, no PC: garimpo.ps1 liberar ${hash} <número>`) : null,
      rel?.erro ? el('div', { class: 'aviso aviso-bloqueado' }, rel.erro) : null,
      !rel ? el('div', { class: 'vazio' }, 'A verificação acontece quando o download termina.') : null,
      rel ? el('h3', {}, 'Arquivos') : null,
      rel ? el('div', { class: 'cartao' }, rel.arquivos.map((a) => el('div', { class: 'arquivo', style: 'grid-template-columns:1fr' },
        el('div', {},
          el('div', { class: 'caminho' }, `[${a.indice}] ${a.caminho}`),
          el('div', { class: 'etiquetas' },
            etiqueta(VEREDITO[a.veredito] || ['etq-info', a.veredito]),
            el('span', { class: 'etq etq-info' }, bytes(a.tamanho)),
            a.tipo_real ? el('span', { class: 'etq etq-info' }, a.tipo_real) : null,
            a.caminho_final && a.veredito !== 'liberado' ? etiqueta(['etq-livre', 'liberado no PC']) : null),
          a.motivos.map((m) => el('div', { class: 'motivo' }, m)),
          (a.conteudo || []).length ? el('div', { class: 'motivo' }, `dentro: ${a.conteudo.slice(0, 6).map((c) => c.nome || c.caminho).join(', ')}${a.conteudo.length > 6 ? '…' : ''}`) : null,
          a.sha256 ? el('div', { class: 'mono' }, `sha256 ${a.sha256}`) : null)))) : null,
      rel?.descartados?.length ? el('div', { class: 'pequeno', style: 'margin-top:8px' }, `${rel.descartados.length} item(ns) fora do pedido apagado(s) sem abrir.`) : null);
  } catch (e) { trocar(corpo, el('div', { class: 'aviso aviso-bloqueado' }, e.message)); }
}

// ---------------------------------------------------------------- pasta do HD

const TIPO_ARQ = { pasta: 'pasta', video: 'vídeo', audio: 'áudio', imagem: 'imagem', legenda: 'legenda', documento: 'documento', compactado: 'compactado', outro: 'arquivo' };

// Só leitura: lista o que passou pela verificação e abre no app do celular
// (vídeo toca em streaming no player). Não existe apagar nem mover daqui.
async function abrirPasta(destino, caminho) {
  camada.hidden = false;
  const partes = (caminho || '').split('/').filter(Boolean);
  const fechar = () => { camada.hidden = true; trocar(camada); };
  const subir = () => (partes.length ? abrirPasta(destino, partes.slice(0, -1).join('/')) : fechar());
  const corpo = el('div', {}, el('div', { class: 'carregando' }, 'Carregando...'));
  const trilha = el('div', { class: 'chips trilha' },
    el('button', { class: `chip${partes.length ? '' : ' ativo'}`, onclick: () => abrirPasta(destino, '') }, 'HD'),
    partes.map((p, i) => el('button', { class: `chip${i === partes.length - 1 ? ' ativo' : ''}`, onclick: () => abrirPasta(destino, partes.slice(0, i + 1).join('/')) }, p)));
  trocar(camada,
    el('div', { class: 'cabeca-camada' },
      el('button', { class: 'voltar', onclick: subir }, partes.length ? '‹ Subir' : '‹ Voltar'),
      partes.length ? el('button', { class: 'voltar', style: 'margin-left:auto', onclick: fechar }, 'Fechar') : null),
    trilha, corpo);
  try {
    const r = await api('GET', `/v1/pasta?${new URLSearchParams({ destino, caminho: partes.join('/') })}`);
    if (!r.itens.length) { trocar(corpo, el('div', { class: 'vazio' }, 'Pasta vazia.')); return; }
    trocar(corpo, r.itens.map((it) => {
      const rel = [...partes, it.nome].join('/');
      const lixo = el('button', { class: 'lixo', 'aria-label': 'Apagar', onclick: async (e) => {
        e.stopPropagation();
        const ok = await confirmar(it.pasta ? 'Apagar esta pasta?' : 'Apagar este arquivo?',
          `${it.nome_exibido || it.nome} vai para a lixeira do HD e some de vez em 7 dias. Até lá dá para recuperar no PC, na pasta escondida .lixeira do destino.`,
          'Apagar', true);
        if (!ok) return;
        try {
          await api('DELETE', `/v1/pasta?${new URLSearchParams({ destino, caminho: rel })}`);
          aviso('Foi para a lixeira.');
          setTimeout(() => abrirPasta(destino, partes.join('/')), 1500);
        } catch (x) { aviso(x.message); }
      } }, 'apagar');
      return el('div', { class: `cartao clicavel arq arq-${it.tipo}`, role: 'button', onclick: () => (it.pasta ? abrirPasta(destino, rel) : abrirArquivo(destino, rel, it)) },
        el('div', { class: 'arq-linha' },
          el('div', { class: 'titulo' }, it.nome_exibido || it.nome),
          lixo),
        el('div', { class: 'meta' },
          el('span', { class: 'tipo-arq' }, TIPO_ARQ[it.tipo] || 'arquivo'),
          it.tamanho != null ? el('span', {}, bytes(it.tamanho)) : null,
          it.modificado ? el('span', {}, quando(it.modificado)) : null));
    }));
  } catch (e) { trocar(corpo, el('div', { class: 'aviso aviso-bloqueado' }, e.message)); }
}

async function abrirArquivo(destino, caminho, it) {
  aviso(it.tipo === 'video' ? 'Abrindo no player...' : 'Abrindo...');
  try { await invoke('abrir_arquivo', { destino, caminho, nome: it.nome }); }
  catch (e) { aviso(String(e)); }
}

// ---------------------------------------------------------------- fontes

const hora = (ts) => new Date(ts * 1000).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
const ms = (n) => (n == null ? '' : n < 1000 ? `${n} ms` : `${(n / 1000).toFixed(1)} s`);

// Situação de uma fonte numa palavra: ok, falha, pausada, desligada ou sem medida.
function situacaoFonte(f, testando) {
  if (testando) return ['fonte-esperando', 'testando...'];
  if (!f.ligada) return ['', 'desligada'];
  if (f.falha?.ate && Date.parse(f.falha.ate) > Date.now()) return ['fonte-erro', `pausada pelo Prowlarr até ${new Date(f.falha.ate).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' })}`];
  const m = f.medida;
  if (!m) return ['', 'ainda sem teste'];
  const de = m.origem === 'teste' ? 'teste' : 'busca';
  if (m.ok) return ['fonte-ok', `ok · ${ms(m.ms)}${m.itens != null ? ` · ${m.itens} itens` : ''} · ${de} às ${hora(m.quando)}`];
  return ['fonte-erro', `falhou na ${de} às ${hora(m.quando)}`];
}

async function abrirFontes() {
  camada.hidden = false;
  const fechar = () => { camada.hidden = true; trocar(camada); };
  const conexao = el('div', {}, el('div', { class: 'carregando' }, 'Medindo a conexão do PC...'));
  const lista = el('div', {}, el('div', { class: 'carregando' }, 'Carregando fontes...'));
  const testando = new Set();
  let fontes = [];
  const btTodas = el('button', { class: 'chip', onclick: () => testarTodas() }, 'Testar todas');
  trocar(camada,
    el('div', { class: 'cabeca-camada' },
      el('button', { class: 'voltar', onclick: fechar }, '‹ Voltar'),
      el('h2', { style: 'margin:0' }, 'Fontes de busca'),
      el('span', { style: 'margin-left:auto' }, btTodas)),
    el('h3', {}, 'Conexão do PC'), conexao,
    el('h3', {}, 'Fontes'), lista,
    el('button', { class: 'botao secundario', onclick: () => abrirCatalogo(() => abrirFontes()) }, 'Adicionar fonte'));

  const desenhar = () => {
    if (!fontes.length) { trocar(lista, el('div', { class: 'vazio' }, 'Nenhuma fonte cadastrada. Toque em Adicionar fonte.')); return; }
    trocar(lista, fontes.map((f) => {
      const [cls, txt] = situacaoFonte(f, testando.has(f.id));
      const m = f.medida;
      return el('div', { class: `cartao fonte${f.ligada ? '' : ' desligada'}` },
        el('div', { class: 'arq-linha' },
          el('span', { class: `ponto ${cls}` }),
          el('div', { class: 'titulo' }, f.nome),
          el('span', { class: 'pequeno' }, f.endereco)),
        el('div', { class: `pequeno ${cls}`, style: 'margin-top:4px' }, txt),
        m && !m.ok && m.erro && f.ligada ? el('div', { class: 'motivo' }, m.erro) : null,
        el('div', { class: 'linha-botoes' },
          el('button', { class: 'botao secundario', disabled: testando.has(f.id) || !f.ligada, onclick: () => testar(f) }, 'Testar'),
          el('button', { class: 'botao secundario', onclick: () => ligar(f) }, f.ligada ? 'Desligar' : 'Ligar'),
          el('button', { class: 'botao perigo', onclick: () => tirar(f) }, 'Tirar')));
    }));
  };

  async function testar(f) {
    testando.add(f.id); desenhar();
    try {
      const r = await api('POST', `/v1/fontes/${f.id}/testar`);
      f.medida = { quando: Date.now() / 1000, origem: 'teste', ok: r.ok, ms: r.ms, erro: r.erro };
      if (r.ok) f.falha = null;
    } catch (e) { f.medida = { quando: Date.now() / 1000, origem: 'teste', ok: false, ms: null, erro: e.message }; }
    testando.delete(f.id); desenhar();
  }
  async function testarTodas() {
    btTodas.disabled = true;
    const fila = fontes.filter((f) => f.ligada);
    // Três de cada vez: o PC aguenta, e quem passa pelo FlareSolverr não trava as outras.
    await Promise.all([0, 1, 2].map(async () => { while (fila.length) await testar(fila.shift()); }));
    btTodas.disabled = false;
  }
  async function ligar(f) {
    try {
      await api('POST', `/v1/fontes/${f.id}`, { ligada: !f.ligada });
      f.ligada = !f.ligada; desenhar();
      aviso(f.ligada ? `${f.nome} ligada: entra nas próximas buscas.` : `${f.nome} desligada: fica fora das buscas.`);
    } catch (e) { aviso(e.message); }
  }
  async function tirar(f) {
    if (!await confirmar(`Tirar ${f.nome}?`, 'A fonte sai do Prowlarr. Dá para cadastrar de novo em Adicionar fonte.', 'Tirar', true)) return;
    try { await api('DELETE', `/v1/fontes/${f.id}`); fontes = fontes.filter((x) => x !== f); desenhar(); aviso(`${f.nome} saiu.`); }
    catch (e) { aviso(e.message); }
  }

  api('GET', '/v1/fontes').then((r) => {
    fontes = r.fontes;
    desenhar();
    if (r.saude?.length) lista.before(...r.saude.map((h) => el('div', { class: 'aviso aviso-revisao' }, h.mensagem)));
  }).catch((e) => trocar(lista, el('div', { class: 'aviso aviso-bloqueado' }, e.message)));

  const [c, e] = await Promise.all([api('GET', '/v1/fontes/conexao').catch((x) => ({ erro: x.message })), api('GET', '/v1/estado').catch(() => null)]);
  const linha = (k, v, cls) => [el('dt', {}, k), el('dd', { class: cls }, v ?? '?')];
  if (c.erro) { trocar(conexao, el('div', { class: 'aviso aviso-bloqueado' }, c.erro)); return; }
  const t = c.torrent;
  trocar(conexao, el('div', { class: 'cartao' }, el('dl', { class: 'grade' },
    linha('Saída', e?.guarda?.sem_vpn ? 'IP de casa (sem VPN)' : e?.vpn?.saida ? [e.vpn.saida.ip, e.vpn.saida.pais].filter(Boolean).join(' · ') : 'VPN fora do ar', e?.guarda?.sem_vpn ? 'erro' : ''),
    linha('Prowlarr', c.prowlarr.ok ? `ok · ${ms(c.prowlarr.ms)}` : `fora: ${c.prowlarr.erro}`, c.prowlarr.ok ? 'sobe' : 'erro'),
    linha('Anti-robô', c.flaresolverr == null ? 'não instalado' : c.flaresolverr.ok ? `ok · ${ms(c.flaresolverr.ms)}` : `fora: ${c.flaresolverr.erro}`, c.flaresolverr?.ok ? 'sobe' : 'erro'),
    linha('Torrent', t ? `${t.conexao === 'connected' ? 'conectado' : t.conexao === 'firewalled' ? 'atrás de firewall' : t.conexao} · ${t.nos_dht} nós DHT` : 'fora do ar', t?.conexao === 'connected' ? 'sobe' : 'erro'))));
}

async function abrirCatalogo(voltar) {
  camada.hidden = false;
  const corpo = el('div', {}, el('div', { class: 'carregando' }, 'Lendo o catálogo do Prowlarr...'));
  const filtro = el('input', { class: 'cheio', placeholder: 'Procurar fonte (nome, idioma, assunto)', oninput: () => desenhar() });
  const adultas = el('input', { type: 'checkbox', onchange: () => desenhar() });
  let itens = [];
  trocar(camada,
    el('div', { class: 'cabeca-camada' }, el('button', { class: 'voltar', onclick: voltar }, '‹ Fontes'), el('h2', { style: 'margin:0' }, 'Adicionar fonte')),
    el('p', { class: 'pequeno' }, 'Só fontes públicas, sem login. Ao cadastrar, o PC testa a fonte pela VPN antes de salvar.'),
    filtro, el('label', { class: 'marca' }, adultas, 'Mostrar fontes adultas'), corpo);
  const desenhar = () => {
    const q = filtro.value.trim().toLowerCase();
    const vis = itens.filter((i) => (adultas.checked || !i.adulta) && (!q || `${i.nome} ${i.idioma} ${i.descricao} ${i.endereco}`.toLowerCase().includes(q)));
    trocar(corpo, vis.length ? vis.map((i) => el('div', { class: 'cartao clicavel', role: 'button', onclick: () => adicionar(i) },
      el('div', { class: 'titulo' }, i.nome),
      el('div', { class: 'meta' }, el('span', {}, i.idioma), el('span', {}, i.endereco)),
      i.descricao ? el('div', { class: 'subtitulo' }, i.descricao) : null)) : el('div', { class: 'vazio' }, 'Nada com esse nome.'));
  };
  const adicionar = async (i) => {
    if (!await confirmar(`Cadastrar ${i.nome}?`, `O PC testa ${i.endereco} e os outros endereços conhecidos da fonte. Pode levar até um minuto.`, 'Cadastrar')) return;
    aviso(`Cadastrando ${i.nome}...`);
    try { const r = await api('POST', '/v1/fontes', { definicao: i.definicao }); aviso(`${r.nome} cadastrada (${r.endereco}).`); voltar(); }
    catch (e) { aviso(e.message); }
  };
  try { itens = (await api('GET', '/v1/fontes/catalogo')).catalogo; desenhar(); }
  catch (e) { trocar(corpo, el('div', { class: 'aviso aviso-bloqueado' }, e.message)); }
}

// ---------------------------------------------------------------- estado

async function telaEstado() {
  const corpo = el('div', {}, el('div', { class: 'carregando' }, 'Carregando...'));
  trocar(tela, el('h2', {}, 'Estado'), corpo);
  const [e, trilha, cfg, ind] = await Promise.all([atualizarSelo(), api('GET', '/v1/eventos').catch(() => null), invoke('configuracao'), api('GET', '/v1/indice').catch(() => null)]);
  if (abaAtual !== 'estado') return;
  if (!e) { trocar(corpo, el('div', { class: 'aviso aviso-bloqueado' }, 'Sem resposta do PC. Em casa, confira o Wi-Fi; fora, ligue o Tailscale.')); return; }
  const s = e.sentinela;
  const linha = (k, v) => [el('dt', {}, k), el('dd', {}, v ?? '?')];
  const eventos = trilha?.eventos || [];
  const tipoChave = { strongbox: 'chip StrongBox', hardware: 'cofre de hardware', software: 'armazenamento do app' }[cfg?.tipo] || '?';
  trocar(corpo,
    e.guarda.sem_vpn ? el('div', { class: 'aviso aviso-bloqueado' },
      'Modo SEM VPN (temporário, ligado no PC): o torrent sai pelo IP de casa, e indexadores e peers veem o seu IP. A quarentena e a trava das VPNs de trabalho continuam valendo. Vale 24 h.') : null,
    el('div', { class: e.guarda.liberado ? 'aviso aviso-ok' : 'aviso aviso-revisao' },
      !e.guarda.liberado ? `Travado: ${e.guarda.motivo}`
        : e.guarda.sem_vpn ? 'Liberado: nenhuma VPN de trabalho ligada no PC.'
          : 'Liberado: nenhuma VPN de trabalho ligada no PC e a VPN pessoal não está vazando.'),
    el('div', { class: 'cartao' }, el('dl', { class: 'grade' },
      linha('Saída', e.guarda.sem_vpn ? 'IP de casa (sem VPN)' : e.vpn?.saida ? [e.vpn.saida.ip, e.vpn.saida.pais].filter(Boolean).join(' · ') : 'VPN fora do ar'),
      linha('Porta aberta', e.vpn?.porta || 'nenhuma'),
      linha('Torrent', e.torrent ? `${e.torrent.conexao}, ${e.torrent.nos_dht} nós DHT` : 'fora do ar'),
      linha('Quarentena livre', e.torrent ? bytes(e.torrent.livre_quarentena) : null),
      linha('Fontes ativas', e.indexadores),
      linha('Índice local', ind ? `${ind.total} torrents · ${bytes(ind.bytes)}${ind.desde ? ` · desde ${new Date(ind.desde * 1000).toLocaleDateString('pt-BR')}` : ''}` : null),
      linha('Antivírus', s ? (s.antivirus_ok ? `ok, ${s.antivirus_versao || ''}` : 'fora do ar') : null),
      linha('Assinaturas de', s?.assinaturas_de),
      linha('Na prisão', s ? String(s.na_prisao) : null),
      (s?.destinos || []).map((d) => linha(`Destino ${d.id}`, `${bytes(d.livre)} livres de ${bytes(d.total)}`)))),
    el('button', { class: 'botao secundario', onclick: () => abrirFontes() }, `Fontes de busca e conexão do PC (${e.indexadores ?? '?'} ligadas)`),
    el('h3', {}, 'Últimas ações'),
    trilha ? el('div', { class: trilha.integra ? 'pequeno sobe' : 'aviso aviso-bloqueado', style: 'margin-bottom:6px' },
      trilha.integra ? 'Trilha de auditoria íntegra (cada ação leva o hash da anterior).' : `Trilha de auditoria adulterada a partir do evento ${trilha.adulterado_em}.`) : null,
    el('div', { class: 'cartao' }, eventos.length ? eventos.slice(0, 30).map((ev) => el('div', { class: 'motivo', style: 'padding:3px 0' },
      `${dataCurta(ev.ts)}  ${ev.aparelho}: ${ev.acao}${ev.detalhe ? ` (${ev.detalhe})` : ''}`)) : el('div', { class: 'pequeno' }, 'nada ainda')),
    el('p', { class: 'pequeno' }, `Este aparelho: ${cfg?.aparelho || '?'} em ${cfg?.endereco || '?'}. Chave no ${tipoChave}.`),
    el('button', { class: 'botao perigo', onclick: async () => {
      if (await confirmar('Esquecer o pareamento?', 'O app apaga a chave deste aparelho. Para revogar no PC: garimpo.ps1 revogar <nome>.', 'Esquecer', true)) {
        await invoke('esquecer'); telaPareamento();
      }
    } }, 'Esquecer este aparelho'));
}

// ---------------------------------------------------------------- início

let seloTimer;
async function iniciar() {
  const cfg = await invoke('configuracao');
  if (!cfg) { telaPareamento(); return; }
  abas.hidden = false;
  irPara(abaAtual);
  atualizarSelo();
  clearInterval(seloTimer);
  seloTimer = setInterval(() => { if (document.visibilityState === 'visible') atualizarSelo(); }, 20000);
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && !abas.hidden) atualizarSelo(); });
iniciar();
