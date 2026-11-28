// Imita a casca Tauri com dados falsos, para ver a tela no navegador do PC.
// Só para desenvolvimento: não entra no APK (o APK usa app/ui).
'use strict';
(function () {
  const agora = () => Math.floor(Date.now() / 1000);
  const espera = (ms) => new Promise((ok) => setTimeout(ok, ms));
  const L = (obra, extra) => ({ obra, chave: `${obra.toLowerCase()}|2024`, ano: 2024, ...extra });
  const itens = [
    { id: 'a'.repeat(40), titulo: 'Filme Teste 2024 2160p WEB-DL DDP5.1 Atmos DV HDR x265-GRUPO', tamanho: 18e9, seeders: 320, leechers: 40, fontes: ['Falso A', 'Falso B'], publicado: agora() - 2 * 86400, categoria: 'Movies', alertas: [], lancamento: L('Filme Teste', { resolucao: '2160p', fonte: 'WEB-DL', codec: 'HEVC', hdr: ['Dolby Vision', 'HDR'], audio: ['DD+', 'Atmos', '5.1'], grupo: 'GRUPO' }), pontuacao: 88 },
    { id: 'b'.repeat(40), titulo: 'Filme Teste 2024 1080p BluRay x264 DUAL PT-BR-OUTRO', tamanho: 4e9, seeders: 900, leechers: 70, fontes: ['Falso A'], publicado: agora() - 40 * 86400, categoria: 'Movies', alertas: [], lancamento: L('Filme Teste', { resolucao: '1080p', fonte: 'BluRay', codec: 'H.264', idiomas: ['dual', 'pt-br'], grupo: 'OUTRO' }), pontuacao: 80 },
    { id: 'c'.repeat(40), titulo: 'Filme Teste 2024 HDCAM x264', tamanho: 9e8, seeders: 50, leechers: 60, fontes: ['Falso B'], publicado: agora() - 86400, categoria: 'Movies', alertas: [], lancamento: L('Filme Teste', { codec: 'H.264', cam: true }), pontuacao: 30 },
    { id: 'd'.repeat(40), titulo: 'Serie Teste S01E02 1080p WEB h264-ETHEL', tamanho: 1.5e9, seeders: 80, leechers: 9, fontes: ['Falso C'], publicado: agora() - 5 * 86400, categoria: 'TV', alertas: [], lancamento: { obra: 'Serie Teste', chave: 'serie teste|s01e02', temporada: 1, episodio: 2, resolucao: '1080p', fonte: 'WEB', codec: 'H.264', grupo: 'ETHEL' }, pontuacao: 70 },
    { id: 'e'.repeat(40), titulo: 'Filme Teste 2024 1080p codec.exe', tamanho: 3e6, seeders: 10, leechers: 2, fontes: ['Falso C'], publicado: agora() - 3 * 86400, categoria: 'Movies', alertas: ['título cita .exe', 'título com isca (crack, keygen, codec, senha)'], lancamento: L('Filme Teste', { resolucao: '1080p' }), pontuacao: 12 },
  ];
  const fontes = [{ id: 1, nome: 'Falso A' }, { id: 2, nome: 'Falso B' }, { id: 3, nome: 'Falso C' }, { id: 4, nome: 'Lento' }];

  async function buscar(rota, canal) {
    const env = (v) => canal.onmessage && canal.onmessage(v);
    const p = new URLSearchParams(rota.split('?')[1]);
    // ?soindice na URL simula a guarda travada: só o índice local responde.
    const soIndice = new URLSearchParams(location.search).has('soindice');
    const indice = { id: 0, nome: 'Índice local' };
    const antigo = { id: 'f'.repeat(40), titulo: 'Filme Teste 2024 720p HDTV x264-VELHO', tamanho: 1.4e9, seeders: 12, leechers: 3, fontes: ['Falso B'], publicado: agora() - 200 * 86400, categoria: 'Movies', alertas: [], lancamento: L('Filme Teste', { resolucao: '720p', fonte: 'HDTV', codec: 'H.264', grupo: 'VELHO' }), pontuacao: 35, do_indice: true, visto_em: agora() - 9 * 86400 };
    const guardado = { ...itens[1], do_indice: true, visto_em: agora() - 2 * 86400, pontuacao: 60 };
    env({ tipo: 'inicio', consulta: { termos: p.get('q'), resolucao: /4k/.test(p.get('q') || '') ? '2160p' : null, idiomas: [], palavras: ['filme', 'teste'] }, fontes: soIndice ? [indice] : [indice, ...fontes], de_cache: false, so_indice: soIndice });
    if (soIndice) env({ tipo: 'aviso', texto: 'Travado: VPN de trabalho ligada: vpn-trabalho. Mostrando só o índice local.' });
    await espera(60);
    env({ tipo: 'fonte', id: 0, nome: 'Índice local', estado: 'ok', itens: 2, ms: 3 });
    env({ tipo: 'itens', itens: [antigo, guardado] });
    if (soIndice) {
      env({ tipo: 'buscas_fim', total: 2, ms: 70 });
      env({ tipo: 'fim', total: 2, ms: 80 });
      return;
    }
    await espera(400);
    env({ tipo: 'fonte', id: 1, nome: 'Falso A', estado: 'ok', itens: 2, ms: 400 });
    env({ tipo: 'itens', itens: [itens[0], itens[1]] });
    await espera(500);
    env({ tipo: 'fonte', id: 2, nome: 'Falso B', estado: 'ok', itens: 2, ms: 900 });
    env({ tipo: 'itens', itens: [{ ...itens[0] }, itens[2]] });
    await espera(500);
    env({ tipo: 'fonte', id: 3, nome: 'Falso C', estado: 'ok', itens: 2, ms: 1400 });
    env({ tipo: 'itens', itens: [itens[3], itens[4]] });
    await espera(700);
    env({ tipo: 'fonte', id: 4, nome: 'Lento', estado: 'tempo', itens: 0, ms: 15000, erro: 'não respondeu a tempo' });
    env({ tipo: 'buscas_fim', total: 5, ms: 2100 });
    await espera(900);
    env({ tipo: 'saude', saude: { [itens[0].id]: { saude: { seeders: 142, leechers: 12, em: agora() }, pontuacao: 90 }, [itens[1].id]: { saude: { seeders: 0, leechers: 0, em: agora() }, pontuacao: 40 } } });
    env({ tipo: 'fim', total: 5, ms: 3000 });
  }

  const respostas = {
    // ?semvpn na URL mostra a tela do modo sem VPN.
    'GET /v1/estado': { guarda: { liberado: true, motivo: 'liberado', vpns_trabalho: [], sem_vpn: new URLSearchParams(location.search).has('semvpn') }, vpn: { saida: { ip: '185.0.0.1', pais: 'Switzerland' }, porta: '51413' }, torrent: { conexao: 'connected', nos_dht: 312, livre_quarentena: 300e9 }, indexadores: 4, sentinela: { antivirus_ok: true, antivirus_versao: 'ClamAV 1.5.5', assinaturas_de: 'Fri Nov 27 2026', na_prisao: 1, destinos: [{ id: 'principal', livre: 900e9, total: 1800e9 }] } },
    'GET /v1/destinos': [{ id: 'principal', nome: 'HD principal', livre: 900e9, total: 1800e9 }],
    'GET /v1/indice': { total: 1234, desde: agora() - 12 * 86400, bytes: 2.4e6, fontes: [{ nome: 'Falso A', itens: 800 }, { nome: 'Falso B', itens: 600 }], guarda_dias: 365, novidades_horas: 0 },
    'GET /v1/eventos': { integra: true, eventos: [{ ts: agora() - 60, aparelho: 'celular', acao: 'baixar', detalhe: '2 arquivo(s)' }] },
    'GET /v1/downloads': [{ infohash: 'a'.repeat(40), nome: 'Filme Teste 2024 2160p', destino: 'principal', estado: 'baixando', tamanho: 18e9, progresso: 0.42, baixando_bps: 8e6, eta_s: 1200, conectados: 31, travado: false, pausado: false }],
  };

  async function chamar({ metodo, rota }) {
    await espera(150);
    if (metodo === 'POST' && rota === '/v1/previa') return { status: 200, dados: { infohash: 'a'.repeat(40) } };
    if (rota.startsWith('/v1/previa/')) {
      return { status: 200, dados: { estado: 'pronto', infohash: 'a'.repeat(40), nome: itens[0].titulo, conectados: 30, semeadores_conectados: 22, semeadores_tracker: 320, tamanho_total: 18e9, ja_baixando: false, alertas: [],
        arquivos: [
          { indice: 0, caminho: 'Filme.Teste.2024/filme.mkv', tamanho: 17.9e9, categoria: 'video', nivel: 'livre', motivos: [], marcado: true },
          { indice: 1, caminho: 'Filme.Teste.2024/legenda.pt.srt', tamanho: 90e3, categoria: 'legenda', nivel: 'livre', motivos: [], marcado: true },
          { indice: 2, caminho: 'Filme.Teste.2024/extras.zip', tamanho: 200e6, categoria: 'compactado', nivel: 'revisao', motivos: ['compactado não sai da quarentena sem você liberar no PC'], marcado: false },
        ] } };
    }
    if (rota === '/v1/fontes' && metodo === 'GET') {
      const t = agora();
      return { status: 200, dados: { saude: [], fontes: [
        { id: 4, nome: 'Fonte com anti-robô', endereco: 'exemplo-a.org', ligada: true, flaresolverr: true, falha: null, medida: { quando: t - 300, origem: 'busca', ok: true, ms: 9356, itens: 80 } },
        { id: 3, nome: 'Fonte de séries', endereco: 'exemplo-c.org', ligada: true, falha: null, medida: { quando: t - 600, origem: 'teste', ok: false, ms: 13799, erro: 'Unable to connect to indexer' } },
        { id: 6, nome: 'Fonte desligada', endereco: 'exemplo-d.org', ligada: false, falha: null, medida: null },
        { id: 1, nome: 'Fonte pausada', endereco: 'exemplo-b.org', ligada: true, falha: { ate: new Date(Date.now() + 3600e3).toISOString() }, medida: null },
        { id: 2, nome: 'Fonte nova', endereco: 'exemplo-e.org', ligada: true, falha: null, medida: null },
      ] } };
    }
    if (rota === '/v1/fontes/conexao') return { status: 200, dados: { prowlarr: { ok: true, ms: 27, versao: '3.1.0' }, flaresolverr: { ok: true, ms: 1209 }, torrent: { conexao: 'firewalled', nos_dht: 107 } } };
    if (rota === '/v1/fontes/catalogo') return { status: 200, dados: { catalogo: [
      { definicao: 'uindex', nome: 'Uindex', idioma: 'en-US', descricao: 'Uindex is a Public torrent site', endereco: 'uindex.org', adulta: false },
      { definicao: 'rutor', nome: 'Rutor', idioma: 'ru-RU', descricao: 'RUTOR is a RUSSIAN Public site', endereco: 'rutor.info', adulta: false },
      { definicao: 'xxx', nome: 'Adulto', idioma: 'en-US', descricao: 'só adulto', endereco: 'x.example', adulta: true },
    ] } };
    if (/^\/v1\/fontes\/\d+\/testar$/.test(rota)) { await espera(1200); return { status: 200, dados: { ok: true, ms: 812, erro: null } }; }
    if (/^\/v1\/fontes\/\d+$/.test(rota)) return { status: 200, dados: { ok: true } };
    if (rota === '/v1/fontes' && metodo === 'POST') { await espera(1500); return { status: 200, dados: { ok: true, id: 9, nome: 'Uindex', endereco: 'uindex.org' } }; }
    const r = respostas[`${metodo} ${rota.split('?')[0]}`];
    return r ?{ status: 200, dados: r } : { status: 404, dados: { erro: `sem dado falso para ${metodo} ${rota}` } };
  }

  class Channel { constructor() { this.onmessage = null; } }
  window.__TAURI__ = {
    core: {
      Channel,
      invoke: async (cmd, args) => {
        // ?naopareado na URL mostra a tela de pareamento.
        if (cmd === 'configuracao') return new URLSearchParams(location.search).has('naopareado') ? null : { endereco: 'http://192.168.0.10:8798', aparelho: 'celular', tipo: 'hardware', reservas: ['http://meu-pc.tail0000.ts.net:8797'] };
        if (cmd === 'parear') throw new Error('pareamento falso: use o app de verdade');
        // ?semrede simula o celular sem Tailscale.
        if (cmd === 'sondar') { await espera(300); if (new URLSearchParams(location.search).has('semrede')) throw new Error('não alcancei o PC'); return true; }
        if (cmd === 'chamar') return chamar(args);
        if (cmd === 'buscar_ao_vivo') return buscar(args.rota, args.canal);
        if (cmd === 'cancelar_busca' || cmd === 'esquecer' || cmd === 'lembrar_enderecos') return null;
        if (cmd === 'reconectar') { await espera(500); return null; }
        if (cmd === 'trocar_endereco') { await espera(300); if (!/ts\.net|192\.168|^100\./.test(args.endereco)) throw new Error('use o IP do PC na rede de casa (192.168...) ou o nome do Tailscale (.ts.net)'); return null; }
        throw new Error(`comando falso não implementado: ${cmd}`);
      },
    },
  };
})();
