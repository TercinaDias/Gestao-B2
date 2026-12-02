/* Gestão B2 · servidor (Cloudflare Worker): entrega a página (index.html) e atende /api/*.
   Banco: Cloudflare D1 (ligação chamada DB). Variáveis opcionais: CODIGO_INICIAL, ITERACOES_SENHA. */
import PAGINA from './index.html';

const SEG = {
  'strict-transport-security': 'max-age=31536000',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
};

const COLS = ['clients', 'team', 'projects', 'deliv', 'tasks', 'finance', 'hours'];
const TODAS = [...COLS, 'office'];
const EQUIPE_LE = ['clients', 'team', 'projects', 'deliv', 'tasks', 'hours', 'office'];
const CUSTO_EQUIPE = ['base', 'encargos', 'provisoes', 'ajuda', 'vt', 'va', 'saude', 'outros'];
const LOGIN_RE = /^[a-z0-9._@+-]{3,80}$/;
const SESSAO_DIAS = 30;
const MAX_OPS = 30;
const MAX_DOC = 400000;

class Erro extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const json = (o, status = 200, extra = {}) => new Response(JSON.stringify(o), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...SEG, ...extra }
});

/* ---------- criptografia ---------- */
const te = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, '0')).join('');
async function sha256(s) { return hex(await crypto.subtle.digest('SHA-256', te.encode(s))); }
async function derivar(senha, salt, iter) {
  const k = await crypto.subtle.importKey('raw', te.encode(senha), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, k, 256);
}
async function hashSenha(senha, env) {
  const iter = Math.min(100000, Math.max(1000, parseInt(env.ITERACOES_SENHA, 10) || 50000));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${iter}$${b64(salt)}$${b64(await derivar(senha, salt, iter))}`;
}
function igual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function confere(senha, guardado) {
  const p = String(guardado || '').split('$');
  if (p.length !== 4 || p[0] !== 'pbkdf2') return false;
  const h = b64(await derivar(senha, unb64(p[2]), parseInt(p[1], 10)));
  return igual(h, p[3]);
}
const FALSO = 'pbkdf2$100000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

/* ---------- utilidades ---------- */
const agora = () => Math.floor(Date.now() / 1000);
const novoId = () => 'u' + Date.now().toString(36) + hex(crypto.getRandomValues(new Uint8Array(4)));
const cookieDe = (req, nome) => {
  const m = (req.headers.get('cookie') || '').split(/;\s*/).find((c) => c.startsWith(nome + '='));
  return m ? m.slice(nome.length + 1) : '';
};
const cookieSessao = (token, req, maxAge) =>
  `b2s=${token}; HttpOnly; ${new URL(req.url).protocol === 'https:' ? 'Secure; ' : ''}SameSite=Strict; Path=/; Max-Age=${maxAge}`;
async function corpo(req) {
  let t = '';
  try { t = await req.text(); } catch (e) { throw new Erro(400, 'Requisição inválida.'); }
  if (t.length > 1500000) throw new Erro(413, 'Requisição grande demais.');
  try { const o = JSON.parse(t || '{}'); return o && typeof o === 'object' ? o : {}; } catch (e) { throw new Erro(400, 'JSON inválido.'); }
}
const pub = (u) => ({ id: u.id, nome: u.nome, login: u.login, perfil: u.perfil, ativo: !!u.ativo, teamId: u.team_id || '', criado: u.criado });
const ehAdmin = (u) => u.perfil === 'admin';

async function usuarioDaSessao(req, env) {
  const t = cookieDe(req, 'b2s');
  if (!t || t.length < 20) return null;
  const r = await env.DB.prepare(
    'SELECT u.* FROM sessoes s JOIN usuarios u ON u.id = s.user_id WHERE s.token = ? AND s.expira > ? AND u.ativo = 1'
  ).bind(await sha256(t), agora()).first();
  return r || null;
}
async function exigir(req, env) {
  const u = await usuarioDaSessao(req, env);
  if (!u) throw new Erro(401, 'Sessão encerrada. Entre novamente.');
  return u;
}
async function abrirSessao(env, req, userId) {
  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessoes WHERE expira < ?').bind(agora()),
    env.DB.prepare('INSERT INTO sessoes (token, user_id, expira) VALUES (?, ?, ?)')
      .bind(await sha256(token), userId, agora() + SESSAO_DIAS * 86400)
  ]);
  return cookieSessao(token, req, SESSAO_DIAS * 86400);
}
const nAdminsAtivos = async (env, exceto) =>
  (await env.DB.prepare("SELECT COUNT(*) n FROM usuarios WHERE perfil = 'admin' AND ativo = 1 AND id <> ?").bind(exceto || '').first()).n;

/* ---------- rotas ---------- */
async function api(req, env, url) {
  const rota = url.pathname.replace(/^\/api\/?/, '');
  const m = req.method;
  if (!env.DB) throw new Erro(500, 'Banco de dados (D1) não está ligado ao projeto. Veja o LEIA-ME, passo 4.');
  if (m !== 'GET' && m !== 'HEAD') {
    if (req.headers.get('x-b2') !== '1') throw new Erro(403, 'Requisição não permitida.');
    const o = req.headers.get('origin');
    if (o && new URL(o).host !== url.host) throw new Erro(403, 'Origem não permitida.');
  }

  if (rota === 'estado' && m === 'GET') {
    const n = (await env.DB.prepare('SELECT COUNT(*) n FROM usuarios').first()).n;
    const u = await usuarioDaSessao(req, env);
    return json({ setup: n === 0, codigo: !!env.CODIGO_INICIAL, user: u ? pub(u) : null });
  }

  if (rota === 'setup' && m === 'POST') {
    const b = await corpo(req);
    const n = (await env.DB.prepare('SELECT COUNT(*) n FROM usuarios').first()).n;
    if (n > 0) throw new Erro(403, 'O sistema já foi configurado.');
    if (env.CODIGO_INICIAL && String(b.codigo || '') !== String(env.CODIGO_INICIAL)) throw new Erro(403, 'Código de instalação incorreto.');
    const nome = String(b.nome || '').trim(), login = String(b.login || '').trim().toLowerCase(), senha = String(b.senha || '');
    if (!nome) throw new Erro(400, 'Informe o nome.');
    if (!LOGIN_RE.test(login)) throw new Erro(400, 'Usuário com 3 ou mais caracteres, sem espaços ou acentos.');
    if (senha.length < 6) throw new Erro(400, 'A senha precisa ter ao menos 6 caracteres.');
    const id = novoId();
    await env.DB.prepare('INSERT INTO usuarios (id, login, nome, perfil, ativo, team_id, senha, criado) VALUES (?, ?, ?, ?, 1, NULL, ?, ?)')
      .bind(id, login, nome, 'admin', await hashSenha(senha, env), new Date().toISOString().slice(0, 10)).run();
    const ck = await abrirSessao(env, req, id);
    const u = await env.DB.prepare('SELECT * FROM usuarios WHERE id = ?').bind(id).first();
    return json({ user: pub(u) }, 200, { 'set-cookie': ck });
  }

  if (rota === 'login' && m === 'POST') {
    const b = await corpo(req);
    const login = String(b.login || '').trim().toLowerCase(), senha = String(b.senha || '');
    const f = await env.DB.prepare('SELECT n, desde FROM falhas WHERE login = ?').bind(login).first();
    if (f && f.n >= 8 && agora() - f.desde < 900) throw new Erro(429, 'Muitas tentativas. Aguarde 15 minutos e tente de novo.');
    const u = await env.DB.prepare('SELECT * FROM usuarios WHERE login = ?').bind(login).first();
    const okSenha = await confere(senha, u ? u.senha : FALSO);
    if (!u || !okSenha) {
      const novo = f && agora() - f.desde < 900 ? f.n + 1 : 1, desde = f && agora() - f.desde < 900 ? f.desde : agora();
      await env.DB.prepare('INSERT INTO falhas (login, n, desde) VALUES (?, ?, ?) ON CONFLICT(login) DO UPDATE SET n = excluded.n, desde = excluded.desde')
        .bind(login.slice(0, 80), novo, desde).run();
      throw new Erro(401, 'Usuário ou senha incorretos.');
    }
    if (!u.ativo) throw new Erro(403, 'Este acesso está desativado. Fale com o administrador.');
    await env.DB.prepare('DELETE FROM falhas WHERE login = ?').bind(login).run();
    return json({ user: pub(u) }, 200, { 'set-cookie': await abrirSessao(env, req, u.id) });
  }

  if (rota === 'logout' && m === 'POST') {
    const t = cookieDe(req, 'b2s');
    if (t) await env.DB.prepare('DELETE FROM sessoes WHERE token = ?').bind(await sha256(t)).run();
    return json({ ok: true }, 200, { 'set-cookie': cookieSessao('', req, 0) });
  }

  const eu = await exigir(req, env);

  if (rota === 'versao' && m === 'GET') {
    return json({ v: (await env.DB.prepare("SELECT v FROM meta WHERE k = 'versao'").first()).v });
  }

  if (rota === 'dados' && m === 'GET') {
    const adm = ehAdmin(eu);
    const [v, rs, us] = await Promise.all([
      env.DB.prepare("SELECT v FROM meta WHERE k = 'versao'").first(),
      env.DB.prepare('SELECT colecao, id, dados FROM registros ORDER BY colecao, id').all(),
      adm ? env.DB.prepare('SELECT * FROM usuarios ORDER BY nome').all() : Promise.resolve({ results: [eu] })
    ]);
    const registros = [];
    for (const r of rs.results) {
      if (!adm && !EQUIPE_LE.includes(r.colecao)) continue;
      let d; try { d = JSON.parse(r.dados); } catch (e) { continue; }
      if (!adm && r.colecao === 'team') CUSTO_EQUIPE.forEach((k) => delete d[k]);
      if (!adm && r.colecao === 'projects') delete d.valor;
      registros.push({ colecao: r.colecao, id: r.id, dados: d });
    }
    return json({ v: v.v, registros, acessos: us.results.map(pub) });
  }

  if (rota === 'gravar' && m === 'POST') {
    const b = await corpo(req), ops = Array.isArray(b.ops) ? b.ops : [];
    if (!ops.length) return json({ v: (await env.DB.prepare("SELECT v FROM meta WHERE k = 'versao'").first()).v });
    if (ops.length > MAX_OPS) throw new Erro(400, 'Muitas alterações de uma vez.');
    const adm = ehAdmin(eu), meu = eu.team_id || '';
    const norm = [];
    for (const o of ops) {
      const colecao = String(o.colecao || ''), id = String(o.id || ''), op = o.op === 'del' ? 'del' : 'set';
      if (!TODAS.includes(colecao) || !id || id.length > 80) throw new Erro(400, 'Registro inválido.');
      let dados = null;
      if (op === 'set') {
        if (!o.dados || typeof o.dados !== 'object' || Array.isArray(o.dados)) throw new Erro(400, 'Dados inválidos.');
        dados = JSON.stringify(o.dados);
        if (dados.length > MAX_DOC) throw new Erro(413, 'Registro grande demais.');
      }
      norm.push({ op, colecao, id, dados, obj: o.dados });
    }
    if (!adm) {
      // equipe: só tarefas e as próprias horas; confere também o registro que já existe no banco
      const lim = (c) => norm.filter((x) => x.colecao === c).map((x) => x.id);
      const atuais = {};
      for (const c of ['tasks', 'hours']) {
        const ids = lim(c);
        if (!ids.length) continue;
        const r = await env.DB.prepare(`SELECT id, dados FROM registros WHERE colecao = ? AND id IN (${ids.map(() => '?').join(',')})`).bind(c, ...ids).all();
        atuais[c] = Object.fromEntries(r.results.map((x) => { let d = {}; try { d = JSON.parse(x.dados); } catch (e) {} return [x.id, d]; }));
      }
      for (const x of norm) {
        const ex = (atuais[x.colecao] || {})[x.id];
        let permitido = false;
        if (x.colecao === 'tasks') permitido = x.op === 'set' || (!!ex && !!meu && ex.resp === meu) || !ex;
        else if (x.colecao === 'hours') permitido = !!meu && (!ex || ex.teamId === meu) && (x.op === 'del' ? !!ex : (x.obj && x.obj.teamId === meu));
        if (!permitido) throw new Erro(403, 'Você não tem permissão para alterar esses dados.');
      }
    }
    const t = new Date().toISOString();
    const st = norm.map((x) => x.op === 'set'
      ? env.DB.prepare('INSERT INTO registros (colecao, id, dados, atualizado) VALUES (?, ?, ?, ?) ON CONFLICT(colecao, id) DO UPDATE SET dados = excluded.dados, atualizado = excluded.atualizado').bind(x.colecao, x.id, x.dados, t)
      : env.DB.prepare('DELETE FROM registros WHERE colecao = ? AND id = ?').bind(x.colecao, x.id));
    st.push(env.DB.prepare("UPDATE meta SET v = v + 1 WHERE k = 'versao'"));
    st.push(env.DB.prepare("SELECT v FROM meta WHERE k = 'versao'"));
    const res = await env.DB.batch(st);
    return json({ v: res[res.length - 1].results[0].v });
  }

  if (rota === 'senha' && m === 'POST') {
    const b = await corpo(req), nova = String(b.nova || '');
    if (!(await confere(String(b.atual || ''), eu.senha))) throw new Erro(403, 'Senha atual incorreta.');
    if (nova.length < 6) throw new Erro(400, 'A nova senha precisa ter ao menos 6 caracteres.');
    const t = await sha256(cookieDe(req, 'b2s'));
    await env.DB.batch([
      env.DB.prepare('UPDATE usuarios SET senha = ? WHERE id = ?').bind(await hashSenha(nova, env), eu.id),
      env.DB.prepare('DELETE FROM sessoes WHERE user_id = ? AND token <> ?').bind(eu.id, t)
    ]);
    return json({ ok: true });
  }

  if (rota === 'acesso' && m === 'POST') {
    if (!ehAdmin(eu)) throw new Erro(403, 'Somente o administrador gerencia acessos.');
    const b = await corpo(req), id = String(b.id || '');
    const nome = String(b.nome || '').trim(), login = String(b.login || '').trim().toLowerCase(), senha = String(b.senha || '');
    const perfil = b.perfil === 'admin' ? 'admin' : 'equipe', ativo = b.ativo === false || b.ativo === 0 ? 0 : 1, teamId = String(b.teamId || '').slice(0, 80);
    if (!nome) throw new Erro(400, 'Informe o nome.');
    if (!LOGIN_RE.test(login)) throw new Erro(400, 'O usuário precisa ter 3 ou mais caracteres, sem espaços ou acentos (letras, números, ponto, hífen, sublinhado ou e-mail).');
    const dup = await env.DB.prepare('SELECT id FROM usuarios WHERE login = ? AND id <> ?').bind(login, id).first();
    if (dup) throw new Erro(409, `Já existe um acesso com o usuário “${login}”. Escolha outro usuário.`);
    if (senha && senha.length < 6) throw new Erro(400, 'A senha precisa ter ao menos 6 caracteres.');
    if (!id) {
      if (senha.length < 6) throw new Erro(400, 'Defina uma senha com ao menos 6 caracteres.');
      const nid = novoId();
      await env.DB.prepare('INSERT INTO usuarios (id, login, nome, perfil, ativo, team_id, senha, criado) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        .bind(nid, login, nome, perfil, ativo, teamId || null, await hashSenha(senha, env), new Date().toISOString().slice(0, 10)).run();
      return json({ user: pub(await env.DB.prepare('SELECT * FROM usuarios WHERE id = ?').bind(nid).first()) });
    }
    const velho = await env.DB.prepare('SELECT * FROM usuarios WHERE id = ?').bind(id).first();
    if (!velho) throw new Erro(404, 'Acesso não encontrado.');
    if ((perfil !== 'admin' || !ativo) && (await nAdminsAtivos(env, id)) === 0) throw new Erro(400, 'É preciso manter ao menos um administrador ativo.');
    const st = [env.DB.prepare('UPDATE usuarios SET nome = ?, login = ?, perfil = ?, ativo = ?, team_id = ? WHERE id = ?').bind(nome, login, perfil, ativo, teamId || null, id)];
    if (senha) st.push(env.DB.prepare('UPDATE usuarios SET senha = ? WHERE id = ?').bind(await hashSenha(senha, env), id));
    if (!ativo || senha) {
      const manter = id === eu.id ? await sha256(cookieDe(req, 'b2s')) : '';
      st.push(env.DB.prepare('DELETE FROM sessoes WHERE user_id = ? AND token <> ?').bind(id, manter));
    }
    await env.DB.batch(st);
    return json({ user: pub(await env.DB.prepare('SELECT * FROM usuarios WHERE id = ?').bind(id).first()) });
  }

  if (rota === 'acesso/excluir' && m === 'POST') {
    if (!ehAdmin(eu)) throw new Erro(403, 'Somente o administrador gerencia acessos.');
    const id = String((await corpo(req)).id || '');
    if (id === eu.id) throw new Erro(400, 'Você não pode excluir o próprio acesso.');
    const u = await env.DB.prepare('SELECT * FROM usuarios WHERE id = ?').bind(id).first();
    if (!u) throw new Erro(404, 'Acesso não encontrado.');
    if (u.perfil === 'admin' && u.ativo && (await nAdminsAtivos(env, id)) === 0) throw new Erro(400, 'É preciso manter ao menos um administrador ativo.');
    await env.DB.batch([
      env.DB.prepare('DELETE FROM sessoes WHERE user_id = ?').bind(id),
      env.DB.prepare('DELETE FROM usuarios WHERE id = ?').bind(id)
    ]);
    return json({ ok: true });
  }

  throw new Erro(404, 'Rota não encontrada.');
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) {
      if (req.method !== 'GET' && req.method !== 'HEAD') return new Response('Método não permitido', { status: 405, headers: SEG });
      if (url.pathname === '/' || url.pathname === '/index.html') {
        return new Response(req.method === 'HEAD' ? null : PAGINA, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', ...SEG } });
      }
      return new Response('Não encontrado', { status: 404, headers: SEG });
    }
    try { return await api(req, env, url); }
    catch (e) {
      if (e instanceof Erro) return json({ erro: e.message }, e.status);
      console.error('erro', e && e.stack || e);
      return json({ erro: 'Erro interno no servidor.' }, 500);
    }
  }
};
