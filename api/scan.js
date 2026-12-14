// SombraScan — motor de análise passiva de segurança (Vercel Function)
// Testes determinísticos, somente leitura, com proteção anti-SSRF.
const dns = require('dns').promises;
const https = require('https');
const http = require('http');

const TIMEOUT_MS = 8000;
const MAX_BODY = 512 * 1024;

function ipIsPrivate(ip) {
  if (!ip) return true;
  if (ip.includes(':')) {
    const v = ip.toLowerCase();
    return v === '::1' || v.startsWith('fe80:') || v.startsWith('fc') || v.startsWith('fd') || v === '::';
  }
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(isNaN)) return true;
  const [a, b] = p;
  return a === 10 || a === 127 || a === 0 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224;
}

async function assertPublicHost(hostname) {
  const host = hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Destino interno bloqueado.');
  }
  let addrs;
  try {
    addrs = await dns.lookup(hostname, { all: true });
  } catch {
    throw new Error('Não foi possível resolver o domínio informado.');
  }
  if (!addrs.length) throw new Error('Domínio sem endereço resolvível.');
  for (const a of addrs) {
    if (ipIsPrivate(a.address)) throw new Error('Destino interno bloqueado.');
  }
  return addrs[0].address;
}

function fetchRaw(urlObj, { method = 'GET', maxRedirects = 0 } = {}) {
  return new Promise(async (resolve, reject) => {
    try { await assertPublicHost(urlObj.hostname); } catch (e) { return reject(e); }
    const lib = urlObj.protocol === 'https:' ? https : http;
    const req = lib.request(urlObj, {
      method,
      timeout: TIMEOUT_MS,
      headers: {
        'User-Agent': 'SombraScan/1.0 (+https://www.instagram.com/sombra0869)',
        'Accept': 'text/html,application/xhtml+xml,*/*',
      },
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size <= MAX_BODY) chunks.push(c);
      });
      res.on('end', async () => {
        const status = res.statusCode || 0;
        if ([301, 302, 303, 307, 308].includes(status) && res.headers.location && maxRedirects > 0) {
          let next;
          try { next = new URL(res.headers.location, urlObj); } catch { return reject(new Error('Redirecionamento inválido.')); }
          if (!['http:', 'https:'].includes(next.protocol)) return reject(new Error('Redirecionamento para protocolo não permitido.'));
          try {
            const inner = await fetchRaw(next, { method: 'GET', maxRedirects: maxRedirects - 1 });
            inner.redirectChain = [...(inner.redirectChain || []), { from: urlObj.href, status }];
            return resolve(inner);
          } catch (e) { return reject(e); }
        }
        resolve({
          status,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
          finalUrl: urlObj.href,
          cert: res.socket && res.socket.getPeerCertificate ? res.socket.getPeerCertificate() : null,
          redirectChain: [],
        });
      });
    });
    req.on('timeout', () => { req.destroy(new Error('Tempo esgotado ao acessar o site.')); });
    req.on('error', reject);
    req.end();
  });
}

function check(id, label, status, evidence, why, fix, weight) {
  return { id, label, status, evidence, why, fix, weight };
}

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Método não permitido.' });

  let input = '';
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    input = String(body.url || '').trim();
  } catch { return res.status(400).json({ error: 'Pedido inválido.' }); }
  if (!input) return res.status(400).json({ error: 'Informe um link para analisar.' });
  if (!/^https?:\/\//i.test(input)) input = 'https://' + input;

  let target;
  try { target = new URL(input); } catch { return res.status(400).json({ error: 'Link inválido.' }); }
  if (!['http:', 'https:'].includes(target.protocol)) return res.status(400).json({ error: 'Apenas links http/https.' });
  if (target.port && !['80', '443'].includes(target.port)) return res.status(400).json({ error: 'Porta não permitida.' });

  try { await assertPublicHost(target.hostname); }
  catch (e) { return res.status(400).json({ error: e.message }); }

  const checks = [];
  let main = null, httpProbe = null;
  try {
    main = await fetchRaw(target, { maxRedirects: 3 });
  } catch (e) {
    return res.status(200).json({ ok: false, error: 'Não foi possível acessar o site: ' + e.message });
  }
  const finalUrl = new URL(main.finalUrl);
  const h = main.headers || {};

  // 1. HTTPS
  const isHttps = finalUrl.protocol === 'https:';
  checks.push(check('https', 'Conexão HTTPS', isHttps ? 'ok' : 'fail',
    isHttps ? 'O site responde em HTTPS.' : 'A página final não usa HTTPS.',
    'Sem HTTPS, dados podem ser interceptados no caminho.',
    'Ative um certificado TLS e force HTTPS em todo o site.', 12));

  // 2. Certificado
  if (isHttps && main.cert && main.cert.valid_to) {
    const exp = new Date(main.cert.valid_to);
    const days = Math.floor((exp - Date.now()) / 86400000);
    checks.push(check('cert', 'Certificado digital', days >= 0 ? 'ok' : 'fail',
      `Emissor: ${main.cert.issuer && (main.cert.issuer.O || main.cert.issuer.CN) || 'n/d'} • Válido até ${exp.toLocaleDateString('pt-BR')} (${days} dias).`,
      'Certificado vencido ou inválido gera alerta no navegador e derruba a confiança.',
      'Renove o certificado (Let\'s Encrypt é gratuito) e automatize a renovação.', 8));
  } else if (isHttps) {
    checks.push(check('cert', 'Certificado digital', 'unverified',
      'Não foi possível ler os detalhes do certificado nesta análise.',
      'Certificado vencido ou inválido gera alerta no navegador e derruba a confiança.',
      'Verifique emissor e validade do certificado no painel da hospedagem.', 8));
  }

  // 3. Redirecionamento HTTP -> HTTPS
  try {
    const httpUrl = new URL(target.href); httpUrl.protocol = 'http:';
    httpProbe = await fetchRaw(httpUrl, { maxRedirects: 0 });
    const loc = httpProbe.headers.location || '';
    const redirects = [301, 302, 303, 307, 308].includes(httpProbe.status) && loc.startsWith('https:');
    checks.push(check('redirect', 'Redirecionamento HTTP → HTTPS', redirects ? 'ok' : 'fail',
      redirects ? `HTTP responde ${httpProbe.status} para ${loc}.` : `HTTP respondeu ${httpProbe.status} sem redirecionar para HTTPS.`,
      'Quem acessa pelo endereço sem HTTPS precisa cair direto na versão segura.',
      'Configure o redirecionamento permanente (301) de HTTP para HTTPS no servidor.', 10));
  } catch {
    checks.push(check('redirect', 'Redirecionamento HTTP → HTTPS', 'unverified',
      'Não foi possível testar a versão HTTP do endereço.',
      'Quem acessa pelo endereço sem HTTPS precisa cair direto na versão segura.',
      'Configure o redirecionamento permanente (301) de HTTP para HTTPS no servidor.', 10));
  }

  // 4-9. Cabeçalhos de segurança
  const headerChecks = [
    ['content-security-policy', 'Content-Security-Policy', 'Define de onde a página pode carregar scripts e recursos; é a principal defesa contra injeção de código (XSS).', 'Publique uma política CSP começando restritiva e ajuste ao seu site.', 12],
    ['strict-transport-security', 'Strict-Transport-Security (HSTS)', 'Obriga o navegador a usar sempre HTTPS, mesmo se a pessoa digitar o endereço sem o cadeado.', 'Adicione o cabeçalho HSTS com max-age de pelo menos 6 meses.', 8],
    ['x-content-type-options', 'X-Content-Type-Options', 'Impede o navegador de "adivinhar" o tipo dos arquivos, bloqueando uma classe de ataques.', 'Envie X-Content-Type-Options: nosniff.', 6],
    ['x-frame-options', 'Proteção contra clickjacking (X-Frame-Options / frame-ancestors)', 'Impede que seu site seja embutido em páginas de terceiros para enganar cliques.', 'Envie X-Frame-Options: SAMEORIGIN ou frame-ancestors na CSP.', 6],
    ['referrer-policy', 'Referrer-Policy', 'Controla quanta informação do endereço vaza ao clicar para outros sites.', 'Envie Referrer-Policy: strict-origin-when-cross-origin.', 4],
    ['permissions-policy', 'Permissions-Policy', 'Limita o acesso do site a câmera, microfone e localização apenas ao necessário.', 'Envie uma Permissions-Policy desligando o que o site não usa.', 4],
  ];
  for (const [key, label, why, fix, weight] of headerChecks) {
    let present = h[key];
    if (key === 'x-frame-options' && !present) {
      const csp = h['content-security-policy'] || '';
      if (/frame-ancestors/i.test(csp)) present = 'frame-ancestors (via CSP)';
    }
    checks.push(check(key, label, present ? 'ok' : 'fail',
      present ? `Encontrado: ${String(present).slice(0, 160)}` : 'Cabeçalho ausente na resposta.',
      why, fix, weight));
  }

  // 10. Cookies
  const cookies = h['set-cookie'] || [];
  if (cookies.length) {
    const details = cookies.map((c) => {
      const name = c.split('=')[0];
      const flags = [/;\s*secure/i.test(c) ? 'Secure' : 'sem Secure', /;\s*httponly/i.test(c) ? 'HttpOnly' : 'sem HttpOnly', /;\s*samesite/i.test(c) ? 'SameSite' : 'sem SameSite'];
      return `${name}: ${flags.join(', ')}`;
    });
    const allGood = cookies.every((c) => /;\s*secure/i.test(c) && /;\s*httponly/i.test(c));
    checks.push(check('cookies', 'Cookies com proteções', allGood ? 'ok' : 'warn',
      details.join(' • ').slice(0, 300),
      'Cookies sem Secure e HttpOnly podem ser roubados e usados para invadir contas.',
      'Marque os cookies de sessão com Secure, HttpOnly e SameSite=Lax ou Strict.', 8));
  } else {
    checks.push(check('cookies', 'Cookies com proteções', 'ok',
      'A página inicial não define cookies.',
      'Cookies sem Secure e HttpOnly podem ser roubados e usados para invadir contas.',
      'Quando usar cookies de sessão, marque Secure, HttpOnly e SameSite.', 8));
  }

  // 11. Arquivos sensíveis expostos
  const probes = [
    ['/.env', (b) => /(^|\n)\s*[A-Z0-9_]+\s*=\s*.+/m.test(b) && /(KEY|SECRET|PASSWORD|TOKEN|DATABASE|DB_)/i.test(b)],
    ['/.git/config', (b) => /\[core\]|\[remote/i.test(b)],
    ['/wp-config.php.bak', (b) => /DB_PASSWORD|DB_NAME/i.test(b)],
  ];
  let exposed = [], probeFailed = false;
  for (const [path, match] of probes) {
    try {
      const u = new URL(finalUrl.origin + path);
      const r = await fetchRaw(u, { maxRedirects: 0 });
      if (r.status === 200 && match(r.body || '')) exposed.push(path);
    } catch { probeFailed = true; }
  }
  checks.push(check('files', 'Arquivos sensíveis expostos',
    exposed.length ? 'fail' : (probeFailed ? 'unverified' : 'ok'),
    exposed.length ? `Exposto(s): ${exposed.join(', ')}` : 'Nenhum arquivo sensível confirmado como exposto (.env, .git/config, wp-config.php.bak).',
    'Um .env ou .git público entrega senhas e o código inteiro do site.',
    'Bloqueie o acesso público a arquivos de configuração e remova o .git do servidor.', 12));

  // 12. Conteúdo misto
  if (isHttps) {
    const mixed = /(src|href)\s*=\s*["']http:\/\//i.test(main.body || '');
    checks.push(check('mixed', 'Conteúdo misto', mixed ? 'warn' : 'ok',
      mixed ? 'A página HTTPS referencia recursos em HTTP.' : 'Nenhum recurso HTTP encontrado no código inicial da página.',
      'Recurso carregado sem HTTPS dentro de página segura enfraquece a proteção e gera alertas.',
      'Troque todos os recursos para HTTPS.', 4));
  }

  // 13. Versão de tecnologia exposta
  const serverHdr = h['server'] || h['x-powered-by'] || '';
  const versionExposed = /\d+\.\d+/.test(String(serverHdr));
  checks.push(check('server', 'Versão de tecnologia exposta', versionExposed ? 'warn' : 'ok',
    serverHdr ? `Cabeçalho de servidor: ${String(serverHdr).slice(0, 120)}` : 'Nenhum cabeçalho de servidor com versão encontrado.',
    'Anunciar a versão exata do servidor facilita a vida de quem procura uma falha conhecida daquela versão.',
    'Oculte a versão nos cabeçalhos Server e X-Powered-By.', 6));

  // Nota
  const totalWeight = checks.reduce((s, c) => s + c.weight, 0);
  const earned = checks.reduce((s, c) => s + (c.status === 'ok' ? c.weight : c.status === 'warn' ? c.weight * 0.5 : c.status === 'unverified' ? c.weight * 0.5 : 0), 0);
  const score = Math.round((earned / totalWeight) * 100);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return res.status(200).json({
    ok: true,
    url: target.href,
    finalUrl: main.finalUrl,
    checkedAt: new Date().toISOString(),
    score, grade, checks,
  });
};
