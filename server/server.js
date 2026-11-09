// API di ricezione dei report xyre.ac (Node.js >= 18, nessuna dipendenza).
//
//   GET  /v1/challenge  -> { "nonce": "..." }           nonce monouso, valido 2 minuti
//   POST /v1/report     -> corpo binario cifrato         ECDH P-256 effimero + AES-256-GCM
//
// Il report viene decifrato con la chiave privata, validato (nonce, orario), salvato su disco
// e inoltrato al webhook. L'URL del webhook sta solo qui: non è mai nel client.
//
// Variabili d'ambiente:
//   WEBHOOK_URL              webhook di destinazione (formato Discord)          [obbligatoria]
//   PORT                     porta di ascolto                                   [8787]
//   BIND                     indirizzo di ascolto                               [127.0.0.1]
//   PRIVATE_KEY_FILE         chiave privata generata da keygen.js               [./private_key.pem]
//   REPORT_DIR               cartella dove salvare i report completi            [./reports]
//   ALLOWED_SCANNER_SHA256   hash degli xyre.exe ufficiali, separati da virgola (facoltativo)
//   TRUST_PROXY              "1" se dietro reverse proxy (usa X-Forwarded-For per il rate limit)
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// le variabili si possono anche mettere in un file .env accanto a server.js (CHIAVE=valore, una per riga)
const envFile = path.join(__dirname, '.env');
if (fs.existsSync(envFile)) {
  for (const line of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2];
  }
}

const PORT = parseInt(process.env.PORT || '8787', 10);
const BIND = process.env.BIND || '127.0.0.1';
const WEBHOOK_URL = process.env.WEBHOOK_URL || '';
const REPORT_DIR = process.env.REPORT_DIR || path.join(__dirname, 'reports');
const ALLOWED = (process.env.ALLOWED_SCANNER_SHA256 || '').toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
const TRUST_PROXY = process.env.TRUST_PROXY === '1';

const MAX_BODY = 4 * 1024 * 1024;
const NONCE_TTL_MS = 120000;
const MAX_CLOCK_SKEW_S = 600;
const RATE_LIMIT = 30;            // richieste al minuto per IP

// ── chiavi ──
const privateKey = crypto.createPrivateKey(fs.readFileSync(process.env.PRIVATE_KEY_FILE || path.join(__dirname, 'private_key.pem')));
const jwk = privateKey.export({ format: 'jwk' });
const ecdh = crypto.createECDH('prime256v1');
ecdh.setPrivateKey(Buffer.from(jwk.d, 'base64url'));
const serverPub = ecdh.getPublicKey();      // 65 byte, non compresso

fs.mkdirSync(REPORT_DIR, { recursive: true });

// ── nonce monouso e rate limit (in memoria) ──
const nonces = new Map();
const hits = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [n, exp] of nonces) if (exp < now) nonces.delete(n);
  hits.clear();
}, 60000).unref();

function clientIp(req) {
  // si prende l'ULTIMO indirizzo: è quello aggiunto dal nostro proxy; i precedenti li può inventare il client
  if (TRUST_PROXY && req.headers['x-forwarded-for']) return String(req.headers['x-forwarded-for']).split(',').pop().trim();
  return req.socket.remoteAddress || '?';
}
function rateLimited(ip) {
  const n = (hits.get(ip) || 0) + 1;
  hits.set(ip, n);
  return n > RATE_LIMIT;
}

function decrypt(body) {
  // "ACS1" | ephPub(65) | iv(12) | tag(16) | ciphertext
  if (body.length < 4 + 65 + 12 + 16 + 2 || body.subarray(0, 4).toString('latin1') !== 'ACS1') throw new Error('formato');
  const header = body.subarray(0, 69), ephPub = body.subarray(4, 69);
  const iv = body.subarray(69, 81), tag = body.subarray(81, 97), ct = body.subarray(97);
  const shared = ecdh.computeSecret(ephPub);                                   // lancia se il punto non è sulla curva
  const key = crypto.createHash('sha256').update(shared).update(ephPub).update(serverPub).digest();
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAAD(header);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);                             // lancia se manomesso
}

const SEV = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
function validate(report) {
  if (typeof report !== 'object' || !report || !Array.isArray(report.findings)) throw new Error('struttura');
  if (typeof report.nonce !== 'string' || !nonces.has(report.nonce)) throw new Error('nonce');
  const exp = nonces.get(report.nonce);
  nonces.delete(report.nonce);                                                 // monouso: niente replay
  if (exp < Date.now()) throw new Error('nonce scaduto');
  if (Math.abs(Date.now() / 1000 - Number(report.timestamp)) > MAX_CLOCK_SKEW_S) throw new Error('orario');
  // il verdetto si ricalcola qui: non ci si fida di quello dichiarato dal client
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of report.findings) if (f && counts[f.severity] !== undefined) counts[f.severity]++;
  const verdict = counts.CRITICAL ? 'DETECTED' : counts.HIGH ? 'HIGH_RISK' : counts.MEDIUM ? 'SUSPICIOUS' : 'CLEAN';
  const official = ALLOWED.length === 0 ? null : ALLOWED.includes(String(report.scanner_sha256 || '').toLowerCase());
  return { counts, verdict, official };
}

const clip = (s, n) => { s = String(s ?? ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

async function forward(report, meta, ip, file) {
  if (!WEBHOOK_URL) return;
  const top = report.findings
    .filter(f => SEV[f.severity] >= 2)
    .sort((a, b) => SEV[b.severity] - SEV[a.severity])
    .slice(0, 12)
    .map(f => `**[${f.severity}] ${clip(f.category, 20)}** — ${clip(f.title, 150)}`)
    .join('\n');
  const color = { DETECTED: 0xb00020, HIGH_RISK: 0xe65100, SUSPICIOUS: 0xf9a825, CLEAN: 0x2e7d32 }[meta.verdict];
  const fields = [
    { name: 'Giocatore', value: clip(report.player || '—', 100), inline: true },
    { name: 'PC', value: clip(report.host || '—', 100), inline: true },
    { name: 'IP', value: clip(ip, 60), inline: true },
    { name: 'Conteggi', value: `CRITICAL ${meta.counts.CRITICAL} · HIGH ${meta.counts.HIGH} · MEDIUM ${meta.counts.MEDIUM} · LOW ${meta.counts.LOW}`, inline: false },
    { name: 'HWID', value: ['tpm_ek', 'smbios_uuid', 'machine_guid'].map(k => `${k.split('_')[0]} \`${clip(report.hwid?.[k] || '—', 13)}\``).join(' · ') +
        (report.hwid?.generic_serials ? ' · ⚠ seriali generici' : ''), inline: false },
    { name: 'Processo', value: clip(report.target?.path || 'solo sistema', 300), inline: false },
    { name: 'Scanner', value: `${report.elevated ? 'amministratore' : 'NON amministratore (controlli ridotti)'}` +
        (meta.official === null ? '' : meta.official ? ' · build ufficiale' : ' · ⚠ BUILD NON RICONOSCIUTA'), inline: false },
  ];
  const payload = {
    username: 'xyre.ac',
    embeds: [{ title: `Verdetto: ${meta.verdict}`, color, description: clip(top || 'Nessun rilevamento di rilievo.', 3900), fields,
               footer: { text: `report completo: ${path.basename(file)}` }, timestamp: new Date().toISOString() }],
  };
  const r = await fetch(WEBHOOK_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload), signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error(`webhook HTTP ${r.status}`);
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store' });
  res.end(body);
}

const server = http.createServer((req, res) => {
  const ip = clientIp(req);
  if (rateLimited(ip)) return send(res, 429, { ok: false });

  if (req.method === 'GET' && req.url === '/v1/challenge') {
    if (nonces.size > 50000) return send(res, 503, { ok: false });
    const nonce = crypto.randomBytes(24).toString('hex');
    nonces.set(nonce, Date.now() + NONCE_TTL_MS);
    return send(res, 200, { nonce });
  }

  if (req.method === 'POST' && req.url === '/v1/report') {
    const chunks = []; let size = 0, aborted = false;
    req.on('data', c => {
      size += c.length;
      if (size > MAX_BODY) { aborted = true; send(res, 413, { ok: false }); req.destroy(); } else chunks.push(c);
    });
    req.on('end', async () => {
      if (aborted) return;
      let report, meta;
      try {
        report = JSON.parse(decrypt(Buffer.concat(chunks)).toString('utf8'));
        meta = validate(report);
      } catch (e) {
        console.warn(`[${new Date().toISOString()}] report rifiutato da ${ip}: ${e.message}`);
        return send(res, 400, { ok: false });          // risposta identica per ogni errore: nessun indizio a chi prova
      }
      const safeHost = String(report.host || 'pc').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 40);
      const file = path.join(REPORT_DIR, `${new Date().toISOString().replace(/[:.]/g, '-')}_${safeHost}_${meta.verdict}.json`);
      fs.writeFileSync(file, JSON.stringify({ received_from: ip, server_verdict: meta.verdict, official_build: meta.official, ...report }, null, 2));
      console.log(`[${new Date().toISOString()}] ${meta.verdict} da ${ip} (${report.player || '-'} @ ${report.host || '-'}) -> ${path.basename(file)}`);
      send(res, 200, { ok: true });
      try { await forward(report, meta, ip, file); } catch (e) { console.error('inoltro al webhook fallito:', e.message); }
    });
    return;
  }
  send(res, 404, { ok: false });
});

server.requestTimeout = 20000;
server.headersTimeout = 10000;
server.listen(PORT, BIND, () => {
  console.log(`xyre.ac API in ascolto su http://${BIND}:${PORT}  (webhook ${WEBHOOK_URL ? 'configurato' : 'NON configurato'})`);
});
