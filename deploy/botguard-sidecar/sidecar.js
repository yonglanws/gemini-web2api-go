#!/usr/bin/env node
// BotGuard live-mint sidecar for gemini-web2api on .54 (Node 22 built-ins only).
// - Anonymous (no Google account, no cookies, never kicked by RotateCookies).
// - Uses dedicated mihomo Selector group BG-MINT on local port 7921, pins a bridge-capable exit node
//   (some Google anonymous-shell variants omit botguardBridge registration on certain exit IPs).
// - Waits for globalThis['__bbxboq-bard-web']['botguardBridge'] on https://gemini.google.com/app, verifies one
//   attestTurn, then caches the bridge object in page memory and serves fresh per-prompt tokens via HTTP.
// - attestTurn is pure local BotGuard VM computation: ~0.3-0.5s first call, ~ms per token, ZERO Gemini quota.
//   Once cached in page memory it keeps working without reloading the page.
// - Also writes /data/botguard_tokens.json backup pool on ready and every 20 min for fallback.
'use strict';
const http = require('http');
const fs = require('fs');
const { spawn, execSync } = require('child_process');

const PORT = Number(process.env.BG_SIDECAR_PORT || 18299);
const BIND = process.env.BG_SIDECAR_BIND || '0.0.0.0';
const CHROMIUM = process.env.BG_CHROMIUM || '/usr/bin/chromium';
const CDP_PROXY = process.env.BG_PROXY || 'http://127.0.0.1:7921';
const MIHOMO_API = process.env.MIHOMO_API || 'http://127.0.0.1:9090';
const BG_GROUP = process.env.BG_MIHOMO_GROUP || 'BG-MINT';
const CANDIDATE_NODES = (process.env.BG_MINT_NODES || [
  '🇭🇰香港高速04|BGP|CMCU',
  '🇭🇰香港高速03|BGP|CMCU',
  '🇸🇬新加坡高速02|BGP|CTCUCM',
  '🇯🇵日本高速01|BGP|CUCM',
  '🇯🇵日本高速02|BGP|CUCM',
].join(',')).split(',').map(s => s.trim()).filter(Boolean);
const POOL_OUT = process.env.BG_POOL_OUT || '/vol2/1000/gemini-web2api/data/botguard_tokens.json';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36';

const sleep = ms => new Promise(r => setTimeout(r, ms));
const log = (...a) => console.log(new Date().toISOString(), ...a);
let lastNode = null;
let cur = null;
let launching = null;
process.on('uncaughtException', e => { log('uncaughtException (kept alive):', e && e.message ? e.message : String(e)); });

async function pinNode(name) {
  try {
    const r = await fetch(`${MIHOMO_API}/proxies/${encodeURIComponent(BG_GROUP)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    });
    return r.status === 204 || r.ok;
  } catch (e) {
    log('pinNode failed (continuing with current group node):', e.message);
    return false;
  }
}

async function waitForJson(url, timeoutMs = 30000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try { const r = await fetch(url); if (r.ok) return await r.json(); } catch (e) {}
    await sleep(300);
  }
  throw new Error('CDP not ready: ' + url);
}

function cdpClient(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let id = 0; const pending = new Map();
    ws.addEventListener('message', ev => {
      try {
        const m = JSON.parse(typeof ev.data === 'string' ? ev.data : ev.data.toString());
        if (m.id && pending.has(m.id)) {
          const p = pending.get(m.id); pending.delete(m.id);
          if (m.error) p.rej(new Error(JSON.stringify(m.error))); else p.res(m.result);
        }
      } catch (e) {}
    });
    ws.addEventListener('open', () => resolve({
      send(method, params = {}, timeoutMs = 20000) {
        return new Promise((res, rej) => {
          const i = ++id;
          const t = setTimeout(() => { pending.delete(i); rej(new Error('cdp timeout ' + method)); }, timeoutMs);
          pending.set(i, { res: v => { clearTimeout(t); res(v); }, rej: e => { clearTimeout(t); rej(e); } });
          ws.send(JSON.stringify({ id: i, method, params }));
        });
      },
      close() { try { ws.close(); } catch (e) {} },
    }));
    ws.addEventListener('error', () => reject(new Error('ws error')));
  });
}

async function evalJs(client, expr, timeoutMs = 20000) {
  const r = await client.send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true }, timeoutMs);
  if (r && r.exceptionDetails) throw new Error('js exc: ' + JSON.stringify(r.exceptionDetails).slice(0, 200));
  return r && r.result ? r.result.value : undefined;
}

async function killBrowser(b) {
  if (!b) return;
  try { b.client && b.client.close(); } catch (e) {}
  try { process.kill(-b.proc.pid, 'SIGKILL'); } catch (e) {}
  try { execSync(`pkill -9 -f ${JSON.stringify(b.tmpdir)}`, { stdio: 'ignore' }); } catch (e) {}
  await sleep(500);
  try { fs.rmSync(b.tmpdir, { recursive: true, force: true }); } catch (e) {}
}

async function launchOnNode(nodeName, timeoutMs = 22000) {
  await pinNode(nodeName);
  const tmpdir = fs.mkdtempSync('/tmp/bgsidecar_');
  const cdpPort = 21000 + Math.floor(Math.random() * 10000);
  const args = [
    `--user-data-dir=${tmpdir}`, '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--disable-quic',
    `--remote-debugging-port=${cdpPort}`, '--remote-allow-origins=*', '--no-first-run', '--no-default-browser-check',
    '--disable-sync', '--disable-extensions', '--mute-audio', '--lang=en-US',
    '--disable-blink-features=AutomationControlled', `--user-agent=${UA}`, '--window-size=1280,900',
    `--proxy-server=${CDP_PROXY}`, 'about:blank',
  ];
  const proc = spawn('xvfb-run', ['-a', '-s', '-screen 0 1280x900x24', CHROMIUM, ...args], { stdio: 'ignore', detached: true });
  const b = { proc, client: null, tmpdir, nodeName };
  const t0 = Date.now();
  try {
    await waitForJson(`http://127.0.0.1:${cdpPort}/json/version`, 30000);
    const ver = await (await fetch(`http://127.0.0.1:${cdpPort}/json/version`)).json();
    const list = await waitForJson(`http://127.0.0.1:${cdpPort}/json/list`, 10000);
    const target = list.find(t => t.type === 'page') || list[0];
    b.client = await cdpClient(target.webSocketDebuggerUrl);
    await b.client.send('Page.enable');
    await b.client.send('Runtime.enable');
    await b.client.send('Page.navigate', { url: 'https://gemini.google.com/app' });
    while (Date.now() - t0 < timeoutMs) {
      await sleep(800);
      const has = await evalJs(b.client, `!!(globalThis['__bbxboq-bard-web'] && globalThis['__bbxboq-bard-web']['botguardBridge'])`, 5000).catch(() => false);
      if (!has) continue;
      const probe = await evalJs(b.client, `(async () => {
        try {
          const bridge = globalThis['__bbxboq-bard-web']['botguardBridge'];
          const r = await bridge.attestTurn({ queryText: 'warmup', conversationId: '', parentRequestId: '', parentResponseId: '' });
          if (r && r.botguardResponse) { window.__bgBridge = bridge; return { ok: true, len: r.botguardResponse.length }; }
          return { ok: false, err: 'no botguardResponse' };
        } catch (e) { return { ok: false, err: String(e).slice(0, 120) }; }
      })()`, 15000).catch(e => ({ ok: false, err: e.message }));
      if (probe && probe.ok) {
        log(`bridge READY on node [${nodeName}] in ${Date.now() - t0}ms`, JSON.stringify(probe));
        cur = b;
        writePoolSnapshot().catch(() => {});
        return b;
      }
    }
    log(`node [${nodeName}] no working bridge in ${Math.round((Date.now() - t0) / 1000)}s, trying next candidate`);
    await killBrowser(b);
    return null;
  } catch (e) {
    log(`node [${nodeName}] launch error: ${e.message}`);
    await killBrowser(b);
    return null;
  }
}

async function launchLoop() {
  const order = lastNode
    ? [lastNode, ...CANDIDATE_NODES.filter(n => n !== lastNode)]
    : CANDIDATE_NODES;
  for (let pass = 0; pass < 3; pass++) {
    for (const nodeName of order) {
      const b = await launchOnNode(nodeName);
      if (b) { lastNode = nodeName; return b; }
    }
    await sleep(5000);
  }
  throw new Error('no candidate node produced botguardBridge');
}

async function ensureBrowser() {
  if (cur) return cur;
  if (!launching) launching = launchLoop().finally(() => { launching = null; });
  return launching;
}

let queueTail = Promise.resolve();
function enqueue(fn) {
  const run = queueTail.then(fn, fn);
  queueTail = run.catch(() => {});
  return run;
}

async function mintOne(text) {
  return enqueue(async () => {
    const t0 = Date.now();
    const b = await ensureBrowser();
    const expr = `(async () => {
      try {
        const r = await window.__bgBridge.attestTurn({ queryText: ${JSON.stringify(String(text || '').slice(0, 200000))}, conversationId: '', parentRequestId: '', parentResponseId: '' });
        return (r && r.botguardResponse) ? { bg: r.botguardResponse, salt: r.botguardSalt || '' } : { err: 'empty response' };
      } catch (e) { return { err: String(e).slice(0, 160) }; }
    })()`;
    const val = await evalJs(b.client, expr, 10000).catch(e => ({ err: e.message }));
    if (!val || val.err || !val.bg) {
      log('mint failed, recycling browser:', val && val.err);
      if (cur === b) cur = null;
      await killBrowser(b);
      ensureBrowser().catch(() => {});
      throw new Error('bridge temporarily recycling: ' + (val && val.err ? val.err : 'unknown'));
    }
    val.ms = Date.now() - t0;
    return val;
  });
}

async function writePoolSnapshot() {
  try {
    const b = cur;
    if (!b) return;
    const val = await evalJs(b.client, `(async () => {
      const out = [];
      for (let i = 0; i < 20; i++) {
        try {
          const r = await window.__bgBridge.attestTurn({ queryText: 'pool-' + i, conversationId: '', parentRequestId: '', parentResponseId: '' });
          if (r && r.botguardResponse) out.push({ bg: r.botguardResponse, salt: r.botguardSalt });
        } catch (e) {}
      }
      return out;
    })()`, 15000);
    if (val && val.length >= 10) {
      fs.writeFileSync(POOL_OUT + '.sidecar.tmp', JSON.stringify({ updated_at: new Date().toISOString(), tokens: val }), { mode: 0o644 });
      fs.renameSync(POOL_OUT + '.sidecar.tmp', POOL_OUT);
      try { fs.chownSync(POOL_OUT, 65532, 65532); } catch (e) {}
      fs.chmodSync(POOL_OUT, 0o644);
      log('pool snapshot written:', val.length);
    }
  } catch (e) {}
}

// Watchdog: verify cached bridge object still has attestTurn (without touching proxies/DOM globals)
setInterval(async () => {
  if (!cur || launching) return;
  const b = cur;
  try {
    const ok = await evalJs(b.client, `!!(window.__bgBridge && typeof window.__bgBridge.attestTurn === 'function')`, 5000);
    if (!ok) throw new Error('bridge missing');
  } catch (e) {
    if (cur === b) {
      log('watchdog: cached bridge gone, recycling browser');
      cur = null;
      await killBrowser(b);
      ensureBrowser().catch(err => log('watchdog relaunch failed:', err.message));
    }
  }
}, 30000).unref();
setInterval(() => { writePoolSnapshot(); }, 20 * 60 * 1000).unref();

const server = http.createServer(async (req, res) => {
  res.setHeader('Content-Type', 'application/json');
  if (req.method === 'GET' && (req.url === '/health' || req.url === '/healthz')) {
    if (!cur && !launching) ensureBrowser().catch(e => log('health-triggered launch failed:', e.message));
    res.writeHead(cur ? 200 : 503);
    res.end(JSON.stringify({ ok: true, ready: !!cur, node: cur ? cur.nodeName : null }));
    return;
  }
  if (req.method === 'POST' && req.url === '/mint') {
    let body = '';
    req.on('data', d => { body += d; if (body.length > 500000) req.destroy(); });
    req.on('end', async () => {
      try {
        const j = JSON.parse(body || '{}');
        const r = await mintOne(j.text || '');
        res.writeHead(200);
        res.end(JSON.stringify(r));
      } catch (e) {
        res.writeHead(503);
        res.end(JSON.stringify({ error: e.message }));
      }
    });
    return;
  }
  res.writeHead(404);
  res.end('{"error":"not found"}');
});

server.listen(PORT, BIND, () => {
  log(`botguard sidecar listening on ${BIND}:${PORT} (proxy=${CDP_PROXY}, candidates=${CANDIDATE_NODES.length})`);
  ensureBrowser().catch(e => log('initial launch failed:', e.message));
});

process.on('SIGTERM', async () => { await killBrowser(cur); process.exit(0); });
process.on('SIGINT', async () => { await killBrowser(cur); process.exit(0); });
