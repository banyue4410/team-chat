// AI TEAM 团队群聊 · 服务器版（Node 原生 http，无依赖）
// 托管 index.html，/api/chat 与 /api/models 服务端代理（Key 当次转发不记录）
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 5800;
const INDEX = path.join(__dirname, 'index.html');

// 与 functions/api/_proxy.js 相同的 SSRF 校验：只允许 https 公网地址
function validBase(baseUrl) {
  let u; try { u = new URL(baseUrl); } catch { return null; }
  if (u.protocol !== 'https:') return null;
  const h = u.hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return null;
  if (/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.)/.test(h)) return null;
  if (h === '::1' || h.startsWith('[')) return null;
  return u.toString().replace(/\/$/, '');
}

function sendJson(res, status, obj) {
  const body = typeof obj === 'string' ? obj : JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body);
}

async function proxy(req, res, kind) {
  if (req.method !== 'POST') return sendJson(res, 405, { error: 'POST only' });
  let raw = '';
  req.on('data', c => { raw += c; if (raw.length > 20 * 1024 * 1024) req.destroy(); });
  req.on('end', async () => {
    let body;
    try { body = JSON.parse(raw); } catch { return sendJson(res, 400, { error: 'bad json' }); }
    const base = validBase(body.baseUrl || '');
    if (!base) return sendJson(res, 400, { error: '只允许 https 公网地址' });
    if (!body.apiKey) return sendJson(res, 400, { error: '缺少 API Key' });
    const payload = kind === 'chat'
      ? { model: body.model, messages: body.messages, temperature: body.temperature ?? 0.7 }
      : null;
    try {
      const r = await fetch(base + (kind === 'chat' ? '/chat/completions' : '/models'), {
        method: kind === 'chat' ? 'POST' : 'GET',
        headers: { 'Authorization': 'Bearer ' + body.apiKey, 'Content-Type': 'application/json' },
        body: kind === 'chat' ? JSON.stringify(payload) : undefined
      });
      const text = await r.text();
      sendJson(res, r.status, text);
    } catch (e) {
      sendJson(res, 502, { error: '上游连接失败: ' + (e && e.message ? e.message : 'unknown') });
    }
  });
}

const server = http.createServer((req, res) => {
  const url = (req.url || '/').split('?')[0];
  if (url === '/api/chat') return proxy(req, res, 'chat');
  if (url === '/api/models') return proxy(req, res, 'models');
  if (url === '/' || url === '/index.html') {
    fs.readFile(INDEX, (err, data) => {
      if (err) { res.writeHead(500); return res.end('index.html not found'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.end(data);
    });
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('404');
});

server.listen(PORT, () => console.log('team-chat listening on ' + PORT));
