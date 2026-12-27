// AI TEAM 团队群聊 · 服务器版（Node 原生 http，无依赖）
// 托管 index.html，/api/chat 与 /api/models 服务端代理（Key 当次转发不记录）
// 后台闲聊：刘年开启后配置存 config.json（权限600，不回显Key），服务器每10分钟
// 自动一轮队员讨论（可互相争论），记录存 messages.json，不用打开页面。
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 5800;
const INDEX = path.join(__dirname, 'index.html');
const CONFIG_FILE = path.join(__dirname, 'config.json');
const MESSAGES_FILE = path.join(__dirname, 'messages.json');
const IDLE_INTERVAL_MS = Number(process.env.IDLE_INTERVAL_MS) || 10 * 60 * 1000;
const ROSTER = [
  ['文志强', '队长'], ['Codex', '代码'], ['Claude', '文案'], ['Gemini', '多模态'],
  ['Grok', '热点'], ['DeepSeek', '推理'], ['豆包', '日常'], ['Perplexity', '检索'],
  ['贺景行', '网络安全'], ['孟子涵', '设计'], ['唐子轩', '数据'], ['姜子墨', '运营'],
  ['汤海蓝', '国内副业'], ['邓天宇', '海外副业'], ['尹晓红', '国内薅羊毛'], ['丁俊杰', '海外薅羊毛'],
  ['石雪梅', '产品'], ['董秀英', '审查'], ['薛晓红', '视频'], ['曹星月', '翻译'],
  ['雷雨欣', '财务'], ['萧一博', '法律'], ['莫子轩', '学习']
];

function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
function writeJson600(file, obj) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 1), { mode: 0o600 });
  fs.renameSync(tmp, file);
  try { fs.chmodSync(file, 0o600); } catch {}
}
let idleConfig = readJson(CONFIG_FILE, null); // {baseUrl,apiKey,model,enabled,lastIdleAt}
let bgMessages = readJson(MESSAGES_FILE, []);
if (!Array.isArray(bgMessages)) bgMessages = [];
let idleRunning = false;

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

function readBody(req, cb) {
  let raw = '';
  req.on('data', c => { raw += c; if (raw.length > 1024 * 1024) req.destroy(); });
  req.on('end', () => { try { cb(JSON.parse(raw || '{}')); } catch { cb(null); } });
}

function idleStatus() {
  return {
    configured: !!(idleConfig && idleConfig.apiKey),
    enabled: !!(idleConfig && idleConfig.enabled && idleConfig.apiKey),
    model: idleConfig ? idleConfig.model || '' : '',
    lastIdleAt: idleConfig ? idleConfig.lastIdleAt || 0 : 0,
    intervalMs: IDLE_INTERVAL_MS,
    count: bgMessages.length
  };
}

async function idleRound() {
  if (idleRunning || !idleConfig || !idleConfig.enabled || !idleConfig.apiKey) return;
  const base = validBase(idleConfig.baseUrl || '');
  if (!base) return; // 没配置好就不聊，不报错
  idleRunning = true;
  idleConfig.lastIdleAt = Date.now();
  try { writeJson600(CONFIG_FILE, idleConfig); } catch {}
  try {
    const recent = bgMessages.slice(-8).map(m => m.who + '：' + m.text).join('\n');
    const today = new Date().toLocaleDateString('zh-CN', { year: 'numeric', month: 'long', day: 'numeric', weekday: 'long' });
    const r = await fetch(base + '/chat/completions', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + idleConfig.apiKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: idleConfig.model || 'deepseek-chat', temperature: 0.9,
        messages: [
          { role: 'system', content: '模拟AI团队群聊后台闲聊。3-5位队员讨论今天有什么（热点/副业/薅羊毛/各自专精见闻），像真人同事：观点要不一样，有人赞同有人反驳、互相争论，就事论事讲理由，不吵架不骂人，后面的人要接前面人的话。国内/国外话题标明；薅羊毛优先不实名免绑卡，要家庭地址的排除；不编造具体价格和收益。格式每行「名字：话」，只用这些队员：' + ROSTER.map(m => m[0] + '(' + m[1] + ')').join('、') },
          { role: 'user', content: '今天是' + today + '。' + (recent ? '刚才聊到：\n' + recent + '\n接着聊，可以反驳刚才的观点，也可以换个新话题争一争。' : '开个头，聊一轮。') }
        ]
      })
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { console.log('后台闲聊调用失败 HTTP ' + r.status); return; }
    const text = (d.choices && d.choices[0] && d.choices[0].message && d.choices[0].message.content) || '';
    const now = new Date();
    const hhmm = String(now.getHours()).padStart(2, '0') + ':' + String(now.getMinutes()).padStart(2, '0');
    let added = 0;
    for (const line of text.split('\n')) {
      const m = line.match(/^(.+?)[:：](.+)$/);
      if (!m) continue;
      const who = m[1].trim().replace(/[*#\s]/g, '');
      const member = ROSTER.find(x => x[0] === who);
      if (!member) continue;
      bgMessages.push({ id: Date.now() + '-' + added, who: member[0], role: member[1], text: m[2].trim(), time: hhmm, ts: Date.now(), bg: 1 });
      added++;
      if (added >= 5) break;
    }
    if (added) {
      bgMessages = bgMessages.slice(-500);
      writeJson600(MESSAGES_FILE, bgMessages);
      console.log('后台闲聊一轮，新增 ' + added + ' 条');
    }
  } catch (e) {
    console.log('后台闲聊失败: ' + (e && e.message ? e.message : 'unknown'));
  } finally { idleRunning = false; }
}

// 每分钟检查一次，到10分钟就自动聊一轮（没配置/已暂停时静默跳过）
setInterval(() => {
  if (!idleConfig || !idleConfig.enabled || !idleConfig.apiKey) return;
  if (Date.now() - (idleConfig.lastIdleAt || 0) >= IDLE_INTERVAL_MS) idleRound();
}, 60 * 1000);

const server = http.createServer((req, res) => {
  const [url, query] = (req.url || '/').split('?');
  if (url === '/api/chat') return proxy(req, res, 'chat');
  if (url === '/api/models') return proxy(req, res, 'models');
  if (url === '/api/messages' && req.method === 'GET') {
    const since = new URLSearchParams(query || '').get('since') || '';
    const list = since ? bgMessages.filter(m => String(m.id) > since) : bgMessages.slice(-100);
    return sendJson(res, 200, { messages: list, idle: idleStatus() });
  }
  if (url === '/api/idle' && req.method === 'GET') return sendJson(res, 200, idleStatus());
  if (url === '/api/idle' && req.method === 'POST') {
    return readBody(req, body => {
      if (!body) return sendJson(res, 400, { error: 'bad json' });
      if (body.action === 'pause') {
        if (idleConfig) { idleConfig.enabled = false; try { writeJson600(CONFIG_FILE, idleConfig); } catch {} }
        return sendJson(res, 200, idleStatus());
      }
      // enable：保存配置到服务器本地（权限600），Key 不回显
      const base = validBase(body.baseUrl || '');
      if (!base) return sendJson(res, 400, { error: '只允许 https 公网地址' });
      const apiKey = body.apiKey || (idleConfig && idleConfig.apiKey) || '';
      if (!apiKey) return sendJson(res, 400, { error: '缺少 API Key' });
      idleConfig = { baseUrl: base, apiKey, model: body.model || 'deepseek-chat', enabled: true, lastIdleAt: 0 };
      try { writeJson600(CONFIG_FILE, idleConfig); } catch (e) { return sendJson(res, 500, { error: '保存配置失败' }); }
      sendJson(res, 200, idleStatus());
      idleRound(); // 开启后先聊一轮，之后每10分钟一轮
    });
  }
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
