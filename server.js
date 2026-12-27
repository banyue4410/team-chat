// AI TEAM 团队群聊 · 服务器版（Node 原生 http，无依赖）
// 托管 index.html，/api/chat 与 /api/models 服务端代理（Key 当次转发不记录）
// 后台闲聊：刘年开启后配置存 config.json（权限600，不回显Key），服务器每10分钟
// 自动一轮队员讨论（可互相争论），记录存 messages.json，不用打开页面。
// 登录：必须登录才能进入，服务端校验。首次设置管理员密码存 auth.json
//（scrypt 加盐哈希，权限600），登录发 HttpOnly 会话 cookie；未登录访问
// 页面只给登录页，/api/* 一律 401（登录/设密/状态接口除外）。
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 5800;
const INDEX = path.join(__dirname, 'index.html');
const AUTH_FILE = path.join(__dirname, 'auth.json');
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
// ---- 登录校验（服务端）----
let authRec = readJson(AUTH_FILE, null); // {user,salt,hash} scrypt 加盐哈希
const sessions = new Map(); // sha256(token) -> 过期时间戳（内存会话，重启需重新登录）
const SESSION_MS = 30 * 24 * 3600 * 1000;
const loginFails = new Map(); // ip -> [失败时间戳]，防暴力试密码

function hashPw(password, salt) {
  return crypto.scryptSync(String(password), salt, 64).toString('hex');
}
function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function sessionUser(req) {
  const token = parseCookies(req).tc_session;
  if (!token) return null;
  const key = crypto.createHash('sha256').update(token).digest('hex');
  const exp = sessions.get(key);
  if (!exp || exp < Date.now()) { sessions.delete(key); return null; }
  return authRec ? authRec.user : null;
}
function startSession(req, res) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(crypto.createHash('sha256').update(token).digest('hex'), Date.now() + SESSION_MS);
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie', 'tc_session=' + token + '; HttpOnly; SameSite=Lax; Path=/; Max-Age=' + (SESSION_MS / 1000) + secure);
}
function endSession(req, res) {
  const token = parseCookies(req).tc_session;
  if (token) sessions.delete(crypto.createHash('sha256').update(token).digest('hex'));
  res.setHeader('Set-Cookie', 'tc_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
}
function tooManyFails(req) {
  const ip = req.socket.remoteAddress || '?';
  const now = Date.now();
  const list = (loginFails.get(ip) || []).filter(t => now - t < 10 * 60 * 1000);
  loginFails.set(ip, list);
  return list.length >= 10;
}
function noteFail(req) {
  const ip = req.socket.remoteAddress || '?';
  const list = loginFails.get(ip) || [];
  list.push(Date.now());
  loginFails.set(ip, list);
}

// 未登录只给这一张登录页，不下发群聊页面
const LOGIN_HTML = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>AI TEAM 团队群聊 · 登录</title>
<style>*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#17202b}
#login{position:fixed;inset:0;display:grid;place-items:center;background:linear-gradient(135deg,#e8eef7,#f7f9fc)}
.login-card{background:#fff;border-radius:22px;box-shadow:0 18px 50px rgba(23,32,43,.16);padding:38px 40px;width:min(420px,92vw);text-align:center}
.logo{width:74px;height:74px;border-radius:50%;background:#db2777;color:#fff;display:grid;place-items:center;font-size:32px;font-weight:700;margin:0 auto 14px}
h1{font-size:27px;margin:0 0 6px}p{color:#718096;margin:0 0 22px}
label{display:block;text-align:left;color:#526273;font-size:15px;margin-bottom:14px}
input{width:100%;padding:14px 16px;margin-top:6px;border:1px solid #d7e0ec;border-radius:13px;font-size:18px}
#loginBtn{width:100%;background:#2563eb;color:#fff;border:0;border-radius:13px;padding:15px;font-size:19px;cursor:pointer;margin-top:6px}
#loginMsg{color:#dc2626;min-height:24px;margin-top:12px;font-size:15px}</style></head><body>
<div id="login"><div class="login-card">
<div class="logo">A</div><h1>AI TEAM 团队群聊</h1><p id="loginSub">登录后进入团队群聊</p>
<label>用户名<input id="loginUser" value="刘年" autocomplete="username"></label>
<label>密码<input id="loginPass" type="password" autocomplete="current-password" placeholder="输入密码"></label>
<label id="confirmRow" style="display:none">确认密码<input id="loginPass2" type="password" autocomplete="new-password" placeholder="再输入一次"></label>
<button id="loginBtn">登录</button><div id="loginMsg"></div>
</div></div>
<script>
const $=id=>document.getElementById(id);let needSetup=false;
fetch('/api/auth/status').then(r=>r.json()).then(s=>{
 if(s.authed){location.reload();return}
 if(!s.setup){needSetup=true;$('loginSub').textContent='首次使用，设置管理员密码后进入';
  $('confirmRow').style.display='block';$('loginBtn').textContent='设置密码并进入';}
}).catch(()=>{$('loginMsg').textContent='连接服务器失败，刷新试试'});
async function doLogin(){const user=$('loginUser').value.trim(),pw=$('loginPass').value;
 if(!user||!pw){$('loginMsg').textContent='用户名和密码都要填';return}
 if(needSetup){if(pw.length<4){$('loginMsg').textContent='密码至少4位';return}
  if(pw!==$('loginPass2').value){$('loginMsg').textContent='两次密码不一样';return}}
 $('loginBtn').disabled=true;
 try{const r=await fetch(needSetup?'/api/auth/setup':'/api/auth/login',
   {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user,password:pw})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok){$('loginMsg').textContent=d.error||'登录失败';$('loginBtn').disabled=false;return}
  location.reload(); // 登录成功，服务端下发群聊页并显示欢迎回来
 }catch{$('loginMsg').textContent='连接服务器失败';$('loginBtn').disabled=false}}
$('loginBtn').onclick=doLogin;
$('loginPass').onkeydown=e=>{if(e.key==='Enter')doLogin()};
$('loginPass2').onkeydown=e=>{if(e.key==='Enter')doLogin()};
</script></body></html>`;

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
  const user = sessionUser(req);
  // 登录相关接口（未登录可访问）
  if (url === '/api/auth/status' && req.method === 'GET') {
    return sendJson(res, 200, { setup: !!authRec, authed: !!user, user: user || '' });
  }
  if (url === '/api/auth/setup' && req.method === 'POST') {
    return readBody(req, body => {
      if (authRec) return sendJson(res, 409, { error: '管理员密码已设置，请直接登录' });
      const name = body && String(body.user || '').trim();
      const pw = body && String(body.password || '');
      if (!name || pw.length < 4) return sendJson(res, 400, { error: '用户名必填，密码至少4位' });
      const salt = crypto.randomBytes(16).toString('hex');
      authRec = { user: name, salt, hash: hashPw(pw, salt) };
      try { writeJson600(AUTH_FILE, authRec); } catch { authRec = null; return sendJson(res, 500, { error: '保存密码失败' }); }
      startSession(req, res);
      sendJson(res, 200, { ok: true, user: name });
    });
  }
  if (url === '/api/auth/login' && req.method === 'POST') {
    return readBody(req, body => {
      if (!authRec) return sendJson(res, 409, { error: '还没设置管理员密码' });
      if (tooManyFails(req)) return sendJson(res, 429, { error: '试错太多次，10分钟后再试' });
      const name = body && String(body.user || '').trim();
      const pw = body && String(body.password || '');
      const ok = name === authRec.user && pw &&
        crypto.timingSafeEqual(Buffer.from(hashPw(pw, authRec.salt)), Buffer.from(authRec.hash));
      if (!ok) { noteFail(req); return sendJson(res, 401, { error: '用户名或密码不对' }); }
      loginFails.delete(req.socket.remoteAddress || '?');
      startSession(req, res);
      sendJson(res, 200, { ok: true, user: authRec.user });
    });
  }
  if (url === '/api/auth/logout' && req.method === 'POST') {
    endSession(req, res);
    return sendJson(res, 200, { ok: true });
  }
  // 其余 /api/* 未登录一律 401
  if (url.startsWith('/api/') && !user) return sendJson(res, 401, { error: '未登录' });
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
    if (!user) { // 未登录只给登录页
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      return res.end(LOGIN_HTML);
    }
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
