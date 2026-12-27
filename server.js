// AI TEAM 团队群聊 · 服务器版（Node 原生 http，无依赖）
// 托管 index.html，/api/chat 与 /api/models 服务端代理（Key 当次转发不记录）
// 后台闲聊：刘年开启后配置存 config.json（权限600，不回显Key），服务器每10分钟
// 自动一轮队员讨论（可互相争论），记录存 messages.json，不用打开页面。
// 登录：必须登录才能进入，服务端校验。首次设置管理员密码存 auth.json
//（scrypt 加盐哈希，权限600），登录发 HttpOnly 会话 cookie；未登录访问
// 页面只给登录页，/api/* 一律 401（登录/设密/状态接口除外）。
// QQ机器人（官方）：设置存 qq.json（权限600，AppSecret 不回显、不进日志）。
// 接口按 QQ 开放平台 API v2 文档实现（bot.q.qq.com/wiki/develop/api-v2）：
// 换 token POST https://bots.qq.com/app/getAppAccessToken {appId,clientSecret}，
// 之后请求头 Authorization: QQBot <access_token>；发单聊 POST /v2/users/{openid}/messages，
// 发群聊 POST /v2/groups/{group_openid}/messages（msg_type 0=文本 7=富媒体）；
// 传文件 POST /v2/{users|groups}/{id}/files {file_type:4,file_data:base64,file_name,srv_send_msg:false}
// 拿 file_info 再以 msg_type=7 发送。回调 /api/qq/callback：Ed25519 验签
//（X-Signature-Ed25519 / X-Signature-Timestamp，签名内容 timestamp+原始body，
// 密钥由 AppSecret 重复拼接截 32 字节作 seed 派生），op=13 地址验证签
// event_ts+plain_token 应答 {plain_token,signature}，事件应答 {op:12,d:0}。
// 注意：主动消息（不带 msg_id）受平台额度限制（文档称单聊/群聊每月约4条，
// 以开放平台后台为准）；目标 openid 不是 QQ 号，只能从回调事件里拿。
// 以上均待刘年填真 AppSecret 后实测（尤其 api.bot.qq.com 与 api.sgroup.qq.com 域名、
// file_data 字段、op=13 是否带签名头）。
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 5800;
const INDEX = path.join(__dirname, 'index.html');
const AUTH_FILE = path.join(__dirname, 'auth.json');
const CONFIG_FILE = path.join(__dirname, 'config.json');
const MESSAGES_FILE = path.join(__dirname, 'messages.json');
const QQ_FILE = path.join(__dirname, 'qq.json');
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const FILES_FILE = path.join(__dirname, 'uploads.json');
const PENTEST_FILE = path.join(__dirname, 'pentest.json');
const MAX_UPLOAD = 1024*1024*1024; // 1GB
try{fs.mkdirSync(UPLOAD_DIR,{recursive:true})}catch{}
let fileMeta = readJson(FILES_FILE, []); if(!Array.isArray(fileMeta)) fileMeta=[];
const QQ_DEFAULT_APP_ID = '1906831626';
const QQ_TOKEN_URL = 'https://bots.qq.com/app/getAppAccessToken';
const QQ_API_BASE = 'https://api.bot.qq.com'; // 待实测：部分资料用 api.sgroup.qq.com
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
// 后台闲聊默认自动开启：只要存过API配置且没被明确暂停，服务器启动就自己聊，不用打开页面
if(idleConfig && idleConfig.apiKey && idleConfig.enabled!==false){idleConfig.enabled=true;}
if(idleConfig && idleConfig.apiKey && idleConfig.enabled){setTimeout(()=>{if(Date.now()-(idleConfig.lastIdleAt||0)>=IDLE_INTERVAL_MS)idleRound()},5000);}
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

function readBody(req, cb, limit) {
  let raw = '';
  req.on('data', c => { raw += c; if (raw.length > (limit || 1024 * 1024)) req.destroy(); });
  req.on('end', () => { try { cb(JSON.parse(raw || '{}')); } catch { cb(null); } });
}
function readRaw(req, cb, limit) {
  const chunks = []; let size = 0;
  req.on('data', c => { size += c.length; if (size > (limit || 1024 * 1024)) req.destroy(); else chunks.push(c); });
  req.on('end', () => cb(Buffer.concat(chunks)));
}

// ---- QQ 机器人（官方 API v2）----
let qqConfig = readJson(QQ_FILE, null) || {}; // {appId,appSecret,targetType,targetId,lastUserOpenid,lastGroupOpenid,lastEventType,lastEventAt}
let qqTokenCache = null; // {value,expiresAt,appId} 只存内存
let qqMsgSeq = 0;

function qqStatus() {
  return {
    appId: qqConfig.appId || QQ_DEFAULT_APP_ID,
    hasSecret: !!qqConfig.appSecret, // 只报有没有，绝不回显 Secret
    configured: !!(qqConfig.appSecret && qqConfig.targetId),
    targetType: qqConfig.targetType === 'group' ? 'group' : 'user',
    targetId: qqConfig.targetId || '',
    lastUserOpenid: qqConfig.lastUserOpenid || '',
    lastGroupOpenid: qqConfig.lastGroupOpenid || '',
    lastEventType: qqConfig.lastEventType || '',
    lastEventAt: qqConfig.lastEventAt || 0,
    callbackPath: '/api/qq/callback'
  };
}
function saveQq() { writeJson600(QQ_FILE, qqConfig); }

// Ed25519 密钥派生：AppSecret 的 UTF-8 字节重复拼接截 32 字节作 seed（官方文档算法）
function qqPrivateKey() {
  const secret = String(qqConfig.appSecret || '');
  if (!secret) return null;
  let seed = Buffer.from(secret, 'utf8');
  while (seed.length < 32) seed = Buffer.concat([seed, seed]);
  seed = seed.subarray(0, 32);
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}
function qqSign(text) {
  const key = qqPrivateKey();
  if (!key) return '';
  return crypto.sign(null, Buffer.from(String(text), 'utf8'), key).toString('hex');
}
function qqVerify(req, rawBody) {
  const sigHex = String(req.headers['x-signature-ed25519'] || '');
  const ts = String(req.headers['x-signature-timestamp'] || '');
  if (!sigHex || !ts) return null; // 无签名头（部分资料称 op=13 验证不带签名，待实测）
  const tsNum = Number(ts);
  if (!tsNum || Math.abs(Date.now() / 1000 - tsNum) > 300) return false; // 5分钟防重放
  try {
    const pub = crypto.createPublicKey(qqPrivateKey());
    const msg = Buffer.concat([Buffer.from(ts, 'utf8'), rawBody]);
    return crypto.verify(null, msg, pub, Buffer.from(sigHex, 'hex'));
  } catch { return false; }
}

async function qqAccessToken() {
  const appId = qqConfig.appId || QQ_DEFAULT_APP_ID;
  if (qqTokenCache && qqTokenCache.appId === appId && qqTokenCache.expiresAt > Date.now() + 60 * 1000) {
    return qqTokenCache.value;
  }
  if (!qqConfig.appSecret) throw new Error('还没填 AppSecret，先到网站「QQ机器人」设置里填');
  const r = await fetch(QQ_TOKEN_URL, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ appId, clientSecret: qqConfig.appSecret })
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.access_token) {
    throw new Error('换 QQ access_token 失败 HTTP ' + r.status + (d.message || d.msg ? '：' + (d.message || d.msg) : '（检查 AppID/AppSecret 是否配对）'));
  }
  qqTokenCache = { value: d.access_token, appId, expiresAt: Date.now() + (Number(d.expires_in) || 7200) * 1000 };
  return qqTokenCache.value;
}
async function qqApi(pathname, body) {
  const token = await qqAccessToken();
  const r = await fetch(QQ_API_BASE + pathname, {
    method: 'POST',
    headers: { 'Authorization': 'QQBot ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || (d.code && d.code !== 0)) {
    throw new Error('QQ接口失败 HTTP ' + r.status + (d.message || d.msg ? '：' + (d.message || d.msg) : '') + (d.code ? '（code ' + d.code + '）' : ''));
  }
  return d;
}
function qqTargetPath(kind) { // kind: messages | files
  const type = qqConfig.targetType === 'group' ? 'groups' : 'users';
  return '/v2/' + type + '/' + encodeURIComponent(qqConfig.targetId) + '/' + kind;
}
async function qqSendText(content) {
  return qqApi(qqTargetPath('messages'), { content, msg_type: 0, msg_seq: ++qqMsgSeq });
}
// 发交付：先传 .md 文件（富媒体）+ 一条文本说明；文件失败则退回文本分段发内容
async function qqSendDeliverable(title, md, downloadUrl) {
  if (!qqConfig.targetId) throw new Error('还没填目标群/用户标识（openid），先给机器人发条消息，从回调事件里拿，或在设置里手填');
  const name = (String(title || '作业').replace(/[\\/:*?"<>|]/g, '').slice(0, 40) || '作业') + '.md';
  let fileOk = false, fileErr = '';
  try {
    const up = await qqApi(qqTargetPath('files'), {
      file_type: 4, // 4=普通文件
      file_data: Buffer.from(md, 'utf8').toString('base64'),
      file_name: name,
      srv_send_msg: false
    });
    if (!up.file_info) throw new Error('上传没返回 file_info');
    await qqApi(qqTargetPath('messages'), { msg_type: 7, media: { file_info: up.file_info }, msg_seq: ++qqMsgSeq });
    fileOk = true;
  } catch (e) { fileErr = e.message; }
  const note = '📄 团队作业交付：' + (title || name) + (fileOk ? '，文件在上面。' : '（文件发送失败：' + fileErr + '，下面发内容）')
    + (downloadUrl ? '\n下载链接：' + downloadUrl : '');
  await qqSendText(note);
  if (!fileOk) {
    const chunks = [];
    for (let i = 0; i < md.length && chunks.length < 3; i += 3500) chunks.push(md.slice(i, i + 3500));
    for (const c of chunks) await qqSendText(c);
    if (md.length > 3500 * 3) await qqSendText('（内容太长，只发了前三段，完整版在网站里下载.md）');
  }
  return { fileOk, fileErr };
}


// ---- 渗透工作台（仅授权测试与防御记录，不做自动攻击）----
let pentestProjects = readJson(PENTEST_FILE, []);
if (!Array.isArray(pentestProjects)) pentestProjects = [];
const PENTEST_RECON = ['确认授权范围与测试窗口','资产/子域名清单（仅授权范围）','技术栈与版本指纹记录','登录/权限边界梳理','接口与参数清单','备份与日志位置确认'];
const PENTEST_CHECKS = [
 ['A01 访问控制','未授权访问/越权（水平与垂直）'],['A01 访问控制','强制浏览与直接对象引用'],
 ['A02 加密','传输加密与证书配置'],['A02 加密','敏感数据存储与脱敏'],
 ['A03 注入','SQL/NoSQL/命令注入检查记录'],['A03 注入','XSS 与输出编码'],
 ['A04 不安全设计','业务逻辑与限流/防刷'],['A05 安全配置','默认账号/目录列举/错误信息泄露'],
 ['A05 安全配置','安全响应头与 Cookie 属性'],['A06 易受攻击组件','组件版本与已知漏洞核对'],
 ['A07 身份认证','弱口令策略/验证码/会话超时'],['A07 身份认证','多因素与账号锁定策略'],
 ['A08 数据完整性','文件上传类型与存储隔离'],['A09 日志监控','审计日志与告警'],
 ['A10 SSRF','服务端请求伪造防护'],['其他','CSRF 与跨域策略']];
function pentestDefaults(){const id=()=>Date.now().toString(36)+crypto.randomBytes(4).toString('hex');
 return {recon:PENTEST_RECON.map(item=>({id:id(),item,done:false,note:''})),
 checks:PENTEST_CHECKS.map(([cat,item])=>({id:id(),cat,item,status:'未查',note:''}))};}
function cleanStr(v,n){return String(v||'').slice(0,n||500)}
function cleanPentest(p){
 if(!p || typeof p!=='object') return null;
 if(p.authorized!==true) return null; // 没授权不能建任务（服务端强制）
 const name=cleanStr(p.name,120).trim(), target=cleanStr(p.target,300).trim();
 if(!name||!target) return null;
 const arr=(v,fn,max)=>Array.isArray(v)?v.slice(0,max).map(fn).filter(Boolean):[];
 const id=v=>cleanStr(v,60)||Date.now().toString(36)+crypto.randomBytes(4).toString('hex');
 return {id:id(p.id),name,target,scope:cleanStr(p.scope,1000),authorized:true,
  authNote:cleanStr(p.authNote,500),status:['进行中','已暂停','已完成'].includes(p.status)?p.status:'进行中',
  created:Number(p.created)||Date.now(),updated:Date.now(),
  recon:arr(p.recon,x=>x&&({id:id(x.id),item:cleanStr(x.item,300),done:!!x.done,note:cleanStr(x.note,1000)}),100),
  ports:arr(p.ports,x=>x&&({id:id(x.id),host:cleanStr(x.host,200),port:cleanStr(x.port,20),proto:cleanStr(x.proto,20)||'tcp',service:cleanStr(x.service,200),version:cleanStr(x.version,200),note:cleanStr(x.note,1000)}),500),
  checks:arr(p.checks,x=>x&&({id:id(x.id),cat:cleanStr(x.cat,100),item:cleanStr(x.item,300),status:['未查','通过','发现问题','不适用'].includes(x.status)?x.status:'未查',note:cleanStr(x.note,1000)}),200),
  findings:arr(p.findings,x=>x&&({id:id(x.id),title:cleanStr(x.title,300),level:['严重','高','中','低','提示'].includes(x.level)?x.level:'中',evidence:cleanStr(x.evidence,4000),fix:cleanStr(x.fix,4000),status:['待修复','修复中','已修复','已接受风险'].includes(x.status)?x.status:'待修复'}),500)};
}
function savePentest(){writeJson600(PENTEST_FILE,pentestProjects)}
function pentestReport(p){
 const L=[];const cnt=l=>p.findings.filter(f=>f.level===l).length;
 L.push('# 渗透测试报告：'+p.name,'',
 '- 目标：'+p.target,'- 范围：'+(p.scope||'（未填）'),'- 授权确认：已确认（'+(p.authNote||'刘年勾选确认')+'）',
 '- 状态：'+p.status,'- 生成时间：'+new Date().toLocaleString('zh-CN'),
 '- 发现统计：严重 '+cnt('严重')+' / 高 '+cnt('高')+' / 中 '+cnt('中')+' / 低 '+cnt('低')+' / 提示 '+cnt('提示'),'',
 '## 侦察清单');
 for(const r of p.recon)L.push('- ['+(r.done?'x':' ')+'] '+r.item+(r.note?' — '+r.note:''));
 L.push('','## 端口/服务记录','| 主机 | 端口 | 协议 | 服务 | 版本 | 备注 |','|---|---|---|---|---|---|');
 if(!p.ports.length)L.push('| （暂无） | | | | | |');
 for(const x of p.ports)L.push('| '+[x.host,x.port,x.proto,x.service,x.version,x.note].map(v=>String(v||'').replace(/\|/g,'/')).join(' | ')+' |');
 L.push('','## 漏洞检查清单（OWASP）','| 类别 | 检查项 | 结果 | 备注 |','|---|---|---|---|');
 for(const c of p.checks)L.push('| '+[c.cat,c.item,c.status,c.note].map(v=>String(v||'').replace(/\|/g,'/')).join(' | ')+' |');
 L.push('','## 发现记录');
 if(!p.findings.length)L.push('暂无发现。');
 p.findings.forEach((f,i)=>{L.push('','### '+(i+1)+'. ['+f.level+'] '+f.title,'','- 状态：'+f.status,'- 证据：'+(f.evidence||'（未填）'),'- 修复建议：'+(f.fix||'（未填）'));});
 L.push('','---','本报告仅用于已授权测试与防御修复记录。');
 return L.join('\n');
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
  // QQ 回调（开放平台服务器调用，无登录 cookie，靠 Ed25519 验签）
  if (url === '/api/qq/callback' && req.method === 'POST') {
    return readRaw(req, raw => {
      if (!qqConfig.appSecret) return sendJson(res, 503, { error: 'QQ机器人还没配置 AppSecret' });
      const verified = qqVerify(req, raw);
      if (verified === false) return sendJson(res, 401, { error: '签名校验不通过' });
      let body; try { body = JSON.parse(raw.toString('utf8')); } catch { return sendJson(res, 400, { error: 'bad json' }); }
      if (body.op === 13) { // 回调地址验证：签 event_ts+plain_token
        const d = body.d || {};
        return sendJson(res, 200, { plain_token: d.plain_token || '', signature: qqSign(String(d.event_ts || '') + String(d.plain_token || '')) });
      }
      if (body.op === 1) return sendJson(res, 200, { op: 11 }); // 心跳
      // 事件：记下目标 openid，方便设置里一键填（openid 不是 QQ 号）
      const d = body.d || {};
      qqConfig.lastEventType = body.t || '';
      qqConfig.lastEventAt = Date.now();
      if (d.group_openid) qqConfig.lastGroupOpenid = d.group_openid;
      const author = d.author || {};
      if (author.user_openid) qqConfig.lastUserOpenid = author.user_openid;
      else if (body.t === 'C2C_MESSAGE_CREATE' && author.id) qqConfig.lastUserOpenid = author.id;
      try { saveQq(); } catch {}
      console.log('QQ回调事件 ' + (body.t || ('op=' + body.op)) + (verified ? '（验签通过）' : '（无签名头，待实测）'));
      return sendJson(res, 200, { op: 12, d: 0 });
    });
  }
  // 其余 /api/* 未登录一律 401
  if (url.startsWith('/api/') && !user) return sendJson(res, 401, { error: '未登录' });

  // ---- 文件上传（流式，最大1GB，需登录，存 uploads/）----
  if (url === '/api/upload' && req.method === 'POST') {
    const name = String(new URLSearchParams(query||'').get('name')||'file').slice(0,180);
    const safe = name.replace(/[\\/:*?"<>|\x00-\x1f]/g,'_') || 'file';
    const id = Date.now().toString(36)+crypto.randomBytes(6).toString('hex');
    const dest = path.join(UPLOAD_DIR, id+'-'+safe);
    const declared = Number(req.headers['content-length']||0);
    if (declared > MAX_UPLOAD) return sendJson(res,413,{error:'文件超过1GB上限'});
    let size=0, aborted=false;
    const ws = fs.createWriteStream(dest);
    req.on('data',c=>{size+=c.length; if(size>MAX_UPLOAD && !aborted){aborted=true; ws.destroy(); try{fs.unlinkSync(dest)}catch{} sendJson(res,413,{error:'文件超过1GB上限'}); req.destroy();}});
    req.pipe(ws);
    ws.on('finish',()=>{ if(aborted) return;
      const meta={id,name:safe,size,ts:Date.now(),type:String(req.headers['content-type']||'')};
      fileMeta.unshift(meta); fileMeta=fileMeta.slice(0,500);
      try{writeJson600(FILES_FILE,fileMeta)}catch{}
      sendJson(res,200,{ok:true,file:meta}); });
    ws.on('error',e=>{ if(!aborted) sendJson(res,500,{error:'保存文件失败: '+e.message}); });
    req.on('error',()=>{ try{ws.destroy();fs.unlinkSync(dest)}catch{} });
    return;
  }
  if (url === '/api/files' && req.method === 'GET') return sendJson(res,200,{files:fileMeta});
  if (url.startsWith('/api/files/')) {
    const id = decodeURIComponent(url.slice('/api/files/'.length));
    const meta = fileMeta.find(f=>f.id===id);
    if (!meta) return sendJson(res,404,{error:'文件不存在'});
    const fp = path.join(UPLOAD_DIR, meta.id+'-'+meta.name);
    if (req.method === 'GET') {
      fs.stat(fp,(err,st)=>{ if(err) return sendJson(res,404,{error:'文件已丢失'});
        res.writeHead(200,{'Content-Type':meta.type||'application/octet-stream','Content-Length':st.size,
          'Content-Disposition':"attachment; filename*=UTF-8''"+encodeURIComponent(meta.name)});
        fs.createReadStream(fp).pipe(res); });
      return;
    }
    if (req.method === 'DELETE') {
      try{fs.unlinkSync(fp)}catch{}
      fileMeta=fileMeta.filter(f=>f.id!==id);
      try{writeJson600(FILES_FILE,fileMeta)}catch{}
      return sendJson(res,200,{ok:true});
    }
  }

  // ---- 渗透工作台 API（需登录；没授权不能建）----
  if (url === '/api/pentest' && req.method === 'GET') return sendJson(res,200,{projects:pentestProjects});
  if (url === '/api/pentest/report' && req.method === 'GET') {
    const id = new URLSearchParams(query||'').get('id')||'';
    const p = pentestProjects.find(x=>x.id===id);
    if(!p) return sendJson(res,404,{error:'项目不存在'});
    const md = pentestReport(p);
    res.writeHead(200,{'Content-Type':'text/markdown; charset=utf-8',
      'Content-Disposition':"attachment; filename*=UTF-8''"+encodeURIComponent('渗透报告-'+p.name+'.md')});
    return res.end(md);
  }
  if (url === '/api/pentest' && req.method === 'POST') {
    return readBody(req, body => {
      if(!body) return sendJson(res,400,{error:'bad json'});
      if(body.action==='create'){
        if(body.project && body.project.authorized!==true) return sendJson(res,403,{error:'没勾选授权确认，不能建渗透任务'});
        const p=cleanPentest({...body.project,...pentestDefaults(),id:undefined,created:Date.now()});
        if(!p) return sendJson(res,400,{error:'项目名和目标必填，且必须确认授权'});
        pentestProjects.unshift(p); pentestProjects=pentestProjects.slice(0,100);
        try{savePentest()}catch{return sendJson(res,500,{error:'保存失败'})}
        return sendJson(res,200,{ok:true,project:p,projects:pentestProjects});
      }
      if(body.action==='save'){
        const p=cleanPentest(body.project);
        if(!p) return sendJson(res,403,{error:'保存被拒：必须确认授权且项目名/目标必填'});
        const i=pentestProjects.findIndex(x=>x.id===p.id);
        if(i<0) return sendJson(res,404,{error:'项目不存在'});
        p.created=pentestProjects[i].created; pentestProjects[i]=p;
        try{savePentest()}catch{return sendJson(res,500,{error:'保存失败'})}
        return sendJson(res,200,{ok:true,project:p,projects:pentestProjects});
      }
      if(body.action==='delete'){
        pentestProjects=pentestProjects.filter(x=>x.id!==body.id);
        try{savePentest()}catch{return sendJson(res,500,{error:'保存失败'})}
        return sendJson(res,200,{ok:true,projects:pentestProjects});
      }
      return sendJson(res,400,{error:'未知操作'});
    }, 4*1024*1024);
  }
  if (url === '/api/chat') return proxy(req, res, 'chat');
  if (url === '/api/models') return proxy(req, res, 'models');
  if (url === '/api/messages' && req.method === 'GET') {
    const since = new URLSearchParams(query || '').get('since') || '';
    const list = since ? bgMessages.filter(m => String(m.id) > since) : bgMessages.slice(-100);
    return sendJson(res, 200, { messages: list, idle: idleStatus() });
  }
  if (url === '/api/qq' && req.method === 'GET') return sendJson(res, 200, qqStatus());
  if (url === '/api/qq' && req.method === 'POST') {
    return readBody(req, body => {
      if (!body) return sendJson(res, 400, { error: 'bad json' });
      if (body.action === 'clear') { qqConfig = { appId: QQ_DEFAULT_APP_ID }; qqTokenCache = null; }
      else {
        qqConfig.appId = String(body.appId || QQ_DEFAULT_APP_ID).trim();
        if (body.appSecret) { qqConfig.appSecret = String(body.appSecret).trim(); qqTokenCache = null; }
        qqConfig.targetType = body.targetType === 'group' ? 'group' : 'user';
        qqConfig.targetId = String(body.targetId || '').trim();
      }
      try { saveQq(); } catch { return sendJson(res, 500, { error: '保存 QQ 设置失败' }); }
      sendJson(res, 200, qqStatus()); // 不回显 Secret
    });
  }
  if (url === '/api/qq/test' && req.method === 'POST') {
    qqTokenCache = null;
    return qqAccessToken()
      .then(() => sendJson(res, 200, { ok: true, msg: 'AppID/AppSecret 能换到 access_token' }))
      .catch(e => sendJson(res, 502, { error: e.message }));
  }
  if (url === '/api/qq/send' && req.method === 'POST') {
    return readBody(req, async body => {
      if (!body || !body.md) return sendJson(res, 400, { error: '没有要发的作业内容' });
      try {
        const r = await qqSendDeliverable(body.title || '', String(body.md), String(body.downloadUrl || ''));
        sendJson(res, 200, { ok: true, ...r, msg: r.fileOk ? '已发到 QQ（文件+说明）' : '文件没发成，已改发文本内容' });
      } catch (e) { sendJson(res, 502, { error: e.message }); }
    }, 8 * 1024 * 1024);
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

server.requestTimeout=0; server.headersTimeout=0;
server.listen(PORT, () => console.log('team-chat listening on ' + PORT));
