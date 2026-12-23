require('dotenv').config();

const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcrypt');
const dns = require('dns').promises;
const tls = require('tls');
const https = require('https');
const fs = require('fs');
const path = require('path');
const ping = require('ping');
const net = require('net');
const crypto = require('crypto');
const helmet = require('helmet');
const sendCode = require('./mailer');
const store = require('./store');
store.load(); // يوقف التشغيل إذا كان المفتاح خاطئاً

const app = express();
const PORT = process.env.PORT || 3000;

const prod = process.env.NODE_ENV === 'production';
const env = process.env;
const SECRET = env.SESSION_SECRET || '';
if (SECRET.length < 32 || SECRET.includes('change_this')) throw new Error('SESSION_SECRET يجب أن يكون 32 حرفاً عشوائياً على الأقل');
if (!env.TURNSTILE_SITE_KEY || !env.TURNSTILE_SECRET_KEY) throw new Error('مفاتيح Turnstile مطلوبة');
if (prod && (env.TURNSTILE_SECRET_KEY.startsWith('1x000') || !env.SMTP_HOST && !env.BREVO_API_KEY)) throw new Error('الإنتاج يحتاج مفاتيح Turnstile حقيقية وإعدادات SMTP');

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: { directives: {
  scriptSrc: ["'self'", 'https://challenges.cloudflare.com'],
  frameSrc: ['https://challenges.cloudflare.com'],
  styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
  fontSrc: ["'self'", 'https://fonts.gstatic.com'],
  upgradeInsecureRequests: prod ? [] : null
} } }));
app.use(rateLimit({ windowMs: 60000, max: 200 }));
app.use(express.json({ limit: '5kb' }));
// منع طلبات POST من مواقع أخرى (CSRF)
app.use((req, res, next) => {
  if (req.method !== 'POST') return next();
  let ok = req.is('application/json');
  const origin = req.get('origin');
  if (origin) { try { ok = ok && new URL(origin).host === req.get('host'); } catch { ok = false; } }
  return ok ? next() : res.status(403).json({ error: 'طلب مرفوض.' });
});
app.use(session({
  name: 'mirsad.sid', secret: SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: prod, sameSite: 'strict', maxAge: 2 * 60 * 60 * 1000 }
}));

// ----- محدد معدل الطلبات: يحمي تسجيل الدخول والفحص من إساءة الاستخدام -----
const loginLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 10,
  message: { error: 'محاولات تسجيل دخول كثيرة، حاول لاحقًا.' }
});

const checkLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 15,
  message: { error: 'عدد الفحوصات تجاوز الحد المسموح، انتظر دقيقة.' }
});

// ----- أدوات المستخدمين -----
const audit = (event, req, user) => console.log(JSON.stringify({ t: new Date().toISOString(), event, ip: req.ip, user }));

function requireAuth(req, res, next) {
  if (req.session && req.session.user) return next();
  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'الجلسة منتهية، سجّل دخول من جديد.' });
  }
  return res.redirect('/login.html');
}

// ----- التحقق من Cloudflare Turnstile -----
async function verifyTurnstile(token, ip) {
  if (typeof token !== 'string' || !token || token.length > 2048) return false;
  try {
    const resp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      signal: AbortSignal.timeout(8000),
      body: new URLSearchParams({
        secret: process.env.TURNSTILE_SECRET_KEY,
        response: token,
        remoteip: ip || ''
      })
    });
    const data = await resp.json();
    return data.success === true;
  } catch (err) {
    console.error('خطأ أثناء التحقق من Turnstile:', err.message);
    return false;
  }
}

// ----- تنظيف والتحقق من اسم النطاق / الـ IP المدخل -----
function sanitizeHost(input) {
  if (!input || typeof input !== 'string') return null;
  let h = input.trim().toLowerCase();

  if (!/^https?:\/\//i.test(h)) h = 'http://' + h;
  let hostname;
  try {
    hostname = new URL(h).hostname;
  } catch {
    return null;
  }

  const domainRegex = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  const ipv4Regex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

  if (domainRegex.test(hostname) || ipv4Regex.test(hostname)) return hostname;
  return null;
}

// ----- منع الوصول للشبكة الداخلية (SSRF) -----
const blocked = new net.BlockList();
for (const [ip, bits] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],['192.168.0.0',16],['198.18.0.0',15],['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',3]]) blocked.addSubnet(ip, bits);

async function publicIPv4(host) {
  try {
    const list = await dns.lookup(host, { all: true, family: 4 });
    if (list.length && list.every((a) => !blocked.check(a.address))) return list[0].address;
  } catch {}
  return null;
}

// ----- فحوصات الهوست -----
async function checkDNS(host) {
  const out = {};
  const lookups = [
    ['A', () => dns.resolve4(host)],
    ['AAAA', () => dns.resolve6(host)],
    ['MX', () => dns.resolveMx(host)],
    ['NS', () => dns.resolveNs(host)],
    ['TXT', () => dns.resolveTxt(host)],
    ['CNAME', () => dns.resolveCname(host)]
  ];
  for (const [key, fn] of lookups) {
    try {
      out[key] = await fn();
    } catch {
      out[key] = [];
    }
  }
  return out;
}

function checkSSL(host, ip) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: ip, port: 443, servername: net.isIP(host) ? undefined : host, timeout: 6000, rejectUnauthorized: false },
      () => {
        const cert = socket.getPeerCertificate();
        socket.end();
        if (!cert || Object.keys(cert).length === 0) {
          return resolve({ valid: false, error: 'لم يتم العثور على شهادة' });
        }
        const now = new Date();
        const validTo = new Date(cert.valid_to);
        const daysRemaining = Math.ceil((validTo - now) / (1000 * 60 * 60 * 24));
        resolve({
          valid: true,
          issuer: (cert.issuer && (cert.issuer.O || cert.issuer.CN)) || 'غير معروف',
          subject: (cert.subject && cert.subject.CN) || host,
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysRemaining,
          expired: daysRemaining < 0
        });
      }
    );
    socket.on('error', (err) => resolve({ valid: false, error: err.message }));
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ valid: false, error: 'انتهت مهلة الاتصال' });
    });
  });
}

function checkHTTP(host, ip) {
  return new Promise((resolve) => {
    const start = Date.now();
    const req = https.request(
      { host: ip, servername: net.isIP(host) ? '' : host, port: 443, path: '/', method: 'GET', timeout: 6000, headers: { Host: host, 'User-Agent': 'Mirsad/2.0' } },
      (res) => {
        const responseTime = Date.now() - start;
        resolve({ statusCode: res.statusCode, headers: res.headers, responseTime });
        res.resume();
      }
    );
    req.on('error', (err) => resolve({ error: err.message }));
    req.on('timeout', () => {
      req.destroy();
      resolve({ error: 'انتهت مهلة الطلب' });
    });
    req.end();
  });
}

async function checkPing(host) {
  try {
    const res = await ping.promise.probe(host, { timeout: 6 });
    return {
      alive: res.alive,
      time: res.time,
      min: res.min,
      max: res.max,
      avg: res.avg,
      packetLoss: res.packetLoss
    };
  } catch (err) {
    return { alive: false, error: err.message };
  }
}

// ----- الصفحات -----
app.get('/', (req, res) => req.session.user ? res.redirect('/dashboard.html') : res.sendFile(path.join(__dirname, 'public', 'home.html')));
const page = (f) => (req, res) => { res.set('Cache-Control', 'no-store'); res.sendFile(path.join(__dirname, 'public', f)); };
app.get('/login.html', page('login.html'));
app.get('/verify.html', (req, res, next) => req.session.pending ? next() : res.redirect('/login.html'), page('verify.html'));
app.get('/dashboard.html', requireAuth, page('dashboard.html'));

app.use('/css', express.static(path.join(__dirname, 'public', 'css')));
app.use('/js', express.static(path.join(__dirname, 'public', 'js')));

// ----- API: تمرير إعدادات عامة للواجهة (مفتاح Turnstile العام فقط) -----
app.get('/api/config', (req, res) => {
  res.json({ turnstileSiteKey: process.env.TURNSTILE_SITE_KEY || '' });
});

app.get('/api/session', (req, res) => {
  res.json({ loggedIn: !!req.session.user, username: req.session.user?.username || null });
});

// ----- رموز التحقق: تُحفظ مشفّرة في ذاكرة السيرفر فقط -----
const otps = new Map(); // username -> { id, hash, expires, tries, sentAt, sends, email }
const TTL = 5 * 60 * 1000;
const hashCode = (id, code) => crypto.createHmac('sha256', SECRET).update(id + ':' + code).digest();
const DUMMY = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), 12);

async function issueCode(username, email, id) {
  const now = Date.now();
  let prev = otps.get(username);
  if (prev && now > prev.expires) prev = null;
  if (prev && now - prev.sentAt < 60000) return 'انتظر دقيقة قبل طلب رمز جديد.';
  if (prev && prev.sends >= 3) return 'وصلت للحد الأقصى، حاول بعد بضع دقائق.';
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  otps.set(username, { id, email, hash: hashCode(id, code), expires: now + TTL, tries: prev ? prev.tries : 0, sentAt: now, sends: (prev?.sends || 0) + 1 });
  await sendCode(email, code);
}

app.post('/api/login', loginLimiter, async (req, res) => {
  try {
    const { username, password, turnstileToken, website } = req.body;
    if (website || typeof username !== 'string' || typeof password !== 'string' || username.length > 64 || password.length > 72) {
      return res.status(400).json({ error: 'طلب غير صالح.' });
    }
    if (!(await verifyTurnstile(turnstileToken, req.ip))) return res.status(403).json({ error: 'فشل التحقق من أنك لست روبوت.' });
    const user = store.load().find((u) => u.username === username);
    const match = await bcrypt.compare(password, user?.passwordHash || DUMMY);
    if (!user || !match) audit('login_failed', req, username.slice(0, 32));
    if (!user || !match || !user.email) return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة.' });
    const id = crypto.randomUUID();
    const problem = await issueCode(user.username, user.email, id);
    if (problem) return res.status(429).json({ error: problem });
    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ error: 'خطأ داخلي.' });
      req.session.pending = { username: user.username, id };
      res.json({ success: true });
    });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ error: 'تعذر إرسال الرمز، حاول لاحقاً.' });
  }
});

function pendingEntry(req) {
  const p = req.session.pending;
  const e = p && otps.get(p.username);
  return e && e.id === p.id && Date.now() < e.expires ? e : null;
}

app.get('/api/pending', (req, res) => {
  const e = pendingEntry(req);
  if (!e) return res.status(401).json({ error: 'انتهت صلاحية الرمز.' });
  res.json({ email: e.email.replace(/^(.).*(@.*)$/, '$1•••$2'), expiresIn: Math.round((e.expires - Date.now()) / 1000) });
});

app.post('/api/verify', loginLimiter, (req, res) => {
  const e = pendingEntry(req);
  if (!e || e.tries >= 5) return res.status(401).json({ error: 'الرمز لم يعد صالحاً، سجّل الدخول من جديد لاحقاً.' });
  e.tries++;
  const { username, id } = req.session.pending;
  const code = String(req.body.code || '');
  if (!/^\d{6}$/.test(code) || !crypto.timingSafeEqual(hashCode(id, code), e.hash)) {
    return res.status(401).json({ error: `رمز خاطئ. المحاولات المتبقية: ${5 - e.tries}` });
  }
  otps.delete(username);
  audit('login_ok', req, username);
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'خطأ داخلي.' });
    req.session.user = { username };
    res.json({ success: true });
  });
});

app.post('/api/resend', loginLimiter, async (req, res) => {
  const e = pendingEntry(req);
  if (!e) return res.status(401).json({ error: 'انتهت الجلسة، سجّل الدخول من جديد.' });
  try {
    const problem = await issueCode(req.session.pending.username, e.email, req.session.pending.id);
    if (problem) return res.status(429).json({ error: problem });
    res.json({ success: true });
  } catch (err) {
    console.error(err.message);
    res.status(500).json({ error: 'تعذر الإرسال.' });
  }
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ success: true }));
});

// ----- API: الفحص الشامل للهوست -----
app.post('/api/check', requireAuth, checkLimiter, async (req, res) => {
  const host = sanitizeHost(req.body.host);
  if (!host) {
    return res.status(400).json({ error: 'اسم النطاق أو عنوان IP غير صالح.' });
  }

  const ip = await publicIPv4(host);
  if (!ip) return res.status(400).json({ error: 'العنوان داخلي أو لا يملك IPv4 عاماً.' });

  audit('check', req, req.session.user.username + ' ' + host);
  const [dnsResult, sslResult, httpResult, pingResult] = await Promise.all([
    checkDNS(host),
    checkSSL(host, ip),
    checkHTTP(host, ip),
    checkPing(ip)
  ]);

  res.json({
    host,
    checkedAt: new Date().toISOString(),
    dns: dnsResult,
    ssl: sslResult,
    http: httpResult,
    ping: pingResult
  });
});

app.use((req, res) => res.status(404).sendFile(path.join(__dirname, 'public', '404.html')));
app.use((err, req, res, next) => { console.error(err.message); res.status(err.status || 500).json({ error: 'تعذر تنفيذ الطلب.' }); });

app.listen(PORT, () => {
  console.log(`الموقع يعمل على المنفذ ${PORT}`);
});
