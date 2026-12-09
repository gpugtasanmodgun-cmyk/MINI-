// Mini Cloud server — ไม่ต้องติดตั้งแพ็กเกจเพิ่ม (ใช้ Node.js ล้วน)
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'changeme';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'orders.json');
const SECRET = crypto.createHash('sha256').update('mini-cloud:' + ADMIN_PASSWORD).digest();
const MAX_BODY = 8 * 1024 * 1024;

fs.mkdirSync(DATA_DIR, { recursive: true });
let orders = [];
try { orders = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (e) { orders = []; }
function save() {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(orders));
  fs.renameSync(tmp, DB_FILE);
}

// ---------- admin token (ลงชื่อด้วย HMAC อยู่รอดแม้เซิร์ฟเวอร์รีสตาร์ท) ----------
function makeToken() {
  const exp = Date.now() + 12 * 3600 * 1000;
  const sig = crypto.createHmac('sha256', SECRET).update(String(exp)).digest('hex');
  return exp + '.' + sig;
}
function validToken(t) {
  if (!t) return false;
  const [exp, sig] = t.split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const good = crypto.createHmac('sha256', SECRET).update(exp).digest('hex');
  return sig.length === good.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good));
}
function isAdmin(req) {
  const m = /(?:^|;\s*)mc_admin=([^;]+)/.exec(req.headers.cookie || '');
  return m && validToken(decodeURIComponent(m[1]));
}

// ---------- helpers ----------
function send(res, code, obj, headers = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(new Error('ไฟล์ใหญ่เกินไป')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(new Error('ข้อมูลไม่ถูกต้อง')); } });
    req.on('error', reject);
  });
}
function newCode() {
  let c;
  do { c = 'MC-' + crypto.randomBytes(3).toString('hex').toUpperCase(); } while (orders.some(o => o.code === c));
  return c;
}
const publicOrder = o => { const { slipData, ...rest } = o; return { ...rest, hasSlip: !!slipData }; };
const num = (v, d = 0) => (Number.isFinite(Number(v)) ? Number(v) : d);
const str = (v, max = 300) => String(v == null ? '' : v).slice(0, max);

// ---------- API ----------
async function api(req, res, url) {
  const p = url.pathname;
  try {
    if (req.method === 'POST' && p === '/api/orders') {
      const b = await readBody(req);
      const email = str(b.email, 200).trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return send(res, 400, { error: 'อีเมลไม่ถูกต้อง' });
      if (!b.plan) return send(res, 400, { error: 'ไม่พบแพ็กเกจ' });
      const order = {
        code: newCode(), plan: str(b.plan, 80), price: num(b.price), currency: b.currency === 'USD' ? 'USD' : 'THB',
        period: str(b.period, 40) || '/ เดือน', email, created: Date.now(),
        payment: 'รอตรวจสอบการชำระเงิน', status: 0, note: '', server: { state: 'provisioning' },
        slipData: '', slipType: '', slipName: ''
      };
      orders.unshift(order); save();
      return send(res, 200, { order: publicOrder(order) });
    }

    let m = /^\/api\/orders\/([^/]+)(\/payment)?$/.exec(p);
    if (m) {
      const code = decodeURIComponent(m[1]).toUpperCase();
      const o = orders.find(x => x.code === code);
      if (m[2] && req.method === 'POST') {
        const b = await readBody(req);
        if (!o || o.email !== str(b.email, 200).trim().toLowerCase()) return send(res, 404, { error: 'ไม่พบคำสั่งซื้อ' });
        if (b.slipData) {
          if (!/^data:(image\/[a-z+.-]+|application\/pdf);base64,/i.test(b.slipData)) return send(res, 400, { error: 'ไฟล์สลิปไม่ถูกต้อง' });
          o.slipData = b.slipData; o.slipType = str(b.slipType, 60); o.slipName = str(b.slipName, 150);
        }
        if (o.payment !== 'ชำระเงินสำเร็จ') o.payment = 'แจ้งชำระเงินแล้ว';
        save();
        return send(res, 200, { order: publicOrder(o) });
      }
      if (!m[2] && req.method === 'GET') {
        const email = str(url.searchParams.get('email'), 200).trim().toLowerCase();
        if (!o || o.email !== email) return send(res, 404, { error: 'ไม่พบคำสั่งซื้อ กรุณาตรวจสอบอีเมลและรหัสอีกครั้ง' });
        return send(res, 200, { order: publicOrder(o) });
      }
    }

    if (req.method === 'POST' && p === '/api/cloud-admin/login') {
      const b = await readBody(req);
      const a = crypto.createHash('sha256').update(String(b.password || '')).digest();
      const z = crypto.createHash('sha256').update(ADMIN_PASSWORD).digest();
      if (!crypto.timingSafeEqual(a, z)) return send(res, 401, { error: 'รหัสผ่านไม่ถูกต้อง' });
      const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
      return send(res, 200, { ok: true }, { 'Set-Cookie': `mc_admin=${encodeURIComponent(makeToken())}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200${secure}` });
    }

    if (p === '/api/cloud-admin/orders' && req.method === 'GET') {
      if (!isAdmin(req)) return send(res, 401, { error: 'หมดเวลาการเข้าสู่ระบบ' });
      return send(res, 200, { orders });
    }

    m = /^\/api\/cloud-admin\/orders\/([^/]+)$/.exec(p);
    if (m && req.method === 'PUT') {
      if (!isAdmin(req)) return send(res, 401, { error: 'หมดเวลาการเข้าสู่ระบบ' });
      const o = orders.find(x => x.code === decodeURIComponent(m[1]).toUpperCase());
      if (!o) return send(res, 404, { error: 'ไม่พบคำสั่งซื้อ' });
      const b = await readBody(req);
      o.payment = str(b.payment, 60) || o.payment;
      o.status = Math.max(0, Math.min(4, Math.round(num(b.status, o.status))));
      o.note = str(b.note, 500);
      const d = new Date();
      o.server = {
        state: ['online', 'maintenance', 'offline', 'provisioning'].includes(b.state) ? b.state : 'online',
        cpu: num(b.cpu), ramUsed: num(b.ramUsed), ramTotal: num(b.ramTotal, 8),
        storageUsed: num(b.storageUsed), storageTotal: num(b.storageTotal, 100),
        bandwidthUsed: num(b.bandwidthUsed), bandwidthTotal: num(b.bandwidthTotal, 1000),
        uptime: str(b.uptime, 60), expiresAt: str(b.expiresAt, 20), node: str(b.node, 80), ip: str(b.ip, 80),
        updated: d.toLocaleString('th-TH', { timeZone: 'Asia/Bangkok' })
      };
      save();
      return send(res, 200, { order: o });
    }
    return send(res, 404, { error: 'ไม่พบ API นี้' });
  } catch (e) {
    return send(res, 500, { error: e.message || 'เซิร์ฟเวอร์ผิดพลาด' });
  }
}

// ---------- server ----------
http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname.startsWith('/api/')) return api(req, res, url);
  if (url.pathname === '/' || url.pathname === '/index.html') {
    return fs.readFile(path.join(__dirname, 'index.html'), (err, buf) => {
      if (err) { res.writeHead(500); return res.end('index.html not found'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.end(buf);
    });
  }
  if (url.pathname.startsWith('/assets/')) {
    const types = { '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.gif': 'image/gif', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.mp3': 'audio/mpeg', '.mp4': 'video/mp4', '.css': 'text/css', '.js': 'text/javascript', '.woff2': 'font/woff2' };
    const dir = path.join(__dirname, 'assets');
    const file = path.join(dir, decodeURIComponent(url.pathname.slice(8)));
    if (!file.startsWith(dir + path.sep)) { res.writeHead(403); return res.end('Forbidden'); }
    return fs.readFile(file, (err, buf) => {
      if (err) { res.writeHead(404); return res.end('Not found'); }
      res.writeHead(200, { 'Content-Type': types[path.extname(file).toLowerCase()] || 'application/octet-stream', 'Cache-Control': 'public, max-age=86400' });
      res.end(buf);
    });
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found');
}).listen(PORT, () => {
  console.log('Mini Cloud running on port ' + PORT);
  if (ADMIN_PASSWORD === 'changeme') console.warn('⚠ ยังไม่ได้ตั้ง ADMIN_PASSWORD — ใช้รหัส changeme ชั่วคราว');
});
