const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 10000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'mini-cloud-data.json');
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12) {
  console.error('Set ADMIN_PASSWORD to a strong password of at least 12 characters in Render Environment.');
  process.exit(1);
}
fs.mkdirSync(DATA_DIR, { recursive: true });
const defaultSettings = {
  state: 'online', activity: 'ระบบพร้อมให้บริการตามปกติ', updated: '',
  showOnline: true, blurOnline: false, reviews: [],
  capacity: {
    '100GB': { total: 100, remaining: 100 }, '250GB': { total: 60, remaining: 60 },
    '500GB': { total: 40, remaining: 40 }, '1TB': { total: 20, remaining: 20 }
  }
};
function readDB() {
  try { return JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); }
  catch { return { orders: [], settings: defaultSettings }; }
}
let db = readDB();
if (!Array.isArray(db.orders)) db.orders = [];
if (!db.settings) db.settings = defaultSettings;
db.settings = { ...defaultSettings, ...db.settings };
if (!Array.isArray(db.settings.reviews)) db.settings.reviews = [];
function saveDB() {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DB_FILE);
}
const sessions = new Map();
const visitors = new Map();
const STATUSES = [
  { label: 'รอตรวจสอบการชำระเงิน', detail: 'ทีมงานกำลังตรวจสอบรายการชำระเงิน', progress: 12 },
  { label: 'กำลังเตรียมระบบ', detail: 'กำลังจัดเตรียมทรัพยากรสำหรับแพ็กเกจของคุณ', progress: 35 },
  { label: 'กำลังติดตั้งระบบ', detail: 'กำลังดำเนินการติดตั้งและตั้งค่าระบบ', progress: 60 },
  { label: 'กำลังตรวจสอบระบบ', detail: 'กำลังตรวจสอบความพร้อมก่อนส่งมอบ', progress: 85 },
  { label: 'พร้อมใช้งาน', detail: 'ระบบของคุณพร้อมแล้ว', progress: 100 }
];
app.use(express.json({ limit: '12mb' }));
app.use(express.static(__dirname));
function requireAdmin(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const expiry = sessions.get(token);
  if (!expiry || expiry < Date.now()) return res.status(401).json({ error: 'กรุณาเข้าสู่ระบบผู้ดูแลใหม่' });
  next();
}
function cleanOrder(o) { const copy = { ...o }; delete copy.slipData; return copy; }
function activeVisitors() {
  const cutoff = Date.now() - 90000;
  for (const [id, last] of visitors) if (last < cutoff) visitors.delete(id);
  return visitors.size;
}
app.get('/api/public', (req, res) => res.json({ settings: db.settings, online: activeVisitors() }));
app.get('/api/customer/:customerId/orders', (req, res) => {
  const customerId = String(req.params.customerId || '').slice(0, 80);
  const key = String(req.query.key || '');
  if (!/^[a-f0-9]{64}$/i.test(key)) return res.status(401).json({ error: 'ไม่สามารถยืนยันบัญชีลูกค้าได้ กรุณาใช้อุปกรณ์เดิมที่ใช้สั่งซื้อ' });
  const keyHash = crypto.createHash('sha256').update(key).digest('hex');
  const orders = db.orders.filter(o => o.customerId === customerId && o.customerKeyHash && o.customerKeyHash === keyHash)
    .map(o => { const copy = cleanOrder(o); delete copy.email; return copy; });
  res.json({ orders });
});
app.post('/api/heartbeat', (req, res) => {
  const id = String(req.body.sessionId || '').slice(0, 100);
  if (id) visitors.set(id, Date.now());
  res.json({ online: activeVisitors() });
});
app.post('/api/admin/login', (req, res) => {
  if (!req.body || req.body.password !== ADMIN_PASSWORD) return res.status(401).json({ error: 'รหัสผ่านไม่ถูกต้อง' });
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, Date.now() + 8 * 60 * 60 * 1000);
  res.json({ token, expiresIn: 28800 });
});
app.get('/api/admin/data', requireAdmin, (req, res) => res.json({ orders: db.orders, settings: db.settings, online: activeVisitors() }));
app.patch('/api/admin/settings', requireAdmin, (req, res) => {
  const s = req.body || {};
  if (!['online', 'maintenance', 'offline'].includes(s.state)) return res.status(400).json({ error: 'สถานะระบบไม่ถูกต้อง' });
  const reviews = Array.isArray(s.reviews) ? s.reviews.slice(0, 40).map(r => ({
    name: String(r.name || '').trim().slice(0, 50),
    stars: Math.max(1, Math.min(5, Math.round(Number(r.stars) || 5))),
    comment: String(r.comment || '').trim().slice(0, 500),
    created: String(r.created || new Date().toISOString()).slice(0, 40)
  })).filter(r => r.name && r.comment) : db.settings.reviews;
  db.settings = {
    ...db.settings, state: s.state,
    activity: String(s.activity || '').slice(0, 500),
    capacity: s.capacity || db.settings.capacity,
    showOnline: s.showOnline === undefined ? db.settings.showOnline : !!s.showOnline,
    blurOnline: s.blurOnline === undefined ? db.settings.blurOnline : !!s.blurOnline,
    reviews,
    updated: new Date().toLocaleString('th-TH')
  };
  saveDB(); res.json({ settings: db.settings });
});
app.post('/api/orders', (req, res) => {
  const { plan, price, email, customerId, customerKey, durationDays, category } = req.body || {};
  if (!plan || !Number.isFinite(Number(price)) || Number(price) <= 0 || !email || !customerId || !/^[a-f0-9]{64}$/i.test(String(customerKey || ''))) return res.status(400).json({ error: 'ข้อมูลคำสั่งซื้อไม่ครบถ้วน กรุณารีเฟรชหน้าเว็บแล้วลองใหม่' });
  if (db.orders.length > 10000) return res.status(429).json({ error: 'ขณะนี้มีคำสั่งซื้อจำนวนมาก กรุณาติดต่อทีมงาน' });
  const code = 'MINI-' + crypto.randomBytes(4).toString('hex').toUpperCase();
  const now = new Date().toISOString();
  const order = {
    code, customerId: String(customerId).slice(0, 80), customerKeyHash: crypto.createHash('sha256').update(String(customerKey)).digest('hex'), plan: String(plan).slice(0, 80), category: String(category || 'monthly'),
    price: Number(price), durationDays: Math.max(1, Number(durationDays) || 30), email: String(email).slice(0, 200),
    created: now, status: 0, payment: 'รอตรวจสอบ', slip: 'ยังไม่ได้แนบสลิป', slipData: '', slipType: '', slipName: '',
    note: '', suspended: false, startedAt: null, expiresAt: null, server: { state: 'provisioning', cpu: 0, ramUsed: 0, ramTotal: 8, storageUsed: 0, storageTotal: 100, bandwidthUsed: 0, bandwidthTotal: 1000, uptime: 'ยังไม่เริ่มนับ', node: 'MINI CLOUD NODE-01', ip: 'ยังไม่กำหนด' }
  };
  db.orders.unshift(order); saveDB(); res.status(201).json({ order: cleanOrder(order) });
});
app.get('/api/orders/:code', (req, res) => {
  const order = db.orders.find(o => o.code === req.params.code);
  if (!order || order.customerId !== String(req.query.customerId || '')) return res.status(404).json({ error: 'ไม่พบคำสั่งซื้อหรือรหัสลูกค้าไม่ตรงกัน' });
  res.json({ order: cleanOrder(order) });
});
app.post('/api/orders/:code/payment', (req, res) => {
  const order = db.orders.find(o => o.code === req.params.code && o.customerId === String(req.body.customerId || ''));
  if (!order) return res.status(404).json({ error: 'ไม่พบคำสั่งซื้อ' });
  const { slipData, slipType, slipName } = req.body;
  if (slipData) {
    if (!/^data:(image\/(jpeg|png|webp)|application\/pdf);base64,/.test(slipData) || slipData.length > 11 * 1024 * 1024) return res.status(400).json({ error: 'ไฟล์สลิปไม่ถูกต้องหรือมีขนาดใหญ่เกินไป' });
    order.slipData = slipData; order.slipType = slipType; order.slipName = String(slipName || 'payment-slip').slice(0, 160); order.slip = order.slipName;
  }
  order.payment = 'แจ้งชำระเงินแล้ว • รอแอดมินตรวจสอบ'; saveDB(); res.json({ order: cleanOrder(order) });
});
app.patch('/api/admin/orders/:code', requireAdmin, (req, res) => {
  const order = db.orders.find(o => o.code === req.params.code);
  if (!order) return res.status(404).json({ error: 'ไม่พบคำสั่งซื้อ' });
  const patch = req.body || {};
  const previousDurationDays = Number(order.durationDays || 30);
  const allowed = ['payment','status','note','server','suspended','durationDays'];
  for (const key of allowed) if (patch[key] !== undefined) order[key] = patch[key];
  if (patch.durationDays !== undefined && order.startedAt && Number(patch.durationDays) > 0 && Number(patch.durationDays) !== previousDurationDays) order.expiresAt = new Date(Date.now() + Number(patch.durationDays) * 86400000).toISOString();
  if (order.payment === 'ชำระเงินสำเร็จ' && !order.startedAt && !order.suspended) {
    order.startedAt = new Date().toISOString();
    order.expiresAt = new Date(Date.now() + Math.max(1, Number(order.durationDays) || 30) * 86400000).toISOString();
  }
  if (order.payment !== 'ชำระเงินสำเร็จ' && !order.startedAt) order.expiresAt = null;
  saveDB(); res.json({ order: cleanOrder(order) });
});
app.get('/api/admin/slips/:code', requireAdmin, (req, res) => {
  const order = db.orders.find(o => o.code === req.params.code);
  if (!order || !order.slipData) return res.status(404).send('ไม่พบสลิป');
  const match = order.slipData.match(/^data:([^;]+);base64,(.+)$/);
  if (!match) return res.status(400).send('ไฟล์ไม่ถูกต้อง');
  res.type(match[1]).send(Buffer.from(match[2], 'base64'));
});
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.listen(PORT, () => console.log(`MINI CLOUD listening on ${PORT}; data: ${DB_FILE}`));
