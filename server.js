require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const crypto = require('crypto');
const path = require('path');

const { MONGODB_URI, ADMIN_PASSWORD } = process.env;
if (!MONGODB_URI || !ADMIN_PASSWORD) {
  console.error('Missing MONGODB_URI or ADMIN_PASSWORD. Fill them in the .env file.');
  process.exit(1);
}
const PORT = process.env.PORT || 3000;
const TZ = process.env.TIMEZONE || 'Asia/Dhaka';

/* ---------- tiny signed-cookie session (no extra packages) ---------- */
const KEY = crypto.createHash('sha256').update('tempo-session:' + ADMIN_PASSWORD).digest();
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest();
const sign = (v) => crypto.createHmac('sha256', KEY).update(v).digest('base64url');
const makeToken = () => { const exp = Date.now() + 7 * 864e5; return exp + '.' + sign(String(exp)); };
const validToken = (t) => {
  if (!t) return false;
  const [exp, sig] = t.split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const good = sign(exp);
  return sig.length === good.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good));
};
const readCookie = (req) =>
  (req.headers.cookie || '').split(';').map((s) => s.trim()).find((s) => s.startsWith('tempo_admin='))?.slice(12);
const auth = (req, res, next) => (validToken(readCookie(req)) ? next() : res.status(401).json({ error: 'auth' }));
const wrap = (fn) => (req, res, next) => fn(req, res).catch(next);

/* ---------- models ---------- */
const Settings = mongoose.model('Settings', new mongoose.Schema({
  key: { type: String, unique: true },
  enabled: { type: Boolean, default: true },
  siteUrl: { type: String, default: '' },
  seconds: { type: Number, default: 10 },
  oneSignalAppId: { type: String, default: '' },
  oneSignalApiKey: { type: String, default: '' },
}));
const visitSchema = new mongoose.Schema({
  deviceId: String,
  day: String,
  at: { type: Date, default: Date.now },
});
visitSchema.index({ deviceId: 1, day: 1 }, { unique: true });
const Visit = mongoose.model('Visit', visitSchema);

const getSettings = () =>
  Settings.findOneAndUpdate({ key: 'main' }, { $setOnInsert: { key: 'main' } }, { upsert: true, new: true });

/* ---------- app ---------- */
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '20kb' }));

// public API used by the mobile app
app.get('/api/config', wrap(async (req, res) => {
  const s = await getSettings();
  res.set('Cache-Control', 'no-store');
  res.json({ enabled: s.enabled, siteUrl: s.siteUrl, seconds: s.seconds });
}));

app.post('/api/visit', wrap(async (req, res) => {
  const { deviceId, day } = req.body || {};
  if (!/^[a-f0-9]{8,64}$/.test(deviceId || '') || !/^\d{4}-\d{2}-\d{2}$/.test(day || '')) {
    return res.status(400).json({ ok: false });
  }
  await Visit.updateOne({ deviceId, day }, { $setOnInsert: { deviceId, day, at: new Date() } }, { upsert: true });
  res.json({ ok: true });
}));

// admin auth
const attempts = new Map();
app.post('/admin/login', (req, res) => {
  const a = attempts.get(req.ip) || { n: 0, t: Date.now() };
  if (Date.now() - a.t > 15 * 60 * 1000) { a.n = 0; a.t = Date.now(); }
  if (a.n >= 8) return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
  const ok = crypto.timingSafeEqual(sha((req.body && req.body.password) || ''), sha(ADMIN_PASSWORD));
  if (!ok) { a.n++; attempts.set(req.ip, a); return res.status(401).json({ error: 'Wrong password' }); }
  attempts.delete(req.ip);
  res.setHeader('Set-Cookie',
    `tempo_admin=${makeToken()}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${req.secure ? '; Secure' : ''}`);
  res.json({ ok: true });
});
app.post('/admin/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'tempo_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
  res.json({ ok: true });
});

// admin API
app.use('/admin/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
app.get('/admin/api/me', auth, (req, res) => res.json({ ok: true }));

app.get('/admin/api/settings', auth, wrap(async (req, res) => {
  const s = await getSettings();
  res.json({
    enabled: s.enabled, siteUrl: s.siteUrl, seconds: s.seconds,
    oneSignalAppId: s.oneSignalAppId, apiKeySet: !!s.oneSignalApiKey,
  });
}));

app.put('/admin/api/settings', auth, wrap(async (req, res) => {
  const b = req.body || {};
  const set = {};
  if ('enabled' in b) set.enabled = !!b.enabled;
  if ('siteUrl' in b) {
    const u = String(b.siteUrl).trim();
    if (u && !/^https?:\/\//i.test(u)) return res.status(400).json({ error: 'URL must start with http:// or https://' });
    set.siteUrl = u;
  }
  if ('seconds' in b) {
    const n = Math.round(Number(b.seconds));
    if (!(n >= 1 && n <= 300)) return res.status(400).json({ error: 'Seconds must be between 1 and 300' });
    set.seconds = n;
  }
  if ('oneSignalAppId' in b) set.oneSignalAppId = String(b.oneSignalAppId).trim();
  if (b.oneSignalApiKey) set.oneSignalApiKey = String(b.oneSignalApiKey).trim();
  await Settings.updateOne({ key: 'main' }, { $set: set }, { upsert: true });
  res.json({ ok: true });
}));

app.get('/admin/api/stats', auth, wrap(async (req, res) => {
  const today = new Date().toLocaleDateString('en-CA', { timeZone: TZ });
  const [total, todayCount, dev, days] = await Promise.all([
    Visit.countDocuments(),
    Visit.countDocuments({ day: today }),
    Visit.aggregate([{ $group: { _id: '$deviceId' } }, { $count: 'n' }]),
    Visit.aggregate([{ $group: { _id: '$day', n: { $sum: 1 } } }, { $sort: { _id: -1 } }, { $limit: 7 }]),
  ]);
  res.json({
    today: todayCount, total, devices: dev[0] ? dev[0].n : 0,
    days: days.reverse().map((d) => ({ day: d._id, n: d.n })),
  });
}));

app.post('/admin/api/push', auth, wrap(async (req, res) => {
  const { title, message } = req.body || {};
  if (!message || !String(message).trim()) return res.status(400).json({ error: 'Write a message first' });
  const s = await getSettings();
  if (!s.oneSignalAppId || !s.oneSignalApiKey) {
    return res.status(400).json({ error: 'Save your OneSignal App ID and REST API key first' });
  }
  const r = await fetch('https://api.onesignal.com/notifications?c=push', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Key ' + s.oneSignalApiKey },
    body: JSON.stringify({
      app_id: s.oneSignalAppId,
      target_channel: 'push',
      included_segments: ['Subscribed Users'],
      headings: { en: String(title || 'Tempo') },
      contents: { en: String(message) },
    }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) return res.status(502).json({ error: (j.errors && JSON.stringify(j.errors)) || 'OneSignal error ' + r.status });
  res.json({ ok: true, id: j.id });
}));

app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => { // eslint-disable-line
  console.error(err);
  res.status(500).json({ error: 'Server error' });
});

mongoose.connect(MONGODB_URI).then(() => {
  app.listen(PORT, () => console.log('Admin panel running on port ' + PORT));
}).catch((e) => { console.error('MongoDB connection failed:', e.message); process.exit(1); });
