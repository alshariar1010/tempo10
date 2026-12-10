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
  fcmServiceAccount: { type: String, default: '' },
}));
const visitSchema = new mongoose.Schema({
  deviceId: String,
  day: String,
  at: { type: Date, default: Date.now },
});
visitSchema.index({ deviceId: 1, day: 1 }, { unique: true });
const Visit = mongoose.model('Visit', visitSchema);
const Device = mongoose.model('Device', new mongoose.Schema({
  token: { type: String, unique: true },
  seen: { type: Date, default: Date.now },
}));

const getSettings = () =>
  Settings.findOneAndUpdate({ key: 'main' }, { $setOnInsert: { key: 'main' } }, { upsert: true, new: true });

/* ---------- Firebase Cloud Messaging (HTTP v1), no extra packages ---------- */
const b64u = (v) => Buffer.from(v).toString('base64url');
let tokenCache = { value: '', exp: 0, who: '' };

async function googleAccessToken(sa) {
  if (tokenCache.value && tokenCache.who === sa.client_email && tokenCache.exp > Date.now() + 60000) {
    return tokenCache.value;
  }
  const now = Math.floor(Date.now() / 1000);
  const head = b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64u(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.messaging',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600,
  }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(head + '.' + claim);
  const signature = signer.sign(sa.private_key).toString('base64url');
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: head + '.' + claim + '.' + signature,
    }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error(j.error_description || j.error || 'Google sign-in failed');
  tokenCache = { value: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000, who: sa.client_email };
  return j.access_token;
}

function parseServiceAccount(text) {
  let sa;
  try { sa = JSON.parse(text); } catch (e) { throw new Error('That is not valid JSON. Paste the whole file.'); }
  if (!sa.client_email || !sa.private_key || !sa.project_id) {
    throw new Error('This does not look like a Firebase service account key (client_email, private_key, project_id).');
  }
  return sa;
}

async function sendOne(sa, accessToken, token, title, body) {
  const r = await fetch(`https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + accessToken, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: {
        token,
        notification: { title, body },
        android: { priority: 'HIGH', notification: { channel_id: 'reminders' } },
      },
    }),
  });
  if (r.ok) return { ok: true };
  const j = await r.json().catch(() => ({}));
  const err = j.error || {};
  const code = ((err.details || []).find((d) => d.errorCode) || {}).errorCode || err.status || '';
  return { ok: false, gone: code === 'UNREGISTERED' || code === 'NOT_FOUND', message: err.message || ('HTTP ' + r.status) };
}

/* ---------- app and public API ---------- */

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '20kb' }));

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

// the phone gives its FCM token here
const devHits = new Map();
app.post('/api/device', wrap(async (req, res) => {
  const h = devHits.get(req.ip) || { n: 0, t: Date.now() };
  if (Date.now() - h.t > 3600 * 1000) { h.n = 0; h.t = Date.now(); }
  if (++h.n > 120) return res.status(429).json({ ok: false });
  devHits.set(req.ip, h);
  const token = String((req.body && req.body.token) || '');
  if (!/^[\w:.\-]{40,4096}$/.test(token)) return res.status(400).json({ ok: false });
  await Device.updateOne({ token }, { $set: { seen: new Date() }, $setOnInsert: { token } }, { upsert: true });
  res.json({ ok: true });
}));

/* ---------- admin auth ---------- */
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

/* ---------- admin API ---------- */
app.use('/admin/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
app.get('/admin/api/me', auth, (req, res) => res.json({ ok: true }));

app.get('/admin/api/settings', auth, wrap(async (req, res) => {
  const s = await getSettings();
  let projectId = '';
  try { projectId = JSON.parse(s.fcmServiceAccount).project_id || ''; } catch (e) {}
  res.json({ enabled: s.enabled, siteUrl: s.siteUrl, seconds: s.seconds, fcmSet: !!projectId, fcmProject: projectId });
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
  if (b.fcmServiceAccount) {
    const sa = parseServiceAccount(String(b.fcmServiceAccount));
    await googleAccessToken(sa); // proves the key really works before saving it
    set.fcmServiceAccount = JSON.stringify(sa);
  }
  if (b.clearFcm) set.fcmServiceAccount = '';
  await Settings.updateOne({ key: 'main' }, { $set: set }, { upsert: true });
  res.json({ ok: true });
}));

app.get('/admin/api/stats', auth, wrap(async (req, res) => {
  const today = new Date().toLocaleDateString('en-CA', { timeZone: TZ });
  const [total, todayCount, registered, days] = await Promise.all([
    Visit.countDocuments(),
    Visit.countDocuments({ day: today }),
    Device.countDocuments(),
    Visit.aggregate([{ $group: { _id: '$day', n: { $sum: 1 } } }, { $sort: { _id: -1 } }, { $limit: 7 }]),
  ]);
  res.json({ today: todayCount, total, registered, days: days.reverse().map((d) => ({ day: d._id, n: d.n })) });
}));

app.post('/admin/api/push', auth, wrap(async (req, res) => {
  const title = String((req.body && req.body.title) || '').trim().slice(0, 60) || 'Tempo';
  const message = String((req.body && req.body.message) || '').trim().slice(0, 300);
  if (!message) return res.status(400).json({ error: 'Write a message first' });
  const s = await getSettings();
  if (!s.fcmServiceAccount) return res.status(400).json({ error: 'Add your Firebase key first (Push setup card)' });
  const sa = JSON.parse(s.fcmServiceAccount);
  const devices = await Device.find({}, { token: 1 }).lean();
  if (!devices.length) return res.status(400).json({ error: 'No devices yet. Open the app on a phone once while online.' });

  const at = await googleAccessToken(sa);
  let sent = 0; let failed = 0; let firstError = '';
  const gone = [];
  for (let i = 0; i < devices.length; i += 20) {
    const chunk = devices.slice(i, i + 20);
    const results = await Promise.all(chunk.map((d) => sendOne(sa, at, d.token, title, message).catch((e) => ({ ok: false, message: e.message }))));
    results.forEach((r, k) => {
      if (r.ok) sent++;
      else {
        failed++;
        if (r.gone) gone.push(chunk[k].token); else if (!firstError) firstError = r.message;
      }
    });
  }
  if (gone.length) await Device.deleteMany({ token: { $in: gone } });
  res.json({ ok: true, sent, failed, removed: gone.length, error: firstError });
}));

app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => { // eslint-disable-line
  console.error(err);
  res.status(500).json({ error: err && err.message ? err.message : 'Server error' });
});

mongoose.connect(MONGODB_URI).then(() => {
  app.listen(PORT, () => console.log('Admin panel running on port ' + PORT));
}).catch((e) => { console.error('MongoDB connection failed:', e.message); process.exit(1); });
