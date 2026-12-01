'use strict';

const http = require('node:http');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const SECRET_FILE = path.join(DATA_DIR, 'session-secret.key');
const SESSION_TTL_SECONDS = 60 * 60 * 12;
const MAX_BODY_BYTES = 10 * 1024 * 1024;

loadEnvFile();
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';

function loadEnvFile() {
  const file = path.join(ROOT, '.env');
  if (!fs.existsSync(file)) return;
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!match || match[1] in process.env) continue;
    process.env[match[1]] = match[2].replace(/^(['"])(.*)\1$/, '$2');
  }
}

let sessionSecret;
let db = { users: [], complaints: [], notifications: [] };
let writeQueue = Promise.resolve();
const loginAttempts = new Map();

const json = (res, status, payload, extraHeaders = {}) => {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
    ...extraHeaders
  });
  res.end(body);
};

function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, key) => {
      if (err) reject(err);
      else resolve({ salt, hash: key.toString('hex') });
    });
  });
}

async function verifyPassword(password, record) {
  const result = await hashPassword(password, record.salt);
  return safeEqual(result.hash, record.hash);
}

function normalizePhone(value) {
  const digits = String(value || '').replace(/\D/g, '');
  if (/^91[6-9]\d{9}$/.test(digits)) return '+' + digits;
  if (/^[6-9]\d{9}$/.test(digits)) return '+91' + digits;
  return null;
}

function phoneDigits(value) {
  return String(value || '').replace(/\D/g, '').replace(/^91(?=[6-9]\d{9}$)/, '');
}

function signToken(user) {
  const payload = Buffer.from(JSON.stringify({ sub: user.id, role: user.role, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS })).toString('base64url');
  const signature = crypto.createHmac('sha256', sessionSecret).update(payload).digest('base64url');
  return payload + '.' + signature;
}

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index > 0) out[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim());
  }
  return out;
}

function authCookie(token, clear = false) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  return clear
    ? `gramsetu_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`
    : `gramsetu_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_TTL_SECONDS}${secure}`;
}

function readSession(req) {
  const token = parseCookies(req).gramsetu_session;
  if (!token) return null;
  const [payload, signature] = token.split('.');
  if (!payload || !signature) return null;
  const expected = crypto.createHmac('sha256', sessionSecret).update(payload).digest('base64url');
  if (!safeEqual(signature, expected)) return null;
  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!claims.sub || claims.exp < Date.now() / 1000) return null;
    const user = db.users.find(u => u.id === claims.sub && u.role === claims.role);
    if (!user) return null;
    return { id: user.id, name: user.name, phone: user.phone, role: user.role };
  } catch {
    return null;
  }
}

function requireAuth(req, res, role) {
  const user = readSession(req);
  if (!user) {
    json(res, 401, { error: 'Please sign in to continue.' });
    return null;
  }
  if (role && user.role !== role) {
    json(res, 403, { error: 'You do not have permission to access this page.' });
    return null;
  }
  return user;
}

async function readBody(req) {
  let total = 0;
  const chunks = [];
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) throw Object.assign(new Error('Request is too large.'), { status: 413 });
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw Object.assign(new Error('Invalid JSON request.'), { status: 400 }); }
}

function saveDb() {
  writeQueue = writeQueue.then(async () => {
    const temp = DB_FILE + '.tmp';
    await fsp.writeFile(temp, JSON.stringify(db, null, 2), { mode: 0o600 });
    await fsp.rename(temp, DB_FILE);
  });
  return writeQueue;
}

function smsConfigured() {
  return Boolean(process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN &&
    (process.env.TWILIO_FROM || process.env.TWILIO_MESSAGING_SERVICE_SID));
}

async function sendSms(phone, message, complaintId = '') {
  const to = normalizePhone(phone);
  const log = { id: crypto.randomUUID(), complaintId, to: to || '', message, accepted: false, reason: '', created: new Date().toISOString() };
  if (!to) {
    log.reason = 'no_phone';
  } else if (!smsConfigured()) {
    log.reason = 'not_configured';
  } else {
    try {
      const sid = process.env.TWILIO_ACCOUNT_SID;
      const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(sid)}/Messages.json`;
      const form = new URLSearchParams({ To: to, Body: message });
      if (process.env.TWILIO_MESSAGING_SERVICE_SID) form.set('MessagingServiceSid', process.env.TWILIO_MESSAGING_SERVICE_SID);
      else form.set('From', process.env.TWILIO_FROM);
      const auth = Buffer.from(`${sid}:${process.env.TWILIO_AUTH_TOKEN}`).toString('base64');
      const response = await fetch(url, { method: 'POST', headers: { Authorization: `Basic ${auth}`, 'Content-Type': 'application/x-www-form-urlencoded' }, body: form });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(result.message || `SMS provider returned ${response.status}`);
      log.accepted = true;
      log.providerId = result.sid || '';
      log.reason = 'sent';
    } catch (error) {
      log.reason = 'failed';
      log.error = String(error.message || 'SMS sending failed').slice(0, 240);
      console.error('SMS delivery failed:', log.error);
    }
  }
  db.notifications.unshift(log);
  db.notifications = db.notifications.slice(0, 200);
  await saveDb();
  return { accepted: log.accepted, reason: log.reason };
}

function publicComplaint(c) {
  return { id: c.id, category: c.category, ward: c.ward, gps: c.gps, description: c.description, photo: c.photo, stage: c.stage, created: c.created };
}

function stats() {
  return {
    total: db.complaints.length,
    received: db.complaints.filter(c => c.stage === 0).length,
    working: db.complaints.filter(c => c.stage === 1 || c.stage === 2).length,
    resolved: db.complaints.filter(c => c.stage === 3).length,
    recent: [...db.complaints].sort((a, b) => new Date(b.created) - new Date(a.created)).slice(0, 5).map(c => ({ id: c.id, category: c.category, ward: c.ward, gps: '', stage: c.stage, created: c.created })),
    smsConfigured: smsConfigured()
  };
}

async function seedAdmin() {
  const phone = phoneDigits(process.env.ADMIN_PHONE);
  const password = process.env.ADMIN_PASSWORD || '';
  if (!phone || !password) {
    console.warn('Admin account not seeded. Set ADMIN_PHONE and ADMIN_PASSWORD in .env.');
    return;
  }
  if (password.length < 12) throw new Error('ADMIN_PASSWORD must be at least 12 characters long.');
  const existing = db.users.find(u => u.phone === phone && u.role === 'admin');
  if (existing) return;
  const credentials = await hashPassword(password);
  db.users.push({ id: crypto.randomUUID(), name: 'Panchayat Administrator', phone, role: 'admin', ...credentials, created: new Date().toISOString() });
  await saveDb();
  console.log(`Admin account created for mobile number ${phone}.`);
}

async function routeApi(req, res, url) {
  const method = req.method;
  const pathname = url.pathname;

  if (method === 'GET' && pathname === '/api/health') return json(res, 200, { ok: true, smsConfigured: smsConfigured() });
  if (method === 'GET' && pathname === '/api/me') return json(res, 200, { user: readSession(req) });
  if (method === 'GET' && pathname === '/api/public/summary') return json(res, 200, stats());

  if (method === 'POST' && pathname === '/api/auth/register') {
    const body = await readBody(req);
    const name = String(body.name || '').trim();
    const phone = phoneDigits(body.phone);
    const password = String(body.password || '');
    if (name.length < 2 || name.length > 80) return json(res, 400, { error: 'Enter your name (2–80 characters).' });
    if (!/^[6-9]\d{9}$/.test(phone)) return json(res, 400, { error: 'Enter a valid 10-digit Indian mobile number.' });
    if (password.length < 8 || password.length > 128) return json(res, 400, { error: 'Password must be 8–128 characters long.' });
    if (db.users.some(u => u.phone === phone)) return json(res, 409, { error: 'An account already exists for this mobile number.' });
    const credentials = await hashPassword(password);
    const user = { id: crypto.randomUUID(), name, phone, role: 'citizen', ...credentials, created: new Date().toISOString() };
    db.users.push(user);
    await saveDb();
    const safeUser = { id: user.id, name: user.name, phone: user.phone, role: user.role };
    return json(res, 201, { user: safeUser }, { 'Set-Cookie': authCookie(signToken(user)) });
  }

  if (method === 'POST' && pathname === '/api/auth/login') {
    const ip = req.socket.remoteAddress || 'unknown';
    const attempt = loginAttempts.get(ip) || { count: 0, until: Date.now() + 60_000 };
    if (attempt.until < Date.now()) { attempt.count = 0; attempt.until = Date.now() + 60_000; }
    if (attempt.count >= 8) return json(res, 429, { error: 'Too many sign-in attempts. Try again in one minute.' });
    const body = await readBody(req);
    const phone = phoneDigits(body.phone);
    const user = db.users.find(u => u.phone === phone);
    const ok = user ? await verifyPassword(String(body.password || ''), user) : false;
    if (!ok) {
      attempt.count += 1; loginAttempts.set(ip, attempt);
      return json(res, 401, { error: 'Mobile number or password is incorrect.' });
    }
    loginAttempts.delete(ip);
    return json(res, 200, { user: { id: user.id, name: user.name, phone: user.phone, role: user.role } }, { 'Set-Cookie': authCookie(signToken(user)) });
  }

  if (method === 'POST' && pathname === '/api/auth/logout') {
    return json(res, 200, { ok: true }, { 'Set-Cookie': authCookie('', true) });
  }

  if (method === 'GET' && pathname === '/api/complaints/mine') {
    const user = requireAuth(req, res);
    if (!user) return;
    const list = db.complaints.filter(c => c.userId === user.id).sort((a, b) => new Date(b.created) - new Date(a.created)).map(publicComplaint);
    return json(res, 200, list);
  }

  if (method === 'POST' && pathname === '/api/complaints') {
    const user = requireAuth(req, res, 'citizen');
    if (!user) return;
    const body = await readBody(req);
    const allowedCategories = ['water', 'light', 'drain', 'garbage'];
    const category = String(body.category || '');
    const description = String(body.description || '').trim();
    const requestedWard = Number(body.ward || 0);
    const ward = Number.isInteger(requestedWard) && requestedWard >= 1 && requestedWard <= 10 ? requestedWard : 0;
    const phone = phoneDigits(body.phone || user.phone);
    const gps = String(body.gps || '').slice(0, 80);
    const photo = String(body.photo || '');
    if (!allowedCategories.includes(category)) return json(res, 400, { error: 'Choose a valid complaint category.' });
    if (!description || description.length > 500) return json(res, 400, { error: 'Add a complaint description (up to 500 characters).' });
    if (!(Number.isInteger(ward) && ward >= 1 && ward <= 10) && !gps) return json(res, 400, { error: 'Select a ward or share the location.' });
    if (!/^[6-9]\d{9}$/.test(phone)) return json(res, 400, { error: 'Enter a valid mobile number for SMS updates.' });
    if (photo && (!photo.startsWith('data:image/jpeg;base64,') || photo.length > 8_000_000)) return json(res, 400, { error: 'Photo must be a compressed JPEG image under the upload limit.' });
    const maxId = db.complaints.reduce((max, c) => Math.max(max, Number(String(c.id).replace(/\D/g, '')) || 0), 42);
    const complaint = { id: 'GP-' + String(maxId + 1).padStart(4, '0'), category, ward, gps, description, phone, photo, stage: 0, userId: user.id, created: new Date().toISOString() };
    db.complaints.unshift(complaint);
    await saveDb();
    const sms = await sendSms(phone, `GramSetu: Your complaint ${complaint.id} has been received. We will notify you when its status changes.`, complaint.id);
    return json(res, 201, { complaint: publicComplaint(complaint), sms });
  }

  if (method === 'GET' && pathname.startsWith('/api/track/')) {
    const id = decodeURIComponent(pathname.slice('/api/track/'.length)).toUpperCase();
    const complaint = db.complaints.find(c => c.id === id);
    if (!complaint) return json(res, 404, { error: 'No complaint found with that reference. Check the number and try again.' });
    return json(res, 200, { id: complaint.id, category: complaint.category, ward: complaint.ward, stage: complaint.stage, created: complaint.created });
  }

  if (method === 'GET' && pathname === '/api/admin/complaints') {
    const user = requireAuth(req, res, 'admin');
    if (!user) return;
    return json(res, 200, [...db.complaints].sort((a, b) => new Date(b.created) - new Date(a.created)));
  }

  if (method === 'GET' && pathname === '/api/admin/notifications') {
    const user = requireAuth(req, res, 'admin');
    if (!user) return;
    return json(res, 200, db.notifications.slice(0, 30));
  }

  const statusMatch = pathname.match(/^\/api\/admin\/complaints\/([^/]+)\/status$/);
  if (method === 'PATCH' && statusMatch) {
    const user = requireAuth(req, res, 'admin');
    if (!user) return;
    const id = decodeURIComponent(statusMatch[1]);
    const complaint = db.complaints.find(c => c.id === id);
    if (!complaint) return json(res, 404, { error: 'Complaint not found.' });
    const body = await readBody(req);
    if (body.advance !== true || complaint.stage >= 3) return json(res, 400, { error: 'This complaint cannot move to another stage.' });
    complaint.stage += 1;
    complaint.updated = new Date().toISOString();
    await saveDb();
    const statusText = ['received', 'assigned', 'in progress', 'resolved'][complaint.stage];
    const sms = await sendSms(complaint.phone, `GramSetu update: Complaint ${complaint.id} is now ${statusText}.`, complaint.id);
    return json(res, 200, { complaint: { id: complaint.id, stage: complaint.stage }, sms });
  }

  return json(res, 404, { error: 'API endpoint not found.' });
}

async function serveStatic(req, res, url) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'Method not allowed.' });
  let pathname;
  try { pathname = decodeURIComponent(url.pathname); } catch { return json(res, 400, { error: 'Invalid path.' }); }
  if (pathname === '/') pathname = '/index.html';
  const base = path.resolve(ROOT);
  const file = path.resolve(base, '.' + pathname);
  if (!file.startsWith(base + path.sep) || ['server.js', 'package.json', '.env'].includes(path.basename(file)) || pathname.startsWith('/data/')) {
    res.writeHead(404); res.end('Not found'); return;
  }
  try {
    const stat = await fsp.stat(file);
    if (!stat.isFile()) throw new Error('Not a file');
    const ext = path.extname(file).toLowerCase();
    const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.svg': 'image/svg+xml', '.txt': 'text/plain; charset=utf-8' };
    res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600' });
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(file).pipe(res);
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Not found');
  }
}

async function main() {
  await fsp.mkdir(DATA_DIR, { recursive: true, mode: 0o700 });
  try { db = JSON.parse(await fsp.readFile(DB_FILE, 'utf8')); }
  catch { await saveDb(); }
  db.users ||= []; db.complaints ||= []; db.notifications ||= [];
  try { sessionSecret = await fsp.readFile(SECRET_FILE); }
  catch { sessionSecret = crypto.randomBytes(48); await fsp.writeFile(SECRET_FILE, sessionSecret, { mode: 0o600, flag: 'wx' }).catch(async () => { sessionSecret = await fsp.readFile(SECRET_FILE); }); }
  await seedAdmin();

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      if (url.pathname.startsWith('/api/')) await routeApi(req, res, url);
      else await serveStatic(req, res, url);
    } catch (error) {
      console.error(error);
      if (!res.headersSent) json(res, error.status || 500, { error: error.status ? error.message : 'Unexpected server error.' });
      else res.destroy();
    }
  });
  server.listen(PORT, HOST, () => {
    console.log(`GramSetu is running at http://localhost:${PORT}`);
    console.log(`SMS notifications: ${smsConfigured() ? 'Twilio configured' : 'not configured (demo status only)'}`);
  });
}

main().catch(error => { console.error(error); process.exit(1); });
