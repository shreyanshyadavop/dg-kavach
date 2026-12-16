'use strict';
/**
 * DG Kavach — authentication API (zero dependencies, Node.js >= 18, built-ins only)
 *
 * Endpoints
 *   GET  /health
 *   POST /api/auth/register   { name, email, password }
 *   POST /api/auth/login      { email, password }
 *   POST /api/auth/logout
 *   GET  /api/auth/me
 *
 * Security design
 *   - Passwords: scrypt (N=16384, r=8, p=1) with a per-user 16-byte random salt.
 *   - Verification: crypto.timingSafeEqual; unknown emails run a dummy scrypt
 *     verification so login timing does not reveal whether an account exists.
 *   - Sessions: 32-byte random tokens. Only the SHA-256 hash of a token is
 *     stored, so a leaked data file does not leak usable session tokens.
 *   - Cookie: HttpOnly + SameSite=Lax (+ Secure in production). The API also
 *     accepts `Authorization: Bearer <token>` for non-browser clients.
 *   - Abuse controls: per-IP rate limiting, and account lockout after
 *     MAX_FAILED_ATTEMPTS failed logins for LOCKOUT_MINUTES.
 *   - Hardening: strict input validation, 16 KB body cap, security headers,
 *     CORS restricted to ALLOWED_ORIGIN, generic error messages.
 *
 * Storage
 *   A JSON file (DATA_FILE) with atomic writes (temp file + rename). This is
 *   for local development and small single-instance deployments only. For
 *   production with real users, swap the store for Postgres (e.g. Supabase):
 *   keep the same endpoint contract, move `users` and `sessions` into tables,
 *   hash passwords server-side exactly as here, and put the API behind HTTPS.
 *   See ../docs/DEPLOYMENT.md.
 */

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { promisify } = require('node:util');

const scrypt = promisify(crypto.scrypt);

// ------------------------------------------------------------------ config
const PORT = Number(process.env.PORT || 3000);
const DATA_FILE = process.env.DATA_FILE
  ? path.resolve(process.env.DATA_FILE)
  : path.join(__dirname, 'data', 'users.json');
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || ''; // e.g. https://shreyanshyadavop.github.io
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true' || IS_PRODUCTION;
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_HOURS || 24 * 7) * 60 * 60 * 1000;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const BODY_LIMIT_BYTES = 16 * 1024;
const COOKIE_NAME = 'dgk_session';

const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const KEY_LENGTH = 64;

// ------------------------------------------------------------------- store
let store = { users: [], sessions: [] };

function loadStore() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed.users) && Array.isArray(parsed.sessions)) {
      store = parsed;
    }
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error(`Warning: could not read ${DATA_FILE} (${err.message}); starting empty.`);
    }
  }
  pruneSessions();
}

function saveStore() {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  const tmp = `${DATA_FILE}.tmp-${crypto.randomBytes(6).toString('hex')}`;
  fs.writeFileSync(tmp, JSON.stringify(store, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE); // atomic on the same filesystem
}

function pruneSessions() {
  const now = Date.now();
  store.sessions = store.sessions.filter((s) => s.expiresAt > now);
}

// -------------------------------------------------------------- primitives
async function hashPassword(password, saltHex) {
  const derived = await scrypt(password, Buffer.from(saltHex, 'hex'), KEY_LENGTH, SCRYPT_PARAMS);
  return derived.toString('hex');
}

async function verifyPassword(password, user) {
  const candidate = Buffer.from(await hashPassword(password, user.salt), 'hex');
  const expected = Buffer.from(user.passwordHash, 'hex');
  return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
}

// Dummy credentials so unknown-email logins cost the same scrypt work.
const DUMMY_USER = {
  salt: crypto.randomBytes(16).toString('hex'),
  passwordHash: crypto.randomBytes(KEY_LENGTH).toString('hex'),
};

const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');

function createSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  store.sessions.push({
    tokenHash: sha256(token),
    userId,
    createdAt: Date.now(),
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  saveStore();
  return token;
}

function sessionFromRequest(req) {
  let token = null;
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) token = auth.slice(7).trim();
  if (!token && req.headers.cookie) {
    for (const part of req.headers.cookie.split(';')) {
      const [name, ...rest] = part.trim().split('=');
      if (name === COOKIE_NAME) token = decodeURIComponent(rest.join('='));
    }
  }
  if (!token) return null;
  const tokenHash = sha256(token);
  const session = store.sessions.find((s) => s.tokenHash === tokenHash);
  if (!session || session.expiresAt <= Date.now()) return null;
  return { session, token };
}

function sessionCookie(token) {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (COOKIE_SECURE) parts.push('Secure');
  return parts.join('; ');
}

const clearCookie = () =>
  `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${COOKIE_SECURE ? '; Secure' : ''}`;

const publicUser = (user) => ({ id: user.id, name: user.name, email: user.email, createdAt: user.createdAt });

// ------------------------------------------------------------- rate limits
// Simple in-memory fixed-window limiter. Behind a proxy, only trust
// X-Forwarded-For if your host sets it (TRUST_PROXY=true); otherwise clients
// could spoof it to dodge limits.
const buckets = new Map();
function rateLimited(key, limit, windowMs) {
  const now = Date.now();
  const bucket = buckets.get(key);
  if (!bucket || now - bucket.start >= windowMs) {
    buckets.set(key, { start: now, count: 1 });
    return false;
  }
  bucket.count += 1;
  return bucket.count > limit;
}
setInterval(() => {
  const cutoff = Date.now() - 60 * 60 * 1000;
  for (const [key, bucket] of buckets) if (bucket.start < cutoff) buckets.delete(key);
  pruneSessions();
}, 10 * 60 * 1000).unref();

function clientIp(req) {
  if (process.env.TRUST_PROXY === 'true' && req.headers['x-forwarded-for']) {
    return String(req.headers['x-forwarded-for']).split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

// -------------------------------------------------------------- validation
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
function validateCredentials(body, { requireName }) {
  const errors = [];
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  if (requireName && (name.length < 1 || name.length > 80)) errors.push('Name must be 1-80 characters.');
  if (!EMAIL_RE.test(email) || email.length > 254) errors.push('A valid email address is required.');
  if (password.length < 8 || password.length > 128) errors.push('Password must be 8-128 characters.');
  return { errors, name, email, password };
}

// -------------------------------------------------------------------- http
function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function securityHeaders(req) {
  const headers = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  };
  if (IS_PRODUCTION) headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  const origin = req.headers.origin;
  if (ALLOWED_ORIGIN && origin === ALLOWED_ORIGIN) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Access-Control-Allow-Credentials'] = 'true';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers.Vary = 'Origin';
  }
  return headers;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > BODY_LIMIT_BYTES) {
        reject(Object.assign(new Error('Request body too large.'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body.'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

// ---------------------------------------------------------------- handlers
async function handleRegister(req, res, headers) {
  if (rateLimited(`register:${clientIp(req)}`, 10, 60 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'Too many attempts. Try again later.' }, headers);
  }
  const body = await readJsonBody(req);
  const { errors, name, email, password } = validateCredentials(body, { requireName: true });
  if (errors.length) return sendJson(res, 400, { error: errors.join(' ') }, headers);
  if (store.users.some((u) => u.email === email)) {
    return sendJson(res, 409, { error: 'An account with this email already exists.' }, headers);
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const user = {
    id: crypto.randomUUID(),
    name,
    email,
    salt,
    passwordHash: await hashPassword(password, salt),
    failedAttempts: 0,
    lockedUntil: 0,
    createdAt: new Date().toISOString(),
  };
  store.users.push(user);
  saveStore();
  const token = createSession(user.id);
  return sendJson(res, 201, { user: publicUser(user) }, { ...headers, 'Set-Cookie': sessionCookie(token) });
}

async function handleLogin(req, res, headers) {
  const body = await readJsonBody(req);
  const { errors, email, password } = validateCredentials(body, { requireName: false });
  if (errors.length) return sendJson(res, 400, { error: 'Email and password are required.' }, headers);
  if (rateLimited(`login:${clientIp(req)}:${email}`, 20, 15 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'Too many attempts. Try again later.' }, headers);
  }
  const user = store.users.find((u) => u.email === email);
  if (user && user.lockedUntil > Date.now()) {
    const minutes = Math.ceil((user.lockedUntil - Date.now()) / 60000);
    return sendJson(res, 423, { error: `Account temporarily locked. Try again in ${minutes} minute(s).` }, headers);
  }
  const ok = await verifyPassword(password, user || DUMMY_USER);
  if (!user || !ok) {
    if (user) {
      user.failedAttempts = (user.failedAttempts || 0) + 1;
      if (user.failedAttempts >= MAX_FAILED_ATTEMPTS) {
        user.lockedUntil = Date.now() + LOCKOUT_MS;
        user.failedAttempts = 0;
      }
      saveStore();
    }
    return sendJson(res, 401, { error: 'Invalid email or password.' }, headers);
  }
  user.failedAttempts = 0;
  user.lockedUntil = 0;
  saveStore();
  const token = createSession(user.id);
  return sendJson(res, 200, { user: publicUser(user) }, { ...headers, 'Set-Cookie': sessionCookie(token) });
}

function handleLogout(req, res, headers) {
  const found = sessionFromRequest(req);
  if (found) {
    store.sessions = store.sessions.filter((s) => s.tokenHash !== found.session.tokenHash);
    saveStore();
  }
  return sendJson(res, 200, { ok: true }, { ...headers, 'Set-Cookie': clearCookie() });
}

function handleMe(req, res, headers) {
  const found = sessionFromRequest(req);
  if (!found) return sendJson(res, 401, { error: 'Not signed in.' }, headers);
  const user = store.users.find((u) => u.id === found.session.userId);
  if (!user) return sendJson(res, 401, { error: 'Not signed in.' }, headers);
  return sendJson(res, 200, { user: publicUser(user) }, headers);
}

const server = http.createServer(async (req, res) => {
  const headers = securityHeaders(req);
  try {
    const url = new URL(req.url, 'http://localhost');
    const route = `${req.method} ${url.pathname}`;
    if (req.method === 'OPTIONS') {
      res.writeHead(204, headers);
      return res.end();
    }
    switch (route) {
      case 'GET /health':
        return sendJson(res, 200, { ok: true, service: 'dg-kavach-auth' }, headers);
      case 'POST /api/auth/register':
        return await handleRegister(req, res, headers);
      case 'POST /api/auth/login':
        return await handleLogin(req, res, headers);
      case 'POST /api/auth/logout':
        return handleLogout(req, res, headers);
      case 'GET /api/auth/me':
        return handleMe(req, res, headers);
      default:
        return sendJson(res, 404, { error: 'Not found.' }, headers);
    }
  } catch (err) {
    const status = err.status || 500;
    if (status >= 500) console.error(err);
    return sendJson(res, status, { error: status >= 500 ? 'Internal server error.' : err.message }, headers);
  }
});

loadStore();
server.listen(PORT, () => {
  console.log(`DG Kavach auth API listening on port ${PORT} (data file: ${DATA_FILE})`);
});
