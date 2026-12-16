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
 *   POST /api/auth/change-password   { currentPassword, newPassword } (auth)
 *   POST /api/auth/delete-account    { password }                     (auth)
 *   POST /api/auth/forgot-password   { email }
 *   POST /api/auth/reset-password    { token, newPassword }
 *
 * Security design
 *   - Passwords: scrypt (N=16384, r=8, p=1) with a per-user 16-byte random salt.
 *   - Verification: crypto.timingSafeEqual; unknown emails run a dummy scrypt
 *     verification so login timing does not reveal whether an account exists.
 *   - Sessions: 32-byte random tokens. Only the SHA-256 hash of a token is
 *     stored, so a leaked data file does not leak usable session tokens.
 *   - Cookie: HttpOnly + SameSite (Lax by default; set COOKIE_SAMESITE=None
 *     for a cross-site frontend such as GitHub Pages -> Render, which also
 *     forces Secure) + Secure in production. The API also
 *     accepts `Authorization: Bearer <token>` for non-browser clients.
 *   - Password reset: random single-use tokens valid for 30 minutes; only
 *     the SHA-256 hash is stored, and the token is never returned by the
 *     API. Delivery needs an email provider in production; for local
 *     development only, RESET_TOKEN_DELIVERY=console logs the reset
 *     link/token to the server console (ignored when NODE_ENV=production).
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
const COOKIE_SAMESITE = ['Lax', 'Strict', 'None'].includes(process.env.COOKIE_SAMESITE)
  ? process.env.COOKIE_SAMESITE
  : 'Lax';
// SameSite=None cookies are only accepted by browsers with Secure.
const COOKIE_SECURE =
  process.env.COOKIE_SECURE === 'true' || IS_PRODUCTION || COOKIE_SAMESITE === 'None';
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_HOURS || 24 * 7) * 60 * 60 * 1000;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const BODY_LIMIT_BYTES = 16 * 1024;
const COOKIE_NAME = 'dgk_session';
const RESET_TOKEN_TTL_MS = 30 * 60 * 1000;
// Dev-only reset delivery: log the token/link instead of emailing it.
// Never honoured in production, where an email provider must deliver it.
const RESET_TOKEN_DELIVERY = process.env.RESET_TOKEN_DELIVERY || '';
const FRONTEND_URL = (process.env.FRONTEND_URL || '').replace(/\/+$/, '');

const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const KEY_LENGTH = 64;

// ------------------------------------------------------------------- store
let store = { users: [], sessions: [], resetTokens: [] };

function loadStore() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed.users) && Array.isArray(parsed.sessions)) {
      store = parsed;
      if (!Array.isArray(store.resetTokens)) store.resetTokens = [];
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
  store.resetTokens = (store.resetTokens || []).filter((t) => t.expiresAt > now);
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
    `SameSite=${COOKIE_SAMESITE}`,
    'Path=/',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (COOKIE_SECURE) parts.push('Secure');
  return parts.join('; ');
}

const clearCookie = () =>
  `${COOKIE_NAME}=; HttpOnly; SameSite=${COOKIE_SAMESITE}; Path=/; Max-Age=0${COOKIE_SECURE ? '; Secure' : ''}`;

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

function validNewPassword(password) {
  return typeof password === 'string' && password.length >= 8 && password.length <= 128;
}

async function setPassword(user, newPassword) {
  user.salt = crypto.randomBytes(16).toString('hex');
  user.passwordHash = await hashPassword(newPassword, user.salt);
  user.failedAttempts = 0;
  user.lockedUntil = 0;
}

// Returns { found, user } for a signed-in request, or sends 401 and
// returns null.
function requireAuth(req, res, headers) {
  const found = sessionFromRequest(req);
  const user = found && store.users.find((u) => u.id === found.session.userId);
  if (!found || !user) {
    sendJson(res, 401, { error: 'Not signed in.' }, headers);
    return null;
  }
  return { found, user };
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

async function handleChangePassword(req, res, headers) {
  const auth = requireAuth(req, res, headers);
  if (!auth) return;
  if (rateLimited(`change-password:${clientIp(req)}:${auth.user.id}`, 10, 15 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'Too many attempts. Try again later.' }, headers);
  }
  const body = await readJsonBody(req);
  const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
  const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
  if (!currentPassword || !validNewPassword(newPassword)) {
    return sendJson(res, 400, { error: 'Current password and a new password of 8-128 characters are required.' }, headers);
  }
  if (newPassword === currentPassword) {
    return sendJson(res, 400, { error: 'Choose a password different from your current one.' }, headers);
  }
  if (!(await verifyPassword(currentPassword, auth.user))) {
    return sendJson(res, 401, { error: 'Current password is incorrect.' }, headers);
  }
  await setPassword(auth.user, newPassword);
  // Keep this session; sign out every other device and kill reset tokens.
  store.sessions = store.sessions.filter(
    (s) => s.userId !== auth.user.id || s.tokenHash === auth.found.session.tokenHash
  );
  store.resetTokens = store.resetTokens.filter((t) => t.userId !== auth.user.id);
  saveStore();
  return sendJson(res, 200, { ok: true }, headers);
}

async function handleDeleteAccount(req, res, headers) {
  const auth = requireAuth(req, res, headers);
  if (!auth) return;
  if (rateLimited(`delete-account:${clientIp(req)}:${auth.user.id}`, 10, 15 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'Too many attempts. Try again later.' }, headers);
  }
  const body = await readJsonBody(req);
  const password = typeof body.password === 'string' ? body.password : '';
  if (!password) return sendJson(res, 400, { error: 'Password is required.' }, headers);
  if (!(await verifyPassword(password, auth.user))) {
    return sendJson(res, 401, { error: 'Password is incorrect. Account was not deleted.' }, headers);
  }
  store.users = store.users.filter((u) => u.id !== auth.user.id);
  store.sessions = store.sessions.filter((s) => s.userId !== auth.user.id);
  store.resetTokens = store.resetTokens.filter((t) => t.userId !== auth.user.id);
  saveStore();
  return sendJson(res, 200, { ok: true }, { ...headers, 'Set-Cookie': clearCookie() });
}

const FORGOT_OK = {
  ok: true,
  message: 'If an account exists for that email, password reset instructions have been sent.',
};

async function handleForgotPassword(req, res, headers) {
  const body = await readJsonBody(req);
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  if (rateLimited(`forgot-password:${clientIp(req)}:${email}`, 5, 60 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'Too many attempts. Try again later.' }, headers);
  }
  // Always the same generic response, whether or not the account exists,
  // so this endpoint cannot be used to enumerate registered emails.
  const user = EMAIL_RE.test(email) ? store.users.find((u) => u.email === email) : null;
  if (user) {
    const token = crypto.randomBytes(32).toString('base64url');
    // One live reset token per account; a new request kills the old one.
    store.resetTokens = store.resetTokens.filter((t) => t.userId !== user.id);
    store.resetTokens.push({
      tokenHash: sha256(token),
      userId: user.id,
      createdAt: Date.now(),
      expiresAt: Date.now() + RESET_TOKEN_TTL_MS,
    });
    saveStore();
    if (RESET_TOKEN_DELIVERY === 'console' && !IS_PRODUCTION) {
      const link = FRONTEND_URL
        ? `${FRONTEND_URL}/?resetToken=${encodeURIComponent(token)}`
        : `(no FRONTEND_URL set) reset token: ${token}`;
      console.log(`[dev only] Password reset for ${email}: ${link} (expires in 30 minutes)`);
    }
    // Production: deliver `token` via an email provider here. It is never
    // returned in the API response.
  }
  return sendJson(res, 200, FORGOT_OK, headers);
}

async function handleResetPassword(req, res, headers) {
  if (rateLimited(`reset-password:${clientIp(req)}`, 10, 15 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'Too many attempts. Try again later.' }, headers);
  }
  const body = await readJsonBody(req);
  const token = typeof body.token === 'string' ? body.token.trim() : '';
  const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
  if (!validNewPassword(newPassword)) {
    return sendJson(res, 400, { error: 'A new password of 8-128 characters is required.' }, headers);
  }
  const tokenHash = token ? sha256(token) : '';
  const record = token
    ? store.resetTokens.find((t) => t.tokenHash === tokenHash && t.expiresAt > Date.now())
    : null;
  const user = record && store.users.find((u) => u.id === record.userId);
  if (!record || !user) {
    return sendJson(res, 400, { error: 'This reset link is invalid or has expired. Request a new one.' }, headers);
  }
  await setPassword(user, newPassword);
  // Single-use token, and every existing session is signed out.
  store.resetTokens = store.resetTokens.filter((t) => t.userId !== user.id);
  store.sessions = store.sessions.filter((s) => s.userId !== user.id);
  saveStore();
  return sendJson(res, 200, { ok: true }, { ...headers, 'Set-Cookie': clearCookie() });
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
      case 'POST /api/auth/change-password':
        return await handleChangePassword(req, res, headers);
      case 'POST /api/auth/delete-account':
        return await handleDeleteAccount(req, res, headers);
      case 'POST /api/auth/forgot-password':
        return await handleForgotPassword(req, res, headers);
      case 'POST /api/auth/reset-password':
        return await handleResetPassword(req, res, headers);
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
