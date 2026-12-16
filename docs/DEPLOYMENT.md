# Deployment Guide

DG Kavach has two parts with different hosting needs:

1. **Frontend** — one static file (`index.html`). Host it free on GitHub Pages. This alone gives every user the full on-device detection app.
2. **Backend** — a small Node.js auth API (`backend/`). Only needed for real, persistent user accounts. Deploy it on any Node host (Render example below).

> **HTTPS is mandatory** for both parts in production. GitHub Pages and Render provide it automatically. Never serve the auth API over plain HTTP.

---

## 1. Frontend on GitHub Pages (free)

1. Create a **public** GitHub repository (e.g. `dg-kavach`) and push this project to the `main` branch.
2. In the repository, open **Settings → Pages**.
3. Under **Build and deployment → Source**, choose **GitHub Actions**.
4. The included workflow (`.github/workflows/pages.yml`) runs on every push to `main` and publishes `index.html`.
5. Your app goes live at `https://<username>.github.io/dg-kavach/` — share that link with users. They can open it on any phone; detection runs on their device.

Notes:

- The workflow publishes only `index.html`; the `backend/` folder is not served by Pages.
- Microphone/speech recognition requires a secure context — GitHub Pages is HTTPS, so live listening works there (subject to browser support).
- Alternatives that also work free: Cloudflare Pages, Netlify, Vercel — point them at this repo and publish the root `index.html`.

## 2. Backend locally

Requires Node.js 18 or newer. No `npm install` needed — there are no dependencies.

```bash
cd backend
cp .env.example .env
node server.js
# DG Kavach auth API listening on port 3000
curl http://localhost:3000/health
```

## 3. Backend on Render (free tier example)

1. Push this repository to GitHub.
2. On [Render](https://render.com), choose **New → Blueprint** and select the repository. Render reads `render.yaml` and creates the `dg-kavach-auth` web service from the `backend/` folder.
3. In the service's **Environment** settings, set:
   - `ALLOWED_ORIGIN` = your frontend origin, e.g. `https://<username>.github.io` (exact origin, no path, no trailing slash)
   - `NODE_ENV` = `production` (already set by the blueprint)
   - `COOKIE_SAMESITE` = `None` (already set by the blueprint — required because `github.io` → `onrender.com` is cross-site; a `Lax` cookie would not be sent on the frontend's API calls)
4. Deploy. Verify with `curl https://<your-service>.onrender.com/health`.

Alternatively, deploy with the included `Dockerfile` on any container host (Fly.io, Railway, a VPS):

```bash
docker build -t dg-kavach-auth .
docker run -p 3000:3000 -v dgk-data:/app/data \
  -e ALLOWED_ORIGIN=https://<username>.github.io dg-kavach-auth
```

### Free-tier warning: storage

The backend stores users/sessions in a JSON file (`DATA_FILE`). On free hosts the filesystem is usually **ephemeral** — accounts disappear on redeploy or restart, and free services sleep when idle. That is fine for a demo, but for real users either:

- attach a **persistent disk** and point `DATA_FILE` at it, or
- move storage to **Postgres/Supabase** (recommended): create `users` (id, name, unique email, salt, password_hash, failed_attempts, locked_until, created_at) and `sessions` (token_hash, user_id, created_at, expires_at) tables, and replace the JSON load/save functions in `server.js` with queries. The endpoint contract and all hashing/session logic stay the same.

## 4. Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | Port the API listens on (hosts usually set this). |
| `DATA_FILE` | `backend/data/users.json` | JSON store location. Use a persistent path in production. |
| `ALLOWED_ORIGIN` | *(empty)* | Exact frontend origin allowed CORS + cookies, e.g. `https://<username>.github.io`. Empty disables cross-origin browser access. |
| `NODE_ENV` | `development` | `production` enables Secure cookies and HSTS. |
| `COOKIE_SECURE` | `false` | Force Secure cookies outside production. |
| `COOKIE_SAMESITE` | `Lax` | `Lax`/`Strict` for a same-site frontend; `None` for cross-site (GitHub Pages → Render). `None` forces Secure cookies. |
| `SESSION_TTL_HOURS` | `168` | Session lifetime (7 days). |
| `TRUST_PROXY` | `false` | Set `true` only behind a proxy that sets `X-Forwarded-For` (Render/Railway). |
| `RESET_TOKEN_DELIVERY` | *(empty)* | **Dev only:** `console` logs password-reset links/tokens to the server console. Ignored when `NODE_ENV=production`; production needs an email provider (below). |
| `FRONTEND_URL` | *(empty)* | Public frontend app URL used to build reset links, e.g. `https://<username>.github.io/dg-kavach` (no trailing slash). |

## 5. Connecting frontend to backend

The frontend is already wired to the API; you only set one value. In `index.html`, find **DEPLOYMENT CONFIG** near the top of the auth script and set:

```js
var API_BASE_URL = "https://<your-service>.onrender.com"; // no trailing slash
```

Commit and push — the Pages workflow republishes the frontend. With `API_BASE_URL` set, the app uses **server accounts**: register/login/logout and session restore (`GET /api/auth/me` on load) call the API with `credentials: 'include'` so the `HttpOnly` session cookie is stored; sign-out and the 10-minute auto-lock end the server session. If the backend is unreachable, the app shows a clear error and does **not** fall back to an on-device account. Leave `API_BASE_URL` empty (`""`) for the on-device-only mode, where the account lives in this browser for this session only and is labelled that way in the UI.

For the cookie to work cross-site, the backend needs `ALLOWED_ORIGIN` set to the exact frontend origin (e.g. `https://<username>.github.io`) and `COOKIE_SAMESITE=None` (see section 3). The API contract:

| Endpoint | Body | Success |
|---|---|---|
| `POST /api/auth/register` | `{ name, email, password }` | `201 { user }` + session cookie |
| `POST /api/auth/login` | `{ email, password }` | `200 { user }` + session cookie |
| `POST /api/auth/logout` | — | `200 { ok: true }`, cookie cleared |
| `GET /api/auth/me` | — | `200 { user }` or `401` |
| `POST /api/auth/change-password` | `{ currentPassword, newPassword }` (signed in) | `200 { ok: true }`; other sessions signed out |
| `POST /api/auth/delete-account` | `{ password }` (signed in) | `200 { ok: true }`, cookie cleared |
| `POST /api/auth/forgot-password` | `{ email }` | Always generic `200 { ok: true, message }` (no account enumeration) |
| `POST /api/auth/reset-password` | `{ token, newPassword }` | `200 { ok: true }`; token single-use, all sessions signed out |
| `GET /health` | — | `200 { ok: true }` |

### Password reset delivery

Reset tokens are random, single-use, expire in 30 minutes, and only their SHA-256 hashes are stored. The API **never returns the token**. In production you must wire an email provider (e.g. Resend, Postmark, SES) in `handleForgotPassword` to email a link like `https://<username>.github.io/dg-kavach/?resetToken=<token>`; opening it shows the app's reset form. Until then, reset requests succeed silently but no email arrives. For local development only, set `RESET_TOKEN_DELIVERY=console` (and optionally `FRONTEND_URL`) to log the reset link/token to the server console — this is ignored when `NODE_ENV=production`. Never enable console delivery on a public deployment.

## 6. Checklist before announcing to users

- [ ] Frontend live on HTTPS (GitHub Pages link opens on a phone).
- [ ] Live listening tested on a real Android phone with a speakerphone call.
- [ ] Backend on HTTPS with `NODE_ENV=production`, correct `ALLOWED_ORIGIN`, and `COOKIE_SAMESITE=None` for the cross-site setup.
- [ ] `API_BASE_URL` in `index.html` set to the backend origin; register on one device, sign in on another to confirm cross-device accounts.
- [ ] Persistent storage (disk or Postgres) — register, restart the service, log in again to confirm accounts survive.
- [ ] Email provider wired for password-reset links (or accept that reset email does not arrive yet); `RESET_TOKEN_DELIVERY` left empty in production.
- [ ] No secrets committed (`.env` stays out of git).
