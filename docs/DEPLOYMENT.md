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
   - `ALLOWED_ORIGIN` = your frontend origin, e.g. `https://<username>.github.io`
   - `NODE_ENV` = `production` (already set by the blueprint)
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
| `SESSION_TTL_HOURS` | `168` | Session lifetime (7 days). |
| `TRUST_PROXY` | `false` | Set `true` only behind a proxy that sets `X-Forwarded-For` (Render/Railway). |

## 5. Connecting frontend to backend

The static frontend's built-in sign-in is session-only. To use real accounts, point the frontend's auth calls at your deployed API base URL (e.g. `https://<your-service>.onrender.com`) and send requests with `credentials: 'include'` so the `HttpOnly` session cookie is stored. The API contract:

| Endpoint | Body | Success |
|---|---|---|
| `POST /api/auth/register` | `{ name, email, password }` | `201 { user }` + session cookie |
| `POST /api/auth/login` | `{ email, password }` | `200 { user }` + session cookie |
| `POST /api/auth/logout` | — | `200 { ok: true }`, cookie cleared |
| `GET /api/auth/me` | — | `200 { user }` or `401` |
| `GET /health` | — | `200 { ok: true }` |

## 6. Checklist before announcing to users

- [ ] Frontend live on HTTPS (GitHub Pages link opens on a phone).
- [ ] Live listening tested on a real Android phone with a speakerphone call.
- [ ] Backend on HTTPS with `NODE_ENV=production` and correct `ALLOWED_ORIGIN`.
- [ ] Persistent storage (disk or Postgres) — register, restart the service, log in again to confirm accounts survive.
- [ ] No secrets committed (`.env` stays out of git).
