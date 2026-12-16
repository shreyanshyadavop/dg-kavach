# DG Kavach

**An on-device, stage-aware Hindi–English scam call detection app for digital arrest and impersonation frauds.**

**▶ Live app: https://shreyanshyadavop.github.io/dg-kavach/**

DG Kavach listens to a suspicious call (on speakerphone, with your permission), understands Hindi, Hinglish, and English speech, tracks which stage of the scam the caller has reached, and warns you in real time — before you share an OTP or send money. All detection happens on your device; call audio and transcripts are never uploaded.

## Features

- **Live call detection** — put the call on speaker, tap *Start Live Listening*, and DG Kavach transcribes the caller in real time, updates a danger score and scam-stage tracker as they speak, and raises a warning banner with vibration when the call turns dangerous.
- **Stage-aware analysis** — recognises the escalation pattern of digital-arrest and impersonation frauds (authority claim → fear and isolation → secret extraction → money demand → control), instead of only matching single keywords.
- **Hindi / Hinglish / English** — the interface is in English, but detection understands callers speaking Hindi, Hinglish, or English.
- **Transcript checker** — paste or type what a caller said and get a risk score, the detected stage, and the signals that were caught.
- **Emergency guidance** — clear next steps and official channels (1930, 112, cybercrime.gov.in) when risk is high.
- **User authentication** — account creation and sign-in with lockout after repeated failed attempts, auto-lock, and a security activity log. With the backend connected, accounts are server accounts that persist across devices; without it, the account is on-device only (this browser, this session) and is labelled as such.
- **Privacy first** — detection is fully on-device. No call content leaves the phone.

## Honest limitation: Android call audio

Android does not give any app direct access to call audio. No legitimate app can silently tap a phone call. DG Kavach therefore works the honest way: you put the suspicious call on **speakerphone** and grant microphone permission, and the app listens through the mic and processes everything on the device. Live transcription depends on the browser/device speech-recognition support; where it is unavailable, the app falls back to typed/pasted transcript checking.

## Repository layout

| Path | What it is |
|---|---|
| `index.html` | The complete frontend (single file). Served directly by GitHub Pages. |
| `backend/` | Zero-dependency Node.js authentication API (built-ins only). |
| `docs/DEPLOYMENT.md` | Step-by-step free deployment guide. |
| `SECURITY.md` | Security model, limitations, and reporting. |
| `.github/workflows/pages.yml` | Auto-deploys the frontend to GitHub Pages on every push to `main`. |
| `Dockerfile`, `render.yaml` | Backend deployment options. |

## Quick start

### Frontend (free, for all users)

The frontend is a single static file, so it can be hosted free on GitHub Pages:

1. Push this repository to GitHub.
2. In the repo, go to **Settings → Pages** and set the source to **GitHub Actions**.
3. The included workflow publishes `index.html` on every push to `main`.
4. Share the Pages link — anyone can open it and use DG Kavach on their phone. No install, no server cost.

Because detection runs on the user's device, this free static deployment works for every user, and their call data never leaves their phone.

### Backend (real user accounts)

By default `API_BASE_URL` in `index.html` is empty, so sign-in is an **on-device, session-only** account. For real accounts that survive page closes and work across devices, run the included auth API and point the frontend at it (next section):

```bash
cd backend
cp .env.example .env   # adjust values
node server.js         # listens on PORT (default 3000)
```

Endpoints: `GET /health`, `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/change-password`, `POST /api/auth/delete-account`, `POST /api/auth/forgot-password`, `POST /api/auth/reset-password`. Change-password keeps the current session and signs out other devices; delete-account removes the user and all sessions; password reset uses single-use tokens (only SHA-256 hashes stored, 30-minute expiry). The API never returns a reset token — production needs an email provider to deliver reset links (`?resetToken=...`); for local development only, `RESET_TOKEN_DELIVERY=console` logs the link/token to the server console (ignored in production).

Deploy it free on a Node host such as Render using the included `render.yaml`, and set `ALLOWED_ORIGIN` to your frontend origin. Full steps, environment variables, and the HTTPS requirement are in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

### Connect the frontend to the backend

1. Deploy the backend (above) and note its origin, e.g. `https://dg-kavach-auth.onrender.com`.
2. In `index.html`, set `API_BASE_URL` (marked **DEPLOYMENT CONFIG** near the top of the auth script) to that origin, with no trailing slash, and push. The GitHub Pages workflow republishes the frontend.
3. On the backend, set `ALLOWED_ORIGIN` to the exact frontend origin, e.g. `https://<username>.github.io`, and `COOKIE_SAMESITE=None` (already set in `render.yaml`, because Pages → Render is cross-site).

The frontend then registers/signs in against the API with `credentials: 'include'`, restores the session on load via `GET /api/auth/me`, and ends the server session on sign-out and auto-lock. If the backend is unreachable it shows an error — it never silently falls back to an on-device account. Leave `API_BASE_URL` empty to keep the on-device-only mode.

## Architecture

```
┌─────────────────────────────┐        ┌──────────────────────────────┐
│  Frontend (index.html)      │        │  Backend (backend/server.js) │
│  GitHub Pages (free/static) │  HTTPS │  Node.js, zero dependencies  │
│                             │ ─────► │  Auth API: register / login  │
│  • Live mic transcription   │ cookie │  / logout / me               │
│  • On-device stage-aware    │        │  scrypt password hashing     │
│    scam detection (HI/EN)   │        │  hashed session tokens       │
│  • Risk score + alerts      │        │  rate limit + lockout        │
└─────────────────────────────┘        └──────────────────────────────┘
        ▲ call audio never leaves the device
```

Detection is deliberately client-side: the server only handles accounts, never call content.

## Security notes

- Passwords are hashed with **scrypt** and a per-user random salt; verification is timing-safe, and unknown emails cost the same work as known ones (no account enumeration via timing).
- Session tokens are random 32-byte values; only their **SHA-256 hashes** are stored. Cookies are `HttpOnly` and `Secure` in production; `SameSite` is `Lax` by default and `None` for the cross-site GitHub Pages → Render setup (`COOKIE_SAMESITE`, forces `Secure`).
- Login is rate-limited per IP/email and accounts lock after 5 failed attempts.
- CORS is restricted to a single configured origin (`ALLOWED_ORIGIN`); security headers are set on every response.
- The JSON file store is for development and small single-instance deployments. For production at scale, move storage to Postgres (e.g. Supabase) — see [SECURITY.md](SECURITY.md) and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Roadmap

- Email provider integration to deliver password-reset links in production (reset endpoints and UI are ready; local dev can log links via `RESET_TOKEN_DELIVERY=console`).
- Postgres/Supabase storage adapter for the backend.
- Installable PWA packaging (home-screen install, offline shell).
- Native Android wrapper for deeper OS integration within platform rules.
- Larger Hindi/Hinglish phrase library and on-device model-based scoring.

## Disclaimer

DG Kavach is a warning aid, not a guarantee. It can miss scams and can flag safe calls. Never share OTPs, PINs, or money because a caller demands it — hang up and call the official number yourself. Report fraud at **1930** or **cybercrime.gov.in**.
