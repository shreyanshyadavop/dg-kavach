# Security Policy

## Security model

DG Kavach is designed so that the most sensitive data — call audio and transcripts — **never leaves the user's device**. Scam detection runs entirely in the frontend. The backend exists only for user accounts and never receives call content.

### Frontend (`index.html`)

- Single static file; no third-party scripts, no analytics, no tracking.
- Strict Content-Security-Policy and `referrer: no-referrer`.
- Microphone access is requested only when the user starts live listening, and only for on-device transcription.
- **Known limitation:** the built-in sign-in in the static page is *session-only*. A static page has no server or database, so accounts cannot persist after the page closes or sync across devices. Use the backend API below for real accounts.

### Backend (`backend/server.js`)

Zero-dependency Node.js (built-ins only), which removes supply-chain risk from npm packages.

- **Passwords:** scrypt (N=16384, r=8, p=1) with a per-user 16-byte random salt; timing-safe comparison; dummy verification for unknown emails to prevent timing-based account enumeration.
- **Sessions:** 32-byte random tokens; only SHA-256 hashes are stored at rest. Cookies are `HttpOnly`, `SameSite=Lax`, `Secure` in production, with expiry. `Authorization: Bearer` is also accepted for non-browser clients.
- **Abuse controls:** per-IP rate limiting on register/login; account lockout (15 minutes) after 5 failed login attempts.
- **Input handling:** strict validation, 16 KB request-body cap, generic error messages, JSON-only API.
- **Headers/CORS:** `nosniff`, `X-Frame-Options: DENY`, restrictive CSP, HSTS in production; CORS limited to the single `ALLOWED_ORIGIN` you configure.
- **Storage:** JSON file with atomic writes and `0600` permissions. Suitable for development and small single-instance deployments.

## Production requirements

Before serving real users with accounts:

1. **HTTPS everywhere.** Never run the auth API or frontend over plain HTTP; session cookies and passwords must only travel over TLS.
2. **Persistent, backed-up storage.** Free hosts often have ephemeral filesystems — the JSON store will be wiped on redeploy. Use a persistent disk or, preferably, Postgres (e.g. Supabase): create `users` and `sessions` tables mirroring the JSON shapes, keep the same hashing/session logic, and add database-level constraints (unique email).
3. **Set `ALLOWED_ORIGIN`** to your exact frontend origin; never use a wildcard with credentialed requests.
4. **Keep secrets out of git.** `.env` is gitignored; configure values in your host's dashboard.
5. **Monitor and patch.** Watch for credential-stuffing patterns, keep Node.js updated, and review logs for lockout spikes.

## Reporting a vulnerability

Please do not open a public issue for security problems. Contact the repository owner privately (e.g. via GitHub's private vulnerability reporting if enabled on the repo) with steps to reproduce. We will acknowledge and address confirmed issues as quickly as possible.
