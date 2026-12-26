# Aegis: Secure Access Portal

A login and registration web app with a user dashboard and an admin dashboard (with search), built to show as many account-security measures as possible.

**Stack:** Node.js 22+ · Express 5 · built-in SQLite (`node:sqlite`) · EJS server-rendered pages · hand-written CSS/JS (no build step)

![Admin dashboard](docs/screenshots/26-admin-dashboard.png)

| Sign in | Authenticator setup |
|---|---|
| ![Sign in](docs/screenshots/08-login.png) | ![TOTP setup](docs/screenshots/12-totp-setup.png) |

Built by **Md. Mohaimin Mahin** and **Tahmid Hasan Siam** for the Cyber Security course (CSE 414) at BUBT, December 2026.

---

## Quick start (Windows PowerShell)

```powershell
git clone https://github.com/BitBandit007/Aegis-Secure-Portal.git
cd Aegis-Secure-Portal
npm install
npm start
```

Open **http://localhost:3000**. No database server is needed: the SQLite file is created automatically in `data/`.

> If port 3000 is busy, copy `.env.example` to `.env` and set `PORT=3100` and `APP_URL=http://localhost:3100`.

### First run

1. Click **Get started** and register. The password checklist must turn green.
2. Open the **Dev mailbox** (link at the bottom right, or http://localhost:3000/dev/mailbox) to read the 6-digit verification code. Every email and SMS the app sends shows up there, so the demo works without a mail server.
3. You land on the **Dashboard**. Go to **Account & security**, then **Set up**, to link Google or Microsoft Authenticator.
4. Make yourself an admin (this unlocks **Users** and **Security log**):

   ```powershell
   npm run make-admin -- your_username
   ```

   Then sign out and sign in again.
5. Optional: `npm run seed` adds 8 sample users and activity, so the admin search has data.

### Run the automated tests

```powershell
npm test
```

There are 14 end-to-end tests that attack the running app: lockout, CSRF, SQL injection, XSS, 2FA replay, password reset, admin access control and session timeout. They use a throwaway database.

---

## Requirement checklist

| Requirement | How Aegis does it | Code |
|---|---|---|
| **Username and password** | Sign in with username or email. Server-side validation. Generic "invalid username or password" errors | `src/routes/auth.js` |
| **Two-factor authentication** | Always on. Authenticator app (RFC 6238 TOTP with QR setup, replay protection and 10 single-use backup codes) **or** a 6-digit code sent by email | `src/security/totp.js`, `src/routes/account.js` |
| **Hashed passwords** | `scrypt` (N=2^15, r=8, p=1) with a random 16-byte salt per user, compared in constant time. Unknown usernames run a dummy hash so response timing gives nothing away | `src/security/passwords.js` |
| **Timeout after 3 failed attempts** | 3 wrong passwords **or** 2FA codes lock the account for 60 s, then 2, 4, 8 … up to 30 min. Email/SMS notice on lock. Fake usernames lock the same way (no username enumeration). Plus per-IP rate limiting | `src/services/lockout.js`, `src/security/rateLimit.js` |
| **Password recovery** | Single-use reset link (random 256-bit token, only its SHA-256 hash is stored) that expires in 15 min. Same reply whether or not the email exists. Also requires the TOTP code if 2FA is on. Signs out every session | `src/routes/auth.js` |
| **Minimum password length and rules** | 12+ characters, upper and lower case, a number and a symbol. Blocks common passwords, passwords containing your name, username or email, and repeated characters. Live strength meter | `src/security/passwords.js`, `public/js/app.js` |
| **New-device login alert (email + SMS)** | Each browser gets a random device cookie. An unknown device triggers an email (and SMS if a phone number is set) with a **"This wasn't me"** link that signs out all sessions, forgets all devices and forces a new password | `src/services/devices.js`, `src/services/notify.js` |
| **SQL injection** | Every query uses `?` bound parameters. Search text is LIKE-escaped (`%` and `_` are literal) | all `db.prepare(...)` calls |
| **XSS** | EJS `<%= %>` escapes all output. Strict Content-Security-Policy (`script-src 'self'`, no inline scripts or styles). Input validation on names | `views/`, `src/security/headers.js` |
| **CSRF** | Per-session synchronizer token in every form, Origin header check, and `SameSite=Strict` + `HttpOnly` cookies | `src/security/csrf.js` |
| **Dashboard with search** | User dashboard: security score and searchable activity log. Admin dashboard: stats, 7-day sign-in chart, user search with filters (role, locked, unverified, 2FA), unlock/disable/promote, and a searchable security log | `src/routes/dashboard.js` |

### Extra security measures

- **Session timeout:** signed out after 15 min idle (8 h maximum). A countdown is shown, with a "Stay signed in" warning.
- **Session fixation defence:** a new session ID and CSRF token at every sign-in and privilege change. Session IDs are stored hashed.
- **Email verification** before the first sign-in.
- **Security headers:** CSP, `X-Frame-Options: DENY` (clickjacking), `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, HSTS in production, `Cache-Control: no-store`.
- **Bot honeypot** field on registration.
- **Audit log** of every security event (sign-ins, failures, lockouts, CSRF blocks, rate limits, admin actions).
- Users can see and revoke **active sessions** and **trusted devices**.
- Changing the password signs out all other sessions and sends a notification email.
- Error pages never leak stack traces or SQL errors. Request body size is limited.

---

## Real email and SMS (optional)

Edit `.env` (copy it from `.env.example`):

```ini
# Gmail: create an "App password" in your Google account first
SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_SECURE=true
SMTP_USER=you@gmail.com
SMTP_PASS=your-16-char-app-password

# SMS through Twilio
TWILIO_ACCOUNT_SID=...
TWILIO_AUTH_TOKEN=...
TWILIO_FROM=+1...
```

Restart with `npm start`. Messages are still copied to the dev mailbox. The mailbox is switched off when `NODE_ENV=production`.

## Project structure

```
aegis/
├── server.js                 start the web server
├── src/
│   ├── app.js                Express setup and middleware order
│   ├── config.js             settings (from .env)
│   ├── db.js                 SQLite schema
│   ├── security/             passwords, TOTP, sessions, CSRF, headers, rate limit, auth guards
│   ├── services/             lockout, one-time codes, devices, audit log, email/SMS
│   ├── routes/               auth, account, dashboard + admin, public pages
│   └── util/validate.js      input validation
├── views/                    EJS pages (landing, auth, app, admin, errors)
├── public/                   CSS, client JS, favicon
├── scripts/                  make-admin, seed
└── test/security.test.js     end-to-end security tests
```

## Demo script (for a presentation)

1. **Lockout:** sign in with a wrong password 3 times and see "locked for 1 minute". The Dev mailbox shows the lock email.
2. **SQL injection:** type `' OR '1'='1' --` as the username and password. It is treated as plain text and rejected.
3. **XSS:** search the activity log for `<script>alert(1)</script>`. It appears as text and never runs.
4. **CSRF:** in the browser DevTools console run
   `fetch('/account/sessions/revoke', {method: 'POST'})`. The response is **403**, and the Security log shows "CSRF attempt blocked".
5. **New device:** sign in from a second browser (or an incognito window). An alert email arrives with a "This wasn't me" link.
6. **Admin:** search users, filter by "Locked out", and unlock an account.
