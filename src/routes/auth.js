'use strict';
const express = require('express');
const db = require('../db');
const config = require('../config');
const audit = require('../services/audit');
const codes = require('../services/codes');
const lockout = require('../services/lockout');
const devices = require('../services/devices');
const { messages } = require('../services/notify');
const totp = require('../security/totp');
const { hashPassword, verifyPassword, burnTime, checkPolicy } = require('../security/passwords');
const { sha256, randomToken } = require('../security/tokens');
const { guestOnly } = require('../security/auth');
const { rateLimit } = require('../security/rateLimit');
const { str, registration, code6, EMAIL_RE } = require('../util/validate');
const { IDLE_MS } = require('../security/session');

const router = express.Router();
const PENDING_TTL = 10 * 60_000;
const authLimiter = rateLimit({ windowMs: 15 * 60_000, max: config.rateLimit.auth, name: 'auth' });
const mailLimiter = rateLimit({ windowMs: 15 * 60_000, max: config.rateLimit.mail, name: 'mail' });

const findById = db.prepare('SELECT * FROM users WHERE id = ?');
const findByLogin = db.prepare('SELECT * FROM users WHERE username = ? OR email = ?');

// ---------- helpers ----------
function getPending(req, stage) {
  const p = req.session.get('pending');
  if (!p || p.stage !== stage || p.exp < Date.now()) return null;
  const user = findById.get(p.userId);
  return user ? { ...p, user } : null;
}

function completeLogin(req, res, user, note, welcome) {
  lockout.reset(user.id);
  req.session.regenerate(user.id); // fresh session ID + CSRF token after authentication
  if (welcome) req.session.flash('success', welcome);
  req.user = user;
  const device = devices.recognize(req, res, user);
  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(Date.now(), user.id);
  audit.log(req, 'login_success', { detail: `${note} · ${device.label}` });
  if (device.isNew) req.session.flash('warning', `New device detected (${device.label}). We sent a security alert to your email.`);
  res.redirect(user.role === 'admin' ? '/admin' : '/dashboard');
}

// Failed attempts for usernames that don't exist are tracked too, so the
// response is identical for real and fake accounts (no username enumeration).
const ghosts = new Map();
function ghostFailure(identifier) {
  const key = identifier.toLowerCase();
  const g = ghosts.get(key) || { id: 0, failed_attempts: 0, lockout_count: 0, locked_until: 0 };
  if (g.locked_until > Date.now()) return { locked: true, seconds: lockout.secondsRemaining(g) };
  g.failed_attempts++;
  let result = { locked: false, attemptsLeft: config.lockout.maxAttempts - g.failed_attempts };
  if (g.failed_attempts >= config.lockout.maxAttempts) {
    const seconds = Math.min(config.lockout.baseSeconds * 2 ** g.lockout_count, config.lockout.maxSeconds);
    Object.assign(g, { failed_attempts: 0, lockout_count: g.lockout_count + 1, locked_until: Date.now() + seconds * 1000 });
    result = { locked: true, seconds };
  }
  ghosts.set(key, g);
  if (ghosts.size > 10_000) ghosts.delete(ghosts.keys().next().value);
  return result;
}
const ghostLocked = (identifier) => {
  const g = ghosts.get(identifier.toLowerCase());
  return g ? lockout.secondsRemaining(g) : 0;
};

function failureMessage(r) {
  if (r.locked) return `Too many failed attempts. For your security, sign-in is locked for ${lockout.formatWait(r.seconds)}.`;
  return `Invalid username or password. ${r.attemptsLeft} attempt${r.attemptsLeft === 1 ? '' : 's'} left before a temporary lock.`;
}

function sendLoginCode(user) {
  messages.loginCode(user, codes.issue(user.id, 'login', 10));
}

// ---------- registration ----------
router.get('/register', guestOnly, (req, res) => res.render('auth/register', { title: 'Create account', values: {}, errors: {} }));

router.post('/register', guestOnly, authLimiter, async (req, res) => {
  // Honeypot: real users never see or fill this field; bots do.
  if (req.body.website) return res.redirect('/login');

  const { data, errors } = registration(req.body);
  const policy = checkPolicy(data.password, data);
  if (policy.length) errors.password = policy;

  if (!Object.keys(errors).length) {
    const taken = findByLogin.get(data.username, data.email) || db.prepare('SELECT 1 FROM users WHERE email = ?').get(data.email);
    if (taken) errors.form = 'That username or email is already registered. Try signing in or resetting your password.';
  }
  if (Object.keys(errors).length) {
    return res.status(422).render('auth/register', { title: 'Create account', values: { ...data, password: '', confirm: '' }, errors });
  }

  const now = Date.now();
  const { lastInsertRowid: id } = db.prepare(`INSERT INTO users (username, email, full_name, phone, password_hash, password_changed_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)`).run(data.username, data.email, data.fullName, data.phone || null, await hashPassword(data.password), now, now);
  const user = findById.get(id);

  audit.log(req, 'register', { userId: user.id, username: user.username });
  messages.verifyEmail(user, codes.issue(user.id, 'verify_email', 15));
  req.session.regenerate(null, { pending: { userId: user.id, stage: 'verify_email', exp: now + PENDING_TTL, lastSent: now } });
  req.session.flash('success', `Account created. We emailed a 6-digit code to ${user.email}.`);
  res.redirect('/verify-email');
});

// ---------- email verification ----------
router.get('/verify-email', (req, res) => {
  const p = getPending(req, 'verify_email');
  if (!p) return res.redirect('/login');
  res.render('auth/verify-email', { title: 'Verify your email', email: maskEmail(p.user.email) });
});

router.post('/verify-email', authLimiter, (req, res) => {
  const p = getPending(req, 'verify_email');
  if (!p) return res.redirect('/login');
  const result = codes.consume(p.user.id, 'verify_email', code6(req.body.code));
  if (result !== 'ok') {
    req.session.flash('error', result === 'expired' ? 'That code expired or had too many tries. Send a new one.' : 'That code is not correct.');
    return res.redirect('/verify-email');
  }
  db.prepare('UPDATE users SET email_verified_at = ? WHERE id = ?').run(Date.now(), p.user.id);
  audit.log(req, 'email_verified', { userId: p.user.id, username: p.user.username });
  completeLogin(req, res, findById.get(p.user.id), 'email verified',
    'Email verified — welcome to Aegis! Next step: turn on an authenticator app.');
});

router.post('/verify-email/resend', mailLimiter, (req, res) => {
  const p = getPending(req, 'verify_email');
  if (!p) return res.redirect('/login');
  if (Date.now() - (p.lastSent || 0) < 30_000) {
    req.session.flash('error', 'Please wait 30 seconds before requesting another code.');
  } else {
    messages.verifyEmail(p.user, codes.issue(p.user.id, 'verify_email', 15));
    req.session.set('pending', { userId: p.userId, stage: p.stage, exp: Date.now() + PENDING_TTL, lastSent: Date.now() });
    req.session.flash('success', 'A new code is on its way.');
  }
  res.redirect('/verify-email');
});

// ---------- sign in (step 1: password) ----------
router.get('/login', guestOnly, (req, res) => {
  res.render('auth/login', { title: 'Sign in', identifier: '' });
});

router.post('/login', guestOnly, authLimiter, async (req, res) => {
  const identifier = str(req.body.identifier, 254);
  const password = typeof req.body.password === 'string' ? req.body.password.slice(0, 200) : '';
  const fail = (message, status = 401) =>
    res.status(status).render('auth/login', { title: 'Sign in', identifier, error: message });

  if (!identifier || !password) return fail('Enter your username or email and your password.', 422);

  const user = findByLogin.get(identifier, identifier.toLowerCase());
  if (!user) {
    const wait = ghostLocked(identifier);
    if (wait) return fail(failureMessage({ locked: true, seconds: wait }), 429);
    await burnTime(password);
    audit.log(req, 'login_failed', { severity: 'warning', username: identifier.slice(0, 60), detail: 'unknown account' });
    return fail(failureMessage(ghostFailure(identifier)));
  }

  const wait = lockout.secondsRemaining(user);
  if (wait) {
    audit.log(req, 'login_blocked_locked', { userId: user.id, username: user.username, severity: 'warning' });
    return fail(failureMessage({ locked: true, seconds: wait }), 429);
  }

  if (!(await verifyPassword(password, user.password_hash))) {
    const r = lockout.registerFailure(req, user, 'password');
    audit.log(req, 'login_failed', { userId: user.id, username: user.username, severity: 'warning', detail: 'wrong password' });
    return fail(failureMessage(r));
  }

  if (user.status !== 'active') return fail('This account has been disabled. Contact an administrator.', 403);

  const now = Date.now();
  if (!user.email_verified_at) {
    messages.verifyEmail(user, codes.issue(user.id, 'verify_email', 15));
    req.session.regenerate(null, { pending: { userId: user.id, stage: 'verify_email', exp: now + PENDING_TTL, lastSent: now } });
    req.session.flash('info', 'Please verify your email first. We sent you a new code.');
    return res.redirect('/verify-email');
  }

  // Step 2 is mandatory: authenticator app if enabled, otherwise a code sent by email.
  const method = user.totp_enabled ? 'totp' : 'email';
  if (method === 'email') { sendLoginCode(user); audit.log(req, 'otp_sent', { userId: user.id, username: user.username }); }
  req.session.regenerate(null, { pending: { userId: user.id, stage: '2fa', method, exp: now + PENDING_TTL, lastSent: now } });
  res.redirect('/login/2fa');
});

// ---------- sign in (step 2: two-factor) ----------
router.get('/login/2fa', (req, res) => {
  const p = getPending(req, '2fa');
  if (!p) return res.redirect('/login');
  res.render('auth/two-factor', { title: 'Two-factor verification', method: p.method, email: maskEmail(p.user.email) });
});

router.post('/login/2fa', authLimiter, (req, res) => {
  const p = getPending(req, '2fa');
  if (!p) { req.session.flash('info', 'Your sign-in attempt expired. Please start again.'); return res.redirect('/login'); }
  const user = p.user;

  if (lockout.secondsRemaining(user)) {
    req.session.unset('pending');
    req.session.flash('error', `Account locked. Try again in ${lockout.formatWait(lockout.secondsRemaining(user))}.`);
    return res.redirect('/login');
  }

  const input = str(req.body.code, 20);
  let ok = false, note = '';
  if (p.method === 'totp') {
    const step = totp.verify(user.totp_secret, code6(input), user.totp_last_step);
    if (step) {
      db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ?').run(step, user.id); // block code replay
      ok = true; note = 'password + authenticator';
    } else if (/^[a-z0-9]{4}-?[a-z0-9]{4}$/i.test(input)) {
      const normalized = input.toLowerCase().replace('-', '');
      const row = db.prepare('SELECT id FROM backup_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL').get(user.id, sha256(normalized));
      if (row) {
        db.prepare('UPDATE backup_codes SET used_at = ? WHERE id = ?').run(Date.now(), row.id);
        audit.log(req, 'backup_code_used', { userId: user.id, username: user.username, severity: 'warning' });
        ok = true; note = 'password + backup code';
      }
    }
  } else {
    const r = codes.consume(user.id, 'login', code6(input));
    if (r === 'expired') { req.session.flash('error', 'That code expired. We can send you a new one.'); return res.redirect('/login/2fa'); }
    ok = r === 'ok'; note = 'password + email code';
  }

  if (!ok) {
    audit.log(req, 'otp_failed', { userId: user.id, username: user.username, severity: 'warning' });
    const r = lockout.registerFailure(req, user, '2fa');
    if (r.locked) {
      req.session.unset('pending');
      req.session.flash('error', `Too many wrong codes. Account locked for ${lockout.formatWait(r.seconds)}.`);
      return res.redirect('/login');
    }
    req.session.flash('error', `Incorrect code. ${r.attemptsLeft} attempt${r.attemptsLeft === 1 ? '' : 's'} left.`);
    return res.redirect('/login/2fa');
  }
  completeLogin(req, res, findById.get(user.id), note);
});

router.post('/login/2fa/resend', mailLimiter, (req, res) => {
  const p = getPending(req, '2fa');
  if (!p || p.method !== 'email') return res.redirect('/login');
  if (Date.now() - (p.lastSent || 0) < 30_000) {
    req.session.flash('error', 'Please wait 30 seconds before requesting another code.');
  } else {
    sendLoginCode(p.user);
    req.session.set('pending', { ...p, user: undefined, exp: Date.now() + PENDING_TTL, lastSent: Date.now() });
    req.session.flash('success', 'A new code is on its way.');
  }
  res.redirect('/login/2fa');
});

// ---------- sign out & session keep-alive ----------
router.post('/logout', (req, res) => {
  if (req.user) audit.log(req, 'logout');
  req.session.destroy();
  req.session.flash('success', 'You have been signed out.');
  res.redirect('/login');
});

router.get('/session/status', (req, res) => {
  if (!req.user) return res.json({ authenticated: false, remaining: 0 });
  const remaining = Math.max(0, Math.floor((req.session.row.last_seen_at + IDLE_MS - Date.now()) / 1000));
  res.json({ authenticated: true, remaining });
});
router.post('/session/ping', (req, res) => res.json({ authenticated: !!req.user, remaining: req.user ? IDLE_MS / 1000 : 0 }));

// ---------- password recovery ----------
router.get('/forgot-password', (req, res) => res.render('auth/forgot', { title: 'Reset password', sent: false }));

router.post('/forgot-password', mailLimiter, async (req, res) => {
  const email = str(req.body.email, 254).toLowerCase();
  if (!EMAIL_RE.test(email)) {
    return res.status(422).render('auth/forgot', { title: 'Reset password', sent: false, error: 'Enter a valid email address.' });
  }
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (user && user.status === 'active') {
    const token = codes.issue(user.id, 'reset', 15, { token: true });
    messages.resetLink(user, `${config.appUrl}/reset-password?token=${token}`);
    audit.log(req, 'password_reset_requested', { userId: user.id, username: user.username });
  }
  // Same answer whether or not the account exists
  res.render('auth/forgot', { title: 'Reset password', sent: true });
});

function loadReset(token) {
  const row = codes.findToken('reset', token);
  return row ? { row, user: findById.get(row.user_id) } : null;
}

router.get('/reset-password', (req, res) => {
  const token = str(req.query.token, 100);
  const r = loadReset(token);
  if (!r) return res.status(400).render('errors/error', { title: 'Link expired', code: 400, message: 'This reset link is invalid or has expired. Request a new one.', action: { href: '/forgot-password', label: 'Request new link' } });
  res.render('auth/reset', { title: 'Choose a new password', token, needsTotp: !!r.user.totp_enabled, errors: [] });
});

router.post('/reset-password', authLimiter, async (req, res) => {
  const token = str(req.body.token, 100);
  const r = loadReset(token);
  if (!r) return res.redirect('/forgot-password');
  const { user, row } = r;
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const errors = checkPolicy(password, { username: user.username, email: user.email, fullName: user.full_name });
  if (password !== req.body.confirm) errors.push('Passwords do not match.');

  let step = null;
  if (user.totp_enabled) {
    step = totp.verify(user.totp_secret, code6(req.body.totp), user.totp_last_step);
    if (!step) errors.push('Authenticator code is incorrect.');
  }
  if (!errors.length && (await verifyPassword(password, user.password_hash))) errors.push('Choose a password you have not used for this account.');
  if (errors.length) return res.status(422).render('auth/reset', { title: 'Choose a new password', token, needsTotp: !!user.totp_enabled, errors });

  codes.markUsed(row.id);
  db.prepare(`UPDATE users SET password_hash = ?, password_changed_at = ?, failed_attempts = 0, lockout_count = 0, locked_until = 0
              ${step ? ', totp_last_step = ' + Number(step) : ''} WHERE id = ?`).run(await hashPassword(password), Date.now(), user.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id); // sign out everywhere
  db.prepare("UPDATE one_time_codes SET used_at = ? WHERE user_id = ? AND used_at IS NULL").run(Date.now(), user.id);
  audit.log(req, 'password_reset', { userId: user.id, username: user.username, severity: 'warning' });
  messages.passwordChanged(user, req.ip);
  req.session.regenerate(null);
  req.session.flash('success', 'Password updated. Please sign in with your new password.');
  res.redirect('/login');
});

// ---------- "This wasn't me" link from new-device alerts ----------
router.get('/not-me', (req, res) => {
  const token = str(req.query.token, 100);
  if (!loadReset(token)) return res.status(400).render('errors/error', { title: 'Link expired', code: 400, message: 'This security link is invalid or has already been used.' });
  res.render('auth/not-me', { title: 'Secure your account', token });
});

router.post('/not-me', authLimiter, (req, res) => {
  const r = loadReset(str(req.body.token, 100));
  if (!r) return res.redirect('/login');
  const { user, row } = r;
  codes.markUsed(row.id);
  // Lock out the intruder: random unusable password, all sessions and trusted devices removed.
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run('locked$' + randomToken(16), user.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
  db.prepare('DELETE FROM devices WHERE user_id = ?').run(user.id);
  audit.log(req, 'report_not_me', { userId: user.id, username: user.username, severity: 'danger', detail: 'all sessions & devices revoked' });
  const token = codes.issue(user.id, 'reset', 15, { token: true });
  req.session.regenerate(null);
  req.session.flash('warning', 'Done — every session was signed out and your old password no longer works. Choose a new password now.');
  res.redirect(`/reset-password?token=${token}`);
});

function maskEmail(email) {
  const [name, domain] = email.split('@');
  return `${name.slice(0, 2)}${'•'.repeat(Math.max(1, name.length - 2))}@${domain}`;
}

module.exports = router;
