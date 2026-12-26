'use strict';
const express = require('express');
const QRCode = require('qrcode');
const db = require('../db');
const audit = require('../services/audit');
const lockout = require('../services/lockout');
const { messages } = require('../services/notify');
const totp = require('../security/totp');
const { hashPassword, verifyPassword, checkPolicy } = require('../security/passwords');
const { sha256, randomToken } = require('../security/tokens');
const { requireAuth } = require('../security/auth');
const { code6, str } = require('../util/validate');

const router = express.Router();
router.use('/account', requireAuth);

function securityData(user, currentSession) {
  return {
    devices: db.prepare('SELECT id, label, ip, first_seen, last_seen FROM devices WHERE user_id = ? ORDER BY last_seen DESC').all(user.id),
    sessions: db.prepare('SELECT id_hash, ip, user_agent, created_at, last_seen_at FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC')
      .all(user.id).map((s) => ({ ...s, current: s.id_hash === currentSession })),
    backupLeft: db.prepare('SELECT COUNT(*) n FROM backup_codes WHERE user_id = ? AND used_at IS NULL').get(user.id).n,
  };
}

router.get('/account', (req, res) => {
  res.render('app/account', { title: 'Account & security', ...securityData(req.user, req.session.idHash), errors: [] });
});

// Wrong current password counts toward the lockout, like a sign-in.
function wrongPassword(req, res) {
  const r = lockout.registerFailure(req, req.user, 'password re-check');
  if (r.locked) {
    req.session.destroy();
    req.session.flash('error', `Too many wrong passwords. Account locked for ${lockout.formatWait(r.seconds)}.`);
    return res.redirect('/login');
  }
  req.session.flash('error', `Current password is incorrect. ${r.attemptsLeft} attempt(s) left.`);
  res.redirect('/account');
}

router.post('/account/password', async (req, res) => {
  const u = req.user;
  const current = typeof req.body.current === 'string' ? req.body.current : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!(await verifyPassword(current, u.password_hash))) return wrongPassword(req, res);

  const errors = checkPolicy(password, { username: u.username, email: u.email, fullName: u.full_name });
  if (password !== req.body.confirm) errors.push('New passwords do not match.');
  if (!errors.length && password === current) errors.push('The new password must be different from the current one.');
  if (errors.length) {
    return res.status(422).render('app/account', { title: 'Account & security', ...securityData(u, req.session.idHash), errors });
  }
  db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ?, failed_attempts = 0 WHERE id = ?')
    .run(await hashPassword(password), Date.now(), u.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND id_hash != ?').run(u.id, req.session.idHash);
  req.session.regenerate(u.id);
  audit.log(req, 'password_changed', { severity: 'warning' });
  messages.passwordChanged(u, req.ip);
  req.session.flash('success', 'Password changed. All your other sessions were signed out.');
  res.redirect('/account');
});

// ---------- authenticator app (TOTP) ----------
router.get('/account/2fa/setup', async (req, res) => {
  if (req.user.totp_enabled) return res.redirect('/account');
  let secret = req.session.get('totpSetup');
  if (!secret) { secret = totp.generateSecret(); req.session.set('totpSetup', secret); }
  const qr = await QRCode.toDataURL(totp.otpauthUrl(secret, req.user.username), { margin: 1, width: 220, color: { dark: '#0b1020', light: '#ffffff' } });
  res.render('app/totp-setup', { title: 'Set up authenticator', qr, secret: secret.match(/.{1,4}/g).join(' ') });
});

router.post('/account/2fa/enable', (req, res) => {
  const secret = req.session.get('totpSetup');
  if (!secret || req.user.totp_enabled) return res.redirect('/account');
  const step = totp.verify(secret, code6(req.body.code));
  if (!step) {
    req.session.flash('error', 'That code did not match. Check your phone’s clock and try the newest code.');
    return res.redirect('/account/2fa/setup');
  }
  const backup = Array.from({ length: 10 }, () => randomToken(6).toLowerCase().replace(/[^a-z0-9]/g, 'x').slice(0, 8));
  db.prepare('UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_last_step = ? WHERE id = ?').run(secret, step, req.user.id);
  db.prepare('DELETE FROM backup_codes WHERE user_id = ?').run(req.user.id);
  const ins = db.prepare('INSERT INTO backup_codes (user_id, code_hash) VALUES (?, ?)');
  for (const c of backup) ins.run(req.user.id, sha256(c));
  req.session.unset('totpSetup');
  audit.log(req, 'totp_enabled');
  messages.twoFactorChanged(req.user, true, req.ip);
  res.render('app/backup-codes', { title: 'Save your backup codes', codes: backup.map((c) => `${c.slice(0, 4)}-${c.slice(4)}`) });
});

router.post('/account/2fa/disable', async (req, res) => {
  const u = req.user;
  if (!u.totp_enabled) return res.redirect('/account');
  if (!(await verifyPassword(String(req.body.current || ''), u.password_hash))) return wrongPassword(req, res);
  if (!totp.verify(u.totp_secret, code6(req.body.code), u.totp_last_step)) {
    req.session.flash('error', 'Authenticator code is incorrect.');
    return res.redirect('/account');
  }
  db.prepare('UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = 0 WHERE id = ?').run(u.id);
  db.prepare('DELETE FROM backup_codes WHERE user_id = ?').run(u.id);
  audit.log(req, 'totp_disabled', { severity: 'warning' });
  messages.twoFactorChanged(u, false, req.ip);
  req.session.flash('warning', 'Authenticator app removed. Sign-in codes will now be sent to your email.');
  res.redirect('/account');
});

// ---------- devices & sessions ----------
router.post('/account/devices/:id/delete', (req, res) => {
  const id = Number.parseInt(req.params.id, 10);
  const r = db.prepare('DELETE FROM devices WHERE id = ? AND user_id = ?').run(Number.isFinite(id) ? id : 0, req.user.id);
  if (r.changes) { audit.log(req, 'device_removed'); req.session.flash('success', 'Device removed. It will trigger a new-device alert next time it signs in.'); }
  res.redirect('/account');
});

router.post('/account/sessions/revoke', (req, res) => {
  const r = db.prepare('DELETE FROM sessions WHERE user_id = ? AND id_hash != ?').run(req.user.id, req.session.idHash);
  audit.log(req, 'sessions_revoked', { detail: `${r.changes} session(s)` });
  req.session.flash('success', `Signed out ${r.changes} other session${r.changes === 1 ? '' : 's'}.`);
  res.redirect('/account');
});

router.post('/account/profile', (req, res) => {
  const fullName = str(req.body.fullName, 80);
  const phone = str(req.body.phone, 20).replace(/[\s-]/g, '');
  if (fullName.length < 2 || /[<>"`{}]/.test(fullName)) req.session.flash('error', 'Enter a valid full name.');
  else if (phone && !/^\+[1-9][0-9]{7,14}$/.test(phone)) req.session.flash('error', 'Phone must be in international format, e.g. +8801712345678.');
  else {
    db.prepare('UPDATE users SET full_name = ?, phone = ? WHERE id = ?').run(fullName, phone || null, req.user.id);
    req.session.flash('success', 'Profile updated.');
  }
  res.redirect('/account');
});

module.exports = router;
