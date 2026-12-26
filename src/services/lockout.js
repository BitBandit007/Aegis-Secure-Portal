'use strict';
// Account lockout: after N failed attempts (password OR 2FA code) the account is locked.
// Each new lockout doubles the wait (60s, 2m, 4m ... max 30m). A successful sign-in resets it.
const db = require('../db');
const config = require('../config');
const audit = require('./audit');
const { messages } = require('./notify');

const { maxAttempts, baseSeconds, maxSeconds } = config.lockout;

function secondsRemaining(user) {
  return Math.max(0, Math.ceil((user.locked_until - Date.now()) / 1000));
}

function registerFailure(req, user, reason) {
  const attempts = user.failed_attempts + 1;
  if (attempts >= maxAttempts) {
    const seconds = Math.min(baseSeconds * 2 ** user.lockout_count, maxSeconds);
    db.prepare('UPDATE users SET failed_attempts = 0, lockout_count = lockout_count + 1, locked_until = ? WHERE id = ?')
      .run(Date.now() + seconds * 1000, user.id);
    audit.log(req, 'account_locked', { userId: user.id, username: user.username, severity: 'danger', detail: `${attempts} failed attempts (${reason}); locked ${seconds}s` });
    messages.accountLocked(user, seconds, req.ip);
    return { locked: true, seconds };
  }
  db.prepare('UPDATE users SET failed_attempts = ? WHERE id = ?').run(attempts, user.id);
  return { locked: false, attemptsLeft: maxAttempts - attempts };
}

function reset(userId) {
  db.prepare('UPDATE users SET failed_attempts = 0, lockout_count = 0, locked_until = 0 WHERE id = ?').run(userId);
}

const formatWait = (s) => (s >= 60 ? `${Math.ceil(s / 60)} minute${Math.ceil(s / 60) > 1 ? 's' : ''}` : `${s} seconds`);

module.exports = { secondsRemaining, registerFailure, reset, formatWait };
