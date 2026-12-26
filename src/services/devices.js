'use strict';
// Device recognition: each browser gets a random long-lived device cookie. If a user signs in
// from a browser whose device cookie is not on their list, we email/SMS a "new device" alert.
const db = require('../db');
const config = require('../config');
const { randomToken, sha256 } = require('../security/tokens');
const { baseCookie, DEVICE_COOKIE } = require('../security/session');
const audit = require('./audit');
const { messages } = require('./notify');
const codes = require('./codes');

function describe(ua = '') {
  const browser =
    /Edg\//.test(ua) ? 'Edge' : /OPR\/|Opera/.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox'
    : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : /curl|node|undici/i.test(ua) ? 'Script/CLI' : 'Unknown browser';
  const os =
    /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS'
    : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'Unknown OS';
  return `${browser} on ${os}`;
}

function recognize(req, res, user) {
  let token = req.cookies[DEVICE_COOKIE];
  if (!token || token.length > 100) token = randomToken(24);
  res.cookie(DEVICE_COOKIE, token, { ...baseCookie, maxAge: 400 * 86_400_000 });

  const hash = sha256(token);
  const label = describe(req.get('user-agent'));
  const now = Date.now();
  const existing = db.prepare('SELECT id FROM devices WHERE user_id = ? AND token_hash = ?').get(user.id, hash);
  if (existing) {
    db.prepare('UPDATE devices SET last_seen = ?, ip = ? WHERE id = ?').run(now, req.ip, existing.id);
    return { isNew: false, label };
  }
  const isFirstEver = !db.prepare('SELECT 1 FROM devices WHERE user_id = ?').get(user.id);
  db.prepare('INSERT INTO devices (user_id, token_hash, label, ip, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)')
    .run(user.id, hash, label, req.ip, now, now);
  // The very first device (right after registration) is expected, so no alert.
  if (!isFirstEver) {
    const reportToken = codes.issue(user.id, 'reset', 24 * 60, { token: true });
    messages.newDevice(user, { label, ip: req.ip }, `${config.appUrl}/not-me?token=${reportToken}`);
    audit.log(req, 'new_device', { userId: user.id, username: user.username, severity: 'warning', detail: `${label} from ${req.ip}` });
  }
  return { isNew: !isFirstEver, label };
}

module.exports = { recognize, describe };
