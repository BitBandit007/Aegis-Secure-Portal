'use strict';
// One-time codes (email OTP, email verification) and reset tokens. Only hashes are stored.
const db = require('../db');
const { numericCode, randomToken, sha256, safeEqual } = require('../security/tokens');

const MAX_TRIES = 5;

function issue(userId, purpose, ttlMinutes, { token = false } = {}) {
  db.prepare('UPDATE one_time_codes SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL')
    .run(Date.now(), userId, purpose); // only the newest code is valid
  const value = token ? randomToken(32) : numericCode(6);
  db.prepare('INSERT INTO one_time_codes (user_id, purpose, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(userId, purpose, sha256(value), Date.now() + ttlMinutes * 60_000, Date.now());
  return value;
}

/** Returns 'ok' | 'invalid' | 'expired' */
function consume(userId, purpose, code) {
  const row = db.prepare(`SELECT * FROM one_time_codes WHERE user_id = ? AND purpose = ? AND used_at IS NULL
                          ORDER BY id DESC LIMIT 1`).get(userId, purpose);
  if (!row || row.expires_at < Date.now() || row.attempts >= MAX_TRIES) return 'expired';
  db.prepare('UPDATE one_time_codes SET attempts = attempts + 1 WHERE id = ?').run(row.id);
  if (!safeEqual(sha256(String(code).trim()), row.code_hash)) return 'invalid';
  db.prepare('UPDATE one_time_codes SET used_at = ? WHERE id = ?').run(Date.now(), row.id);
  return 'ok';
}

/** Look up an unexpired token (reset links) without consuming it. */
function findToken(purpose, token) {
  if (typeof token !== 'string' || token.length < 20 || token.length > 100) return null;
  return db.prepare(`SELECT * FROM one_time_codes WHERE purpose = ? AND code_hash = ? AND used_at IS NULL AND expires_at > ?`)
    .get(purpose, sha256(token), Date.now()) || null;
}
const markUsed = (id) => db.prepare('UPDATE one_time_codes SET used_at = ? WHERE id = ?').run(Date.now(), id);

module.exports = { issue, consume, findToken, markUsed };
