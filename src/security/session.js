'use strict';
// Server-side sessions stored in SQLite. The browser only holds a random ID
// (HttpOnly, SameSite=Strict); the DB stores its SHA-256 so a leaked DB cannot be replayed.
const db = require('../db');
const config = require('../config');
const { randomToken, sha256 } = require('./tokens');

const secureCookies = config.isProd || config.appUrl.startsWith('https://');
const COOKIE = secureCookies ? '__Host-aegis_sid' : 'aegis_sid';
const DEVICE_COOKIE = secureCookies ? '__Host-aegis_did' : 'aegis_did';
const IDLE_MS = config.session.idleMinutes * 60_000;
const ABS_MS = config.session.absoluteHours * 3_600_000;

const baseCookie = { httpOnly: true, sameSite: 'strict', secure: secureCookies, path: '/' };

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    try { out[k] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* ignore bad cookie */ }
  }
  return out;
}

const q = {
  get: db.prepare('SELECT * FROM sessions WHERE id_hash = ?'),
  insert: db.prepare(`INSERT INTO sessions (id_hash, user_id, csrf_token, data, ip, user_agent, created_at, last_seen_at)
                      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
  touch: db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?'),
  save: db.prepare('UPDATE sessions SET data = ? WHERE id_hash = ?'),
  del: db.prepare('DELETE FROM sessions WHERE id_hash = ?'),
  purge: db.prepare('DELETE FROM sessions WHERE last_seen_at < ? OR created_at < ?'),
};

class Session {
  constructor(req, res, row) {
    this.req = req; this.res = res; this.row = row || null;
    this.data = row ? JSON.parse(row.data) : {};
  }
  get userId() { return this.row?.user_id ?? null; }
  get idHash() { return this.row?.id_hash ?? null; }
  get csrfToken() { this.#ensure(); return this.row.csrf_token; }

  #create(userId) {
    const raw = randomToken(32);
    const now = Date.now();
    const row = {
      id_hash: sha256(raw), user_id: userId, csrf_token: randomToken(32), data: JSON.stringify(this.data),
      ip: this.req.ip, user_agent: String(this.req.get('user-agent') || '').slice(0, 300), created_at: now, last_seen_at: now,
    };
    q.insert.run(row.id_hash, row.user_id, row.csrf_token, row.data, row.ip, row.user_agent, row.created_at, row.last_seen_at);
    this.row = row;
    this.res.cookie(COOKIE, raw, { ...baseCookie, maxAge: ABS_MS });
  }
  #ensure() { if (!this.row) this.#create(null); }

  get(key) { return this.data[key]; }
  set(key, value) { this.#ensure(); this.data[key] = value; this.#persist(); }
  unset(key) { if (key in this.data) { delete this.data[key]; if (this.row) this.#persist(); } }
  #persist() { q.save.run(JSON.stringify(this.data), this.row.id_hash); }

  flash(type, message) { const f = this.get('flash') || []; f.push({ type, message }); this.set('flash', f); }
  takeFlash() { const f = this.data.flash || []; this.unset('flash'); return f; }

  /** New ID + new CSRF token on every privilege change (prevents session fixation). */
  regenerate(userId = null, keep = {}) {
    if (this.row) q.del.run(this.row.id_hash);
    this.row = null;
    this.data = { ...keep };
    this.#create(userId);
  }
  destroy() {
    if (this.row) q.del.run(this.row.id_hash);
    this.row = null; this.data = {};
    this.res.clearCookie(COOKIE, baseCookie);
  }
}

let lastPurge = 0;
function sessionMiddleware(req, res, next) {
  const now = Date.now();
  if (now - lastPurge > 60_000) { q.purge.run(now - IDLE_MS, now - ABS_MS); lastPurge = now; }

  const raw = parseCookies(req.headers.cookie)[COOKIE];
  let row = raw ? q.get.get(sha256(raw)) : null;
  if (row && (now - row.last_seen_at > IDLE_MS || now - row.created_at > ABS_MS)) {
    q.del.run(row.id_hash);
    if (row.user_id) req.sessionTimedOut = true;
    row = null;
  }
  // Background status checks must not count as user activity.
  if (row && req.path !== '/session/status') q.touch.run(now, row.id_hash), (row.last_seen_at = now);
  req.cookies = parseCookies(req.headers.cookie);
  req.session = new Session(req, res, row);
  next();
}

module.exports = { sessionMiddleware, parseCookies, baseCookie, DEVICE_COOKIE, IDLE_MS, ABS_MS };
