'use strict';
const express = require('express');
const db = require('../db');
const audit = require('../services/audit');
const { requireAuth, requireAdmin } = require('../security/auth');
const { str, likePattern } = require('../util/validate');

const router = express.Router();
const DAY = 86_400_000;
const PAGE_SIZE = 12;

const pageOf = (v) => Math.max(1, Math.min(10_000, Number.parseInt(v, 10) || 1));
const pick = (v, allowed) => (allowed.includes(v) ? v : '');

/** Events whose human label matches the search text, so "signed in" finds login_success. */
function eventsMatchingLabel(q) {
  const t = q.toLowerCase();
  return Object.entries(audit.LABELS).filter(([, label]) => label.toLowerCase().includes(t)).map(([k]) => k);
}

/**
 * Builds a parameterised WHERE clause for the activity search.
 * User input never becomes SQL text: it only fills "?" placeholders.
 */
function activityFilter({ q, severity, userId }) {
  const where = [], params = [];
  if (userId) { where.push('user_id = ?'); params.push(userId); }
  if (severity) { where.push('severity = ?'); params.push(severity); }
  if (q) {
    const like = likePattern(q);
    const labelHits = eventsMatchingLabel(q);
    const parts = ["event LIKE ? ESCAPE '\\'", "detail LIKE ? ESCAPE '\\'", "ip LIKE ? ESCAPE '\\'", "user_agent LIKE ? ESCAPE '\\'", "username LIKE ? ESCAPE '\\'"];
    params.push(like, like, like, like, like);
    if (labelHits.length) { parts.push(`event IN (${labelHits.map(() => '?').join(',')})`); params.push(...labelHits); }
    where.push(`(${parts.join(' OR ')})`);
  }
  return { sql: where.length ? `WHERE ${where.join(' AND ')}` : '', params };
}

function searchActivity(filters, page) {
  const { sql, params } = activityFilter(filters);
  const total = db.prepare(`SELECT COUNT(*) n FROM audit_log ${sql}`).get(...params).n;
  const rows = db.prepare(`SELECT * FROM audit_log ${sql} ORDER BY id DESC LIMIT ? OFFSET ?`).all(...params, PAGE_SIZE, (page - 1) * PAGE_SIZE);
  return { rows, total, page, pages: Math.max(1, Math.ceil(total / PAGE_SIZE)) };
}

function securityScore(user, recentFailures) {
  const checks = [
    { label: 'Email address verified', ok: !!user.email_verified_at, points: 20 },
    { label: 'Authenticator app (TOTP) enabled', ok: !!user.totp_enabled, points: 35, fix: '/account/2fa/setup' },
    { label: 'Password changed in the last 180 days', ok: Date.now() - user.password_changed_at < 180 * DAY, points: 20, fix: '/account#password' },
    { label: 'Phone number added for SMS alerts', ok: !!user.phone, points: 10, fix: '/account#profile' },
    { label: 'No failed sign-ins in the last 7 days', ok: recentFailures === 0, points: 15 },
  ];
  return { checks, score: checks.reduce((s, c) => s + (c.ok ? c.points : 0), 0) };
}

// ---------- user dashboard ----------
router.get('/dashboard', requireAuth, (req, res) => {
  const u = req.user;
  const q = str(req.query.q, 80);
  const severity = pick(req.query.severity, ['info', 'warning', 'danger']);
  const since = Date.now() - 7 * DAY;
  const failures = db.prepare("SELECT COUNT(*) n FROM audit_log WHERE user_id = ? AND event IN ('login_failed','otp_failed') AND created_at > ?").get(u.id, since).n;
  res.render('app/dashboard', {
    title: 'Dashboard',
    q, severity,
    activity: searchActivity({ q, severity, userId: u.id }, pageOf(req.query.page)),
    ...securityScore(u, failures),
    stats: {
      failures,
      sessions: db.prepare('SELECT COUNT(*) n FROM sessions WHERE user_id = ?').get(u.id).n,
      devices: db.prepare('SELECT COUNT(*) n FROM devices WHERE user_id = ?').get(u.id).n,
      lastLogin: db.prepare("SELECT created_at, ip FROM audit_log WHERE user_id = ? AND event = 'login_success' ORDER BY id DESC LIMIT 1 OFFSET 1").get(u.id),
    },
  });
});

// ---------- admin dashboard ----------
router.use('/admin', requireAuth, requireAdmin);

router.get('/admin', (req, res) => {
  const q = str(req.query.q, 80);
  const role = pick(req.query.role, ['user', 'admin']);
  const status = pick(req.query.status, ['active', 'disabled', 'locked', 'unverified', 'totp']);
  const page = pageOf(req.query.page);
  const now = Date.now();

  const where = [], params = [];
  if (q) {
    const like = likePattern(q);
    where.push("(username LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\' OR full_name LIKE ? ESCAPE '\\' OR phone LIKE ? ESCAPE '\\')");
    params.push(like, like, like, like);
  }
  if (role) { where.push('role = ?'); params.push(role); }
  if (status === 'active' || status === 'disabled') { where.push('status = ?'); params.push(status); }
  if (status === 'locked') { where.push('locked_until > ?'); params.push(now); }
  if (status === 'unverified') where.push('email_verified_at IS NULL');
  if (status === 'totp') where.push('totp_enabled = 1');
  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

  const total = db.prepare(`SELECT COUNT(*) n FROM users ${whereSql}`).get(...params).n;
  const users = db.prepare(`SELECT id, username, email, full_name, role, status, email_verified_at, totp_enabled, locked_until,
      failed_attempts, last_login_at, created_at FROM users ${whereSql} ORDER BY created_at DESC LIMIT ? OFFSET ?`)
    .all(...params, PAGE_SIZE, (page - 1) * PAGE_SIZE);

  const count = (sql, ...p) => db.prepare(sql).get(...p).n;
  const dayAgo = now - DAY;
  const stats = {
    users: count('SELECT COUNT(*) n FROM users'),
    totp: count('SELECT COUNT(*) n FROM users WHERE totp_enabled = 1'),
    locked: count('SELECT COUNT(*) n FROM users WHERE locked_until > ?', now),
    online: count('SELECT COUNT(DISTINCT user_id) n FROM sessions WHERE user_id IS NOT NULL'),
    logins24: count("SELECT COUNT(*) n FROM audit_log WHERE event = 'login_success' AND created_at > ?", dayAgo),
    failed24: count("SELECT COUNT(*) n FROM audit_log WHERE event IN ('login_failed','otp_failed') AND created_at > ?", dayAgo),
    blocked24: count("SELECT COUNT(*) n FROM audit_log WHERE event IN ('csrf_blocked','rate_limited','account_locked') AND created_at > ?", dayAgo),
    newDevices24: count("SELECT COUNT(*) n FROM audit_log WHERE event = 'new_device' AND created_at > ?", dayAgo),
  };

  // Sign-in activity for the last 7 days (for the bar chart)
  const start = new Date(); start.setHours(0, 0, 0, 0);
  const days = Array.from({ length: 7 }, (_, i) => {
    const from = start.getTime() - (6 - i) * DAY;
    return {
      label: new Date(from).toLocaleDateString('en-GB', { weekday: 'short' }),
      ok: count("SELECT COUNT(*) n FROM audit_log WHERE event = 'login_success' AND created_at >= ? AND created_at < ?", from, from + DAY),
      bad: count("SELECT COUNT(*) n FROM audit_log WHERE event IN ('login_failed','otp_failed') AND created_at >= ? AND created_at < ?", from, from + DAY),
    };
  });

  res.render('admin/index', {
    title: 'Admin dashboard', q, role, status, stats, days, now,
    users: { rows: users, total, page, pages: Math.max(1, Math.ceil(total / PAGE_SIZE)) },
    alerts: db.prepare("SELECT * FROM audit_log WHERE severity != 'info' ORDER BY id DESC LIMIT 6").all(),
  });
});

router.get('/admin/audit', (req, res) => {
  const q = str(req.query.q, 80);
  const severity = pick(req.query.severity, ['info', 'warning', 'danger']);
  res.render('admin/audit', { title: 'Security log', q, severity, activity: searchActivity({ q, severity }, pageOf(req.query.page)) });
});

function targetUser(req) {
  const id = Number.parseInt(req.params.id, 10);
  return Number.isFinite(id) ? db.prepare('SELECT * FROM users WHERE id = ?').get(id) : null;
}
const back = (req) => (String(req.body.back || '').startsWith('/admin') && !String(req.body.back).startsWith('//') ? req.body.back : '/admin');

router.post('/admin/users/:id/unlock', (req, res) => {
  const t = targetUser(req);
  if (t) {
    db.prepare('UPDATE users SET failed_attempts = 0, lockout_count = 0, locked_until = 0 WHERE id = ?').run(t.id);
    audit.log(req, 'admin_unlock', { detail: `unlocked ${t.username}` });
    req.session.flash('success', `${t.username} was unlocked.`);
  }
  res.redirect(back(req));
});

router.post('/admin/users/:id/status', (req, res) => {
  const t = targetUser(req);
  if (t && t.id === req.user.id) req.session.flash('error', 'You cannot disable your own account.');
  else if (t) {
    const next = t.status === 'active' ? 'disabled' : 'active';
    db.prepare('UPDATE users SET status = ? WHERE id = ?').run(next, t.id);
    if (next === 'disabled') db.prepare('DELETE FROM sessions WHERE user_id = ?').run(t.id);
    audit.log(req, next === 'disabled' ? 'admin_disable' : 'admin_enable', { severity: 'warning', detail: t.username });
    req.session.flash('success', `${t.username} is now ${next}.`);
  }
  res.redirect(back(req));
});

router.post('/admin/users/:id/role', (req, res) => {
  const t = targetUser(req);
  if (t && t.id === req.user.id) req.session.flash('error', 'You cannot change your own role.');
  else if (t) {
    const next = t.role === 'admin' ? 'user' : 'admin';
    db.prepare('UPDATE users SET role = ? WHERE id = ?').run(next, t.id);
    audit.log(req, 'admin_role', { severity: 'warning', detail: `${t.username} → ${next}` });
    req.session.flash('success', `${t.username} is now ${next === 'admin' ? 'an admin' : 'a regular user'}.`);
  }
  res.redirect(back(req));
});

module.exports = router;
