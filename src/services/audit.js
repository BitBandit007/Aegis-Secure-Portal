'use strict';
const db = require('../db');

const insert = db.prepare(`INSERT INTO audit_log (user_id, username, event, severity, detail, ip, user_agent, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`);

// Human-readable names for the activity feed
const LABELS = {
  register: 'Account created', email_verified: 'Email verified', login_success: 'Signed in',
  login_failed: 'Failed sign-in', login_blocked_locked: 'Sign-in blocked (locked)', account_locked: 'Account locked',
  otp_sent: '2FA code sent', otp_failed: 'Wrong 2FA code', new_device: 'New device sign-in', logout: 'Signed out',
  session_timeout: 'Session timed out', password_changed: 'Password changed', password_reset_requested: 'Password reset requested',
  password_reset: 'Password reset', totp_enabled: 'Authenticator enabled', totp_disabled: 'Authenticator disabled',
  backup_code_used: 'Backup code used', device_removed: 'Device removed', sessions_revoked: 'Other sessions signed out',
  csrf_blocked: 'CSRF attempt blocked', rate_limited: 'Rate limit hit', admin_unlock: 'Unlocked by admin',
  admin_disable: 'Disabled by admin', admin_enable: 'Enabled by admin', admin_role: 'Role changed by admin',
  report_not_me: 'Reported "not me"',
};

function log(req, event, { userId, username, severity = 'info', detail = null } = {}) {
  const u = req?.user;
  insert.run(
    userId ?? u?.id ?? null,
    username ?? u?.username ?? null,
    event, severity, detail,
    req?.ip ?? null,
    String(req?.get?.('user-agent') || '').slice(0, 300),
    Date.now(),
  );
}

module.exports = { log, LABELS };
