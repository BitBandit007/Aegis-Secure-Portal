'use strict';
// Adds sample users + activity so the admin search has something to find.
// Sample accounts get random passwords (nobody can sign in as them).
const db = require('../src/db');
const { hashPassword } = require('../src/security/passwords');
const { randomToken } = require('../src/security/tokens');

const people = [
  ['Ayesha Rahman', 'ayesha', 'ayesha.rahman@example.com', '+8801711000001'],
  ['Tanvir Hasan', 'tanvir_h', 'tanvir.hasan@example.com', null],
  ['Nusrat Jahan', 'nusrat.j', 'nusrat@example.org', '+8801811000002'],
  ['Rafiul Islam', 'rafi', 'rafi.islam@example.com', null],
  ['Sadia Afrin', 'sadia', 'sadia.afrin@example.net', '+8801911000003'],
  ['Imran Chowdhury', 'imranc', 'imran.c@example.com', null],
  ['Farhana Akter', 'farhana', 'farhana.akter@example.com', null],
  ['Mehedi Hasan', 'mehedi', 'mehedi@example.org', '+8801611000004'],
];

(async () => {
  const insert = db.prepare(`INSERT OR IGNORE INTO users (username, email, full_name, phone, password_hash, email_verified_at, totp_enabled,
    locked_until, last_login_at, password_changed_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  const log = db.prepare('INSERT INTO audit_log (user_id, username, event, severity, detail, ip, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
  const now = Date.now();
  let added = 0;
  for (const [i, [name, username, email, phone]] of people.entries()) {
    const created = now - (40 - i * 4) * 86_400_000;
    const r = insert.run(username, email, name, phone, await hashPassword(randomToken(24) + 'Aa1!'),
      i === 6 ? null : created, i % 3 === 0 ? 1 : 0, i === 3 ? now + 10 * 60_000 : 0, now - i * 7_200_000, created, created);
    if (!r.changes) continue;
    added++;
    const id = r.lastInsertRowid;
    const ip = `103.84.${10 + i}.${20 + i}`;
    for (let d = 0; d < 7; d++) {
      const t = now - d * 86_400_000 - i * 3_600_000;
      if ((i + d) % 2 === 0) log.run(id, username, 'login_success', 'info', 'password + email code · Chrome on Windows', ip, 'Mozilla/5.0', t);
      if ((i + d) % 3 === 0) log.run(id, username, 'login_failed', 'warning', 'wrong password', `45.155.205.${d + 1}`, 'python-requests', t - 60_000);
    }
    if (i === 3) log.run(id, username, 'account_locked', 'danger', '3 failed attempts (password); locked 600s', '45.155.205.9', 'python-requests', now - 120_000);
  }
  console.log(`✓ Added ${added} sample user(s) with activity.`);
})();
