'use strict';
// Usage: npm run make-admin -- <username>
const db = require('../src/db');

const username = process.argv[2];
if (!username) { console.error('Usage: npm run make-admin -- <username>'); process.exit(1); }
const r = db.prepare("UPDATE users SET role = 'admin' WHERE username = ?").run(username);
if (!r.changes) { console.error(`No user named "${username}". Register first, then run this again.`); process.exit(1); }
console.log(`✓ ${username} is now an administrator. Sign out and back in to see the Admin pages.`);
