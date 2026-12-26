'use strict';
// End-to-end security tests: run with `npm test`. Uses a throwaway database.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-test-'));
Object.assign(process.env, {
  AEGIS_SKIP_ENV_FILE: '1', DB_FILE: path.join(tmp, 'test.db'), NODE_ENV: 'test',
  RATE_LIMIT_AUTH: '1000', RATE_LIMIT_MAIL: '1000', LOCKOUT_BASE_SECONDS: '60',
});
const app = require('../src/app');
const db = require('../src/db');
const totp = require('../src/security/totp');

let server, base;
before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); db.close(); fs.rmSync(tmp, { recursive: true, force: true }); });

// ---- tiny browser: cookie jar + CSRF token scraping ----
class Browser {
  constructor(ua = 'Mozilla/5.0 (Windows NT 10.0) Chrome/130.0') { this.jar = {}; this.ua = ua; }
  get cookie() { return Object.entries(this.jar).map(([k, v]) => `${k}=${v}`).join('; '); }
  store(res) {
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';'); const i = pair.indexOf('=');
      const k = pair.slice(0, i), v = pair.slice(i + 1);
      if (!v || /Expires=Thu, 01 Jan 1970/i.test(c)) delete this.jar[k]; else this.jar[k] = v;
    }
  }
  async get(url) {
    const res = await fetch(base + url, { redirect: 'manual', headers: { cookie: this.cookie, 'user-agent': this.ua } });
    this.store(res);
    const body = await res.text();
    const m = body.match(/name="_csrf" value="([^"]+)"/) || body.match(/name="csrf-token" content="([^"]+)"/);
    if (m && m[1]) this.csrf = m[1];
    return { status: res.status, location: res.headers.get('location'), body, headers: res.headers };
  }
  async post(url, form = {}, { csrf = true, headers = {} } = {}) {
    const data = new URLSearchParams({ ...(csrf ? { _csrf: this.csrf } : {}), ...form });
    const res = await fetch(base + url, {
      method: 'POST', redirect: 'manual', body: data,
      headers: { cookie: this.cookie, 'user-agent': this.ua, 'content-type': 'application/x-www-form-urlencoded', ...headers },
    });
    this.store(res);
    return { status: res.status, location: res.headers.get('location'), body: await res.text() };
  }
}

const lastMail = (to, subjectPart) =>
  db.prepare("SELECT * FROM outbox WHERE recipient = ? AND (subject LIKE ? OR body LIKE ?) ORDER BY id DESC LIMIT 1")
    .get(to, `%${subjectPart}%`, `%${subjectPart}%`);
const codeFrom = (mail) => mail.body.match(/\b(\d{6})\b/)[1];
const PASSWORD = 'Correct-Horse-42!';

async function registerAndVerify(username, email, extra = {}) {
  const b = new Browser();
  await b.get('/register');
  const r = await b.post('/register', { fullName: 'Test Person', username, email, password: PASSWORD, confirm: PASSWORD, terms: 'on', ...extra });
  assert.equal(r.status, 302); assert.equal(r.location, '/verify-email');
  await b.get('/verify-email');
  const v = await b.post('/verify-email', { code: codeFrom(lastMail(email, 'verification')) });
  assert.equal(v.status, 302); assert.equal(v.location, '/dashboard');
  return b;
}

async function login(b, identifier, password = PASSWORD) {
  await b.get('/login');
  return b.post('/login', { identifier, password });
}

// ---------------------------------------------------------------------------

test('security headers are set on every page', async () => {
  const r = await new Browser().get('/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('x-powered-by'), null);
});

test('registration enforces the password policy', async () => {
  const b = new Browser();
  await b.get('/register');
  for (const weak of ['short1!A', 'alllowercase123!', 'Password123!', 'NoNumbersHere!!', 'Tester99-Strong!']) {
    const r = await b.post('/register', { fullName: 'Tester', username: 'tester99', email: 'weak@example.com', password: weak, confirm: weak, terms: 'on' });
    assert.equal(r.status, 422, `"${weak}" should be rejected`);
  }
  assert.equal(db.prepare("SELECT COUNT(*) n FROM users WHERE username = 'tester99'").get().n, 0);
});

test('passwords are stored as salted scrypt hashes', async () => {
  await registerAndVerify('hashcheck', 'hash@example.com');
  const { password_hash } = db.prepare("SELECT password_hash FROM users WHERE username = 'hashcheck'").get();
  assert.match(password_hash, /^scrypt\$32768\$8\$1\$/);
  assert.ok(!password_hash.includes(PASSWORD));
});

test('full flow: register → verify email → dashboard → logout', async () => {
  const b = await registerAndVerify('alice', 'alice@example.com');
  const d = await b.get('/dashboard');
  assert.equal(d.status, 200);
  assert.match(d.body, /Security health/);
  const out = await b.post('/logout');
  assert.equal(out.location, '/login');
  assert.equal((await b.get('/dashboard')).location, '/login');
});

test('sign-in requires a second factor (email OTP) and alerts on a new device', async () => {
  await registerAndVerify('bob', 'bob@example.com', { phone: '+8801712345678' });
  const b = new Browser('Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0'); // different, unknown device
  const r = await login(b, 'bob');
  assert.equal(r.location, '/login/2fa');
  assert.equal((await b.get('/dashboard')).location, '/login', 'password alone must not grant access');
  await b.get('/login/2fa');
  const ok = await b.post('/login/2fa', { code: codeFrom(lastMail('bob@example.com', 'sign-in code')) });
  assert.equal(ok.location, '/dashboard');
  assert.ok(lastMail('bob@example.com', 'New sign-in'), 'new-device email sent');
  assert.ok(db.prepare("SELECT 1 FROM outbox WHERE channel = 'sms' AND recipient = '+8801712345678'").get(), 'new-device SMS sent');
});

test('account locks after 3 failed attempts, even with the right password', async () => {
  await registerAndVerify('carol', 'carol@example.com');
  const b = new Browser();
  for (let i = 1; i <= 2; i++) {
    const r = await login(b, 'carol', 'wrong-password');
    assert.equal(r.status, 401);
    assert.match(r.body, new RegExp(`${3 - i} attempt`));
  }
  const third = await login(b, 'carol', 'wrong-password');
  assert.match(third.body, /locked/);
  const right = await login(b, 'carol', PASSWORD);
  assert.equal(right.status, 429);
  assert.match(right.body, /locked/);
  assert.ok(lastMail('carol@example.com', 'locked'), 'lockout email sent');
});

test('unknown usernames get the same responses (no enumeration)', async () => {
  const b = new Browser();
  const r = await login(b, 'nobody-here', 'whatever');
  assert.equal(r.status, 401);
  assert.match(r.body, /Invalid username or password\. 2 attempts left/);
});

test('CSRF: state-changing requests without a valid token are rejected', async () => {
  const b = await registerAndVerify('dave', 'dave@example.com');
  const noToken = await b.post('/account/sessions/revoke', {}, { csrf: false });
  assert.equal(noToken.status, 403);
  const forged = await b.post('/account/profile', { _csrf: 'forged', fullName: 'Hacked' }, { csrf: false });
  assert.equal(forged.status, 403);
  const crossOrigin = await b.post('/account/profile', { fullName: 'Hacked' }, { headers: { origin: 'https://evil.example' } });
  assert.equal(crossOrigin.status, 403);
  assert.equal(db.prepare("SELECT full_name FROM users WHERE username = 'dave'").get().full_name, 'Test Person');
});

test('SQL injection strings are treated as plain data', async () => {
  const b = new Browser();
  const r = await login(b, "' OR '1'='1' --", "' OR '1'='1' --");
  assert.equal(r.status, 401);
  const u = await registerAndVerify('erin', 'erin@example.com');
  const s = await u.get('/dashboard?q=' + encodeURIComponent("' UNION SELECT password_hash FROM users --"));
  assert.equal(s.status, 200);
  assert.doesNotMatch(s.body, /scrypt\$/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM users').get().n > 0, true, 'users table intact');
});

test('XSS payloads are escaped on output', async () => {
  const b = await registerAndVerify('frank', 'frank@example.com');
  const payload = '<script>alert(1)</script>';
  const s = await b.get('/dashboard?q=' + encodeURIComponent(payload));
  assert.ok(!s.body.includes(payload));
  assert.ok(s.body.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  const reg = new Browser();
  await reg.get('/register');
  const r = await reg.post('/register', { fullName: '<img src=x onerror=alert(1)>', username: 'xss_user', email: 'x@example.com', password: PASSWORD, confirm: PASSWORD, terms: 'on' });
  assert.equal(r.status, 422);
});

test('password recovery: single-use link, signs out other sessions', async () => {
  const oldSession = await registerAndVerify('grace', 'grace@example.com');
  const b = new Browser();
  await b.get('/forgot-password');
  const r = await b.post('/forgot-password', { email: 'grace@example.com' });
  assert.match(r.body, /Check your email/);
  const link = lastMail('grace@example.com', 'Reset').body.match(/(\/reset-password\?token=[\w-]+)/)[1];
  await b.get(link);
  const NEW = 'Brand-New-Secret-77#';
  const done = await b.post('/reset-password', { token: link.split('=')[1], password: NEW, confirm: NEW });
  assert.equal(done.location, '/login');
  assert.equal((await oldSession.get('/dashboard')).location, '/login', 'old session revoked');
  assert.equal((await b.get(link)).status, 400, 'link cannot be reused');
  assert.equal((await login(new Browser(), 'grace', NEW)).location, '/login/2fa');

  // Unknown emails get the same response
  const u = await b.post('/forgot-password', { email: 'nobody@example.com' });
  assert.match(u.body, /Check your email/);
});

test('authenticator app (TOTP): setup, login, replay protection, backup code', async () => {
  const b = await registerAndVerify('heidi', 'heidi@example.com');
  const setup = await b.get('/account/2fa/setup');
  const secret = setup.body.match(/class="secret">([A-Z2-7 ]+)</)[1].replace(/ /g, '');
  const enable = await b.post('/account/2fa/enable', { code: totp.codeAt(secret, Math.floor(Date.now() / 30000)) });
  assert.match(enable.body, /backup codes/i);
  const backup = enable.body.match(/<code>([a-z0-9]{4}-[a-z0-9]{4})<\/code>/)[1];

  const c = new Browser();
  assert.equal((await login(c, 'heidi')).location, '/login/2fa');
  await c.get('/login/2fa');
  const nextCode = totp.codeAt(secret, Math.floor(Date.now() / 30000) + 1);
  assert.equal((await c.post('/login/2fa', { code: nextCode })).location, '/dashboard');

  const d = new Browser();
  await login(d, 'heidi');
  await d.get('/login/2fa');
  const replay = await d.post('/login/2fa', { code: nextCode });
  assert.equal(replay.location, '/login/2fa', 'same code cannot be used twice');
  await d.get('/login/2fa');
  assert.equal((await d.post('/login/2fa', { code: backup })).location, '/dashboard', 'backup code works once');
});

test('admin dashboard: access control and search', async () => {
  const b = await registerAndVerify('ivan', 'ivan@example.com');
  assert.equal((await b.get('/admin')).status, 403, 'regular users are blocked');
  db.prepare("UPDATE users SET role = 'admin' WHERE username = 'ivan'").run();
  const all = await b.get('/admin');
  assert.equal(all.status, 200);
  const s = await b.get('/admin?q=carol');
  assert.match(s.body, /carol@example\.com/);
  assert.doesNotMatch(s.body, /alice@example\.com/);
  const wildcard = await b.get('/admin?q=%25');
  assert.match(wildcard.body, /No users match/, '% is searched literally, not as a wildcard');
  const log = await b.get('/admin/audit?q=' + encodeURIComponent('Account locked'));
  assert.match(log.body, /carol/);
});

test('idle session times out', async () => {
  const b = await registerAndVerify('judy', 'judy@example.com');
  db.prepare("UPDATE sessions SET last_seen_at = ? WHERE user_id = (SELECT id FROM users WHERE username = 'judy')").run(Date.now() - 16 * 60_000);
  assert.equal((await b.get('/dashboard')).location, '/login');
  const page = await b.get('/login');
  assert.match(page.body, /inactivity/);
});
