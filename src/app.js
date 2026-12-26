'use strict';
const path = require('node:path');
const express = require('express');
const config = require('./config');
const securityHeaders = require('./security/headers');
const { sessionMiddleware, IDLE_MS } = require('./security/session');
const { csrfProtection } = require('./security/csrf');
const { loadUser } = require('./security/auth');
const audit = require('./services/audit');
const icon = require('./icons');

const app = express();
app.disable('x-powered-by');
if (config.trustProxy) app.set('trust proxy', 1);

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));

// Template helpers. <%= %> auto-escapes HTML, which is our main XSS defence on output.
Object.assign(app.locals, {
  appName: config.appName,
  icon,
  devMailbox: config.devMailbox,
  user: null,
  flash: [],
  path: '',
  csrfToken: '',
  idleSeconds: IDLE_MS / 1000,
  labelFor: (event) => audit.LABELS[event] || event,
  fmtDate: (ms) => (ms ? new Date(ms).toLocaleString('en-GB', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—'),
  ago: (ms) => {
    if (!ms) return 'never';
    const s = Math.round((Date.now() - ms) / 1000);
    if (s < 60) return 'just now';
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
    return `${Math.floor(s / 86400)} d ago`;
  },
  qs: (base, params) => {
    const u = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v) u.set(k, v);
    const s = u.toString();
    return s ? `${base}?${s}` : base;
  },
});

// Show IPv4 clients as 1.2.3.4 instead of ::ffff:1.2.3.4
app.use((req, res, next) => {
  const ip = String(req.ip || req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  Object.defineProperty(req, 'ip', { value: ip, configurable: true });
  next();
});
app.use(securityHeaders);
app.use('/static', express.static(path.join(__dirname, '..', 'public'), { maxAge: config.isProd ? '7d' : 0, index: false }));
app.use(express.urlencoded({ extended: false, limit: '20kb', parameterLimit: 50 }));
app.use(express.json({ limit: '5kb' }));
app.use(sessionMiddleware);
app.use(csrfProtection);
app.use(loadUser);
app.use((req, res, next) => {
  res.locals.path = req.path;
  // Flash messages are consumed lazily, only when a page is actually rendered.
  let flash;
  Object.defineProperty(res.locals, 'flash', { enumerable: true, get: () => (flash ??= req.session.takeFlash()) });
  next();
});

app.use(require('./routes/public'));
app.use(require('./routes/auth'));
app.use(require('./routes/account'));
app.use(require('./routes/dashboard'));

app.use((req, res) => res.status(404).render('errors/error', { title: 'Not found', code: 404, message: 'That page does not exist.' }));

// Generic error page: never leak stack traces or SQL errors to the browser.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error(err);
  res.status(status);
  try {
    res.render('errors/error', { title: 'Something went wrong', code: status, message: status === 413 ? 'The request was too large.' : 'An unexpected error occurred. Please try again.' });
  } catch {
    res.type('text').send('Something went wrong.');
  }
});

module.exports = app;
