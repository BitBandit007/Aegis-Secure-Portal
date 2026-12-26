'use strict';
// CSRF protection: synchronizer token (per-session secret in every form) + Origin check.
// SameSite=Strict cookies add a third layer.
const { safeEqual } = require('./tokens');

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

function csrfProtection(req, res, next) {
  // Expose the token to templates (creates an anonymous session only when a page needs it)
  Object.defineProperty(res.locals, 'csrfToken', { get: () => req.session.csrfToken, enumerable: true });
  if (SAFE.has(req.method)) return next();

  const origin = req.get('origin');
  if (origin && origin !== `${req.protocol}://${req.get('host')}`) return reject(req, res, 'cross-origin request');

  const sent = (req.body && req.body._csrf) || req.get('x-csrf-token');
  if (!req.session.idHash || !sent || !safeEqual(sent, req.session.csrfToken)) return reject(req, res, 'bad token');
  next();
}

function reject(req, res, why) {
  require('../services/audit').log(req, 'csrf_blocked', { severity: 'warning', detail: `${req.method} ${req.path} (${why})` });
  res.status(403);
  if (req.accepts(['html', 'json']) === 'json') return res.json({ error: 'CSRF check failed' });
  res.render('errors/error', {
    title: 'Request blocked', code: 403,
    message: 'This form expired or was sent from another site. Go back, refresh the page and try again.',
  });
}

module.exports = { csrfProtection };
