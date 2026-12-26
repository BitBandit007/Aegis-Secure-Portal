'use strict';
// Per-IP rate limiting (fixed window, in memory). Complements the per-account lockout.
function rateLimit({ windowMs, max, name }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
  }, windowMs).unref();

  return (req, res, next) => {
    if (req.method !== 'POST') return next();
    const key = `${name}:${req.ip}`;
    const now = Date.now();
    let entry = hits.get(key);
    if (!entry || entry.reset < now) entry = { count: 0, reset: now + windowMs };
    entry.count++;
    hits.set(key, entry);
    if (entry.count > max) {
      const wait = Math.ceil((entry.reset - now) / 1000);
      res.set('Retry-After', String(wait));
      require('../services/audit').log(req, 'rate_limited', { severity: 'warning', detail: `${name} from ${req.ip}` });
      return res.status(429).render('errors/error', {
        title: 'Too many requests', code: 429,
        message: `Too many attempts from your network. Wait ${wait} seconds and try again.`,
      });
    }
    next();
  };
}
module.exports = { rateLimit };
