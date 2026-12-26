'use strict';
const db = require('../db');
const audit = require('../services/audit');

const getUser = db.prepare('SELECT * FROM users WHERE id = ?');

function loadUser(req, res, next) {
  req.user = null;
  if (req.session.userId) {
    const u = getUser.get(req.session.userId);
    if (u && u.status === 'active') req.user = u;
    else req.session.destroy();
  }
  if (req.sessionTimedOut) {
    audit.log(req, 'session_timeout');
    req.session.flash('info', 'You were signed out after a period of inactivity.');
  }
  res.locals.user = req.user;
  next();
}

function requireAuth(req, res, next) {
  if (req.user) return next();
  if (!req.sessionTimedOut) req.session.flash('info', 'Please sign in to continue.');
  res.redirect('/login');
}

function requireAdmin(req, res, next) {
  if (req.user?.role === 'admin') return next();
  res.status(403).render('errors/error', { title: 'Forbidden', code: 403, message: 'This area is for administrators only.' });
}

function guestOnly(req, res, next) {
  if (req.user) return res.redirect('/dashboard');
  next();
}

module.exports = { loadUser, requireAuth, requireAdmin, guestOnly };
