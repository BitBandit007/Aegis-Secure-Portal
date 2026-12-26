'use strict';
const express = require('express');
const db = require('../db');
const config = require('../config');

const router = express.Router();

router.get('/', (req, res) => res.render('landing', { title: 'Secure access, done right' }));

// Development-only inbox for every email/SMS the app sends (so the demo works without SMTP).
if (config.devMailbox) {
  router.get('/dev/mailbox', (req, res) => {
    const messages = db.prepare('SELECT * FROM outbox ORDER BY id DESC LIMIT 40').all();
    res.render('dev-mailbox', { title: 'Dev mailbox', messages });
  });
}

module.exports = router;
