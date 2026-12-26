'use strict';
const path = require('node:path');
const fs = require('node:fs');

// Load .env (Node 22+ has a built-in loader, no dotenv needed)
const envFile = path.join(__dirname, '..', '.env');
if (fs.existsSync(envFile) && !process.env.AEGIS_SKIP_ENV_FILE) process.loadEnvFile(envFile);

const env = process.env;
const int = (v, d) => (Number.isFinite(parseInt(v, 10)) ? parseInt(v, 10) : d);
const port = int(env.PORT, 3000);
const isProd = env.NODE_ENV === 'production';

module.exports = {
  appName: 'Aegis',
  port,
  isProd,
  appUrl: (env.APP_URL || `http://localhost:${port}`).replace(/\/$/, ''),
  trustProxy: env.TRUST_PROXY === 'true',
  dbFile: env.DB_FILE || path.join(__dirname, '..', 'data', 'aegis.db'),

  session: {
    idleMinutes: int(env.SESSION_IDLE_MINUTES, 15), // auto sign-out after inactivity
    absoluteHours: int(env.SESSION_ABSOLUTE_HOURS, 8), // hard cap on session lifetime
  },

  lockout: {
    maxAttempts: int(env.LOCKOUT_MAX_ATTEMPTS, 3), // failed attempts before timeout
    baseSeconds: int(env.LOCKOUT_BASE_SECONDS, 60), // first timeout; doubles each time
    maxSeconds: int(env.LOCKOUT_MAX_SECONDS, 30 * 60),
  },

  // Per-IP limits on sign-in/registration POSTs and on email-sending endpoints (per 15 minutes)
  rateLimit: { auth: int(env.RATE_LIMIT_AUTH, 30), mail: int(env.RATE_LIMIT_MAIL, 5) },

  password: { minLength: int(env.PASSWORD_MIN_LENGTH, 12) },

  mail: {
    from: env.MAIL_FROM || 'Aegis Security <no-reply@aegis.local>',
    smtpHost: env.SMTP_HOST || '',
    smtpPort: int(env.SMTP_PORT, 587),
    smtpSecure: env.SMTP_SECURE === 'true',
    smtpUser: env.SMTP_USER || '',
    smtpPass: env.SMTP_PASS || '',
  },

  sms: {
    twilioSid: env.TWILIO_ACCOUNT_SID || '',
    twilioToken: env.TWILIO_AUTH_TOKEN || '',
    twilioFrom: env.TWILIO_FROM || '',
  },

  // Dev mailbox shows every email/SMS the app "sent". Never enabled in production.
  devMailbox: !isProd && env.DEV_MAILBOX !== 'false',
};
