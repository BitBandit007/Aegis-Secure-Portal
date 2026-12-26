'use strict';
// Email + SMS delivery. Every message is written to the outbox table; it is also sent through
// SMTP / Twilio when configured. In development, open /dev/mailbox to read them.
const nodemailer = require('nodemailer');
const db = require('../db');
const config = require('../config');

const quiet = process.env.NODE_ENV === 'test';
const insert = db.prepare('INSERT INTO outbox (channel, recipient, subject, body, created_at) VALUES (?, ?, ?, ?, ?)');
const markSent = db.prepare('UPDATE outbox SET delivered = 1 WHERE id = ?');

const transport = config.mail.smtpHost
  ? nodemailer.createTransport({
      host: config.mail.smtpHost, port: config.mail.smtpPort, secure: config.mail.smtpSecure,
      auth: config.mail.smtpUser ? { user: config.mail.smtpUser, pass: config.mail.smtpPass } : undefined,
    })
  : null;

function sendEmail(to, subject, body) {
  const { lastInsertRowid: id } = insert.run('email', to, subject, body, Date.now());
  if (!config.isProd && !transport && !quiet) console.log(`\n[mail] to=${to} | ${subject}\n${body}\n`);
  if (transport) {
    transport.sendMail({ from: config.mail.from, to, subject, text: body })
      .then(() => markSent.run(id))
      .catch((err) => console.error('[mail] delivery failed:', err.message));
  }
}

function sendSms(phone, body) {
  if (!phone) return;
  const { lastInsertRowid: id } = insert.run('sms', phone, null, body, Date.now());
  const { twilioSid, twilioToken, twilioFrom } = config.sms;
  if (!twilioSid) { if (!config.isProd && !quiet) console.log(`\n[sms] to=${phone}\n${body}\n`); return; }
  fetch(`https://api.twilio.com/2010-04-01/Accounts/${twilioSid}/Messages.json`, {
    method: 'POST',
    headers: { Authorization: 'Basic ' + Buffer.from(`${twilioSid}:${twilioToken}`).toString('base64') },
    body: new URLSearchParams({ To: phone, From: twilioFrom, Body: body }),
  }).then((r) => r.ok && markSent.run(id)).catch((err) => console.error('[sms] delivery failed:', err.message));
}

const footer = `\n\n— ${config.appName} Security\nThis is an automated message. Never share your codes with anyone, including us.`;
const when = () => new Date().toUTCString();

const messages = {
  verifyEmail: (u, code) => sendEmail(u.email, `${code} is your ${config.appName} verification code`,
    `Hi ${u.full_name},\n\nWelcome to ${config.appName}! Your email verification code is:\n\n    ${code}\n\nIt expires in 15 minutes.${footer}`),

  loginCode: (u, code) => sendEmail(u.email, `${code} is your ${config.appName} sign-in code`,
    `Hi ${u.full_name},\n\nSomeone (hopefully you) entered your password correctly. Your two-factor sign-in code is:\n\n    ${code}\n\nIt expires in 10 minutes. If this wasn't you, change your password immediately.${footer}`),

  resetLink: (u, link) => sendEmail(u.email, `Reset your ${config.appName} password`,
    `Hi ${u.full_name},\n\nWe received a request to reset your password. Open this link within 15 minutes:\n\n${link}\n\nIf you didn't ask for this, you can ignore this email — your password stays the same.${footer}`),

  newDevice: (u, info, reportLink) => {
    sendEmail(u.email, `New sign-in to your ${config.appName} account`,
      `Hi ${u.full_name},\n\nYour account was just accessed from a device we haven't seen before:\n\n    Device:   ${info.label}\n    IP:       ${info.ip}\n    Time:     ${when()}\n\nIf this was you, no action is needed.\nIf this WASN'T you, secure your account now (signs out everyone and locks the account):\n${reportLink}${footer}`);
    sendSms(u.phone, `${config.appName}: new sign-in from ${info.label} (IP ${info.ip}). Not you? Reset your password now.`);
  },

  accountLocked: (u, seconds, ip) => {
    sendEmail(u.email, `${config.appName}: account temporarily locked`,
      `Hi ${u.full_name},\n\nWe locked your account for ${Math.ceil(seconds / 60)} minute(s) after ${config.lockout.maxAttempts} failed sign-in attempts.\n\n    Last attempt from IP: ${ip}\n    Time: ${when()}\n\nIf this wasn't you, consider resetting your password.${footer}`);
    sendSms(u.phone, `${config.appName}: account locked after failed sign-in attempts from IP ${ip}.`);
  },

  passwordChanged: (u, ip) => sendEmail(u.email, `${config.appName}: your password was changed`,
    `Hi ${u.full_name},\n\nYour password was changed at ${when()} from IP ${ip}. All other sessions were signed out.\n\nIf you didn't do this, reset your password immediately: ${config.appUrl}/forgot-password${footer}`),

  twoFactorChanged: (u, enabled, ip) => sendEmail(u.email, `${config.appName}: authenticator app ${enabled ? 'enabled' : 'disabled'}`,
    `Hi ${u.full_name},\n\nAuthenticator-app two-factor authentication was ${enabled ? 'ENABLED' : 'DISABLED'} on your account at ${when()} from IP ${ip}.${enabled ? '' : '\nSign-in codes will be sent to this email instead.'}${footer}`),
};

module.exports = { sendEmail, sendSms, messages };
