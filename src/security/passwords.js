'use strict';
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const config = require('../config');

const scrypt = promisify(crypto.scrypt);
// scrypt: memory-hard key derivation (OWASP-recommended alternative to bcrypt/Argon2)
const PARAMS = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const KEYLEN = 64;

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password.normalize('NFKC'), salt, KEYLEN, PARAMS);
  return `scrypt$${PARAMS.N}$${PARAMS.r}$${PARAMS.p}$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, N, r, p, saltB64, keyB64] = parts;
  const expected = Buffer.from(keyB64, 'base64');
  const key = await scrypt(password.normalize('NFKC'), Buffer.from(saltB64, 'base64'), expected.length, {
    N: +N, r: +r, p: +p, maxmem: PARAMS.maxmem,
  });
  return crypto.timingSafeEqual(key, expected); // constant-time comparison
}

// Used when the username does not exist, so the response time is the same
// and attackers cannot discover valid usernames by timing.
let dummyHash;
async function burnTime(password) {
  dummyHash ??= await hashPassword('aegis-dummy-password');
  await verifyPassword(password, dummyHash);
  return false;
}

const COMMON = new Set(`password password1 password123 passw0rd 123456 12345678 123456789 1234567890 qwerty qwerty123
qwertyuiop abc123 111111 123123 iloveyou admin admin123 welcome welcome1 letmein monkey dragon football baseball
sunshine princess master shadow superman trustno1 starwars whatever freedom 000000 654321 asdfgh asdfghjkl zxcvbnm
p@ssw0rd p@ssword changeme secret login hello hello123 loveyou 1q2w3e4r 1qaz2wsx qazwsx michael charlie
bangladesh dhaka123 password@123 admin@123 welcome@123 pass@123`.split(/\s+/));

/** Returns a list of problems; empty list means the password is acceptable. */
function checkPolicy(password, { username = '', email = '', fullName = '' } = {}) {
  const errors = [];
  const pw = String(password || '');
  const min = config.password.minLength;
  if (pw.length < min) errors.push(`Use at least ${min} characters.`);
  if (pw.length > 128) errors.push('Use at most 128 characters.');
  if (!/[a-z]/.test(pw)) errors.push('Add a lowercase letter.');
  if (!/[A-Z]/.test(pw)) errors.push('Add an uppercase letter.');
  if (!/[0-9]/.test(pw)) errors.push('Add a number.');
  if (!/[^A-Za-z0-9]/.test(pw)) errors.push('Add a symbol (e.g. ! @ # $).');
  if (/(.)\1\1\1/.test(pw)) errors.push('Avoid repeating the same character 4+ times.');

  const lower = pw.toLowerCase();
  const stripped = lower.replace(/[^a-z0-9@]/g, '');
  if (COMMON.has(lower) || COMMON.has(stripped) || COMMON.has(stripped.replace(/\d+$/, ''))) {
    errors.push('This password is too common.');
  }
  const personal = [username, email.split('@')[0], ...String(fullName).split(/\s+/)]
    .map((s) => String(s).toLowerCase())
    .filter((s) => s.length >= 3);
  if (personal.some((s) => lower.includes(s))) errors.push('Do not include your name, username or email.');
  return errors;
}

module.exports = { hashPassword, verifyPassword, burnTime, checkPolicy };
