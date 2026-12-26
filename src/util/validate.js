'use strict';
// Server-side input validation (never trust the browser). Everything is length-limited
// and type-checked; untrusted values only reach SQL through bound parameters.
const str = (v, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

const USERNAME_RE = /^[a-zA-Z0-9_.]{3,30}$/;
const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]{1,64}@[a-zA-Z0-9.-]{1,180}\.[a-zA-Z]{2,24}$/;
const PHONE_RE = /^\+[1-9][0-9]{7,14}$/; // E.164, e.g. +8801712345678

function registration(body) {
  const data = {
    fullName: str(body.fullName, 80),
    username: str(body.username, 30),
    email: str(body.email, 254).toLowerCase(),
    phone: str(body.phone, 20).replace(/[\s-]/g, ''),
    password: typeof body.password === 'string' ? body.password : '',
    confirm: typeof body.confirm === 'string' ? body.confirm : '',
  };
  const errors = {};
  if (data.fullName.length < 2) errors.fullName = 'Enter your full name.';
  else if (/[<>"`{}]/.test(data.fullName)) errors.fullName = 'Name contains characters that are not allowed.';
  if (!USERNAME_RE.test(data.username)) errors.username = '3–30 characters: letters, numbers, dot or underscore.';
  if (!EMAIL_RE.test(data.email)) errors.email = 'Enter a valid email address.';
  if (data.phone && !PHONE_RE.test(data.phone)) errors.phone = 'Use international format, e.g. +8801712345678.';
  if (data.password !== data.confirm) errors.confirm = 'Passwords do not match.';
  if (body.terms !== 'on') errors.terms = 'Please accept the terms.';
  return { data, errors };
}

/** Escape LIKE wildcards so a search for "%" or "_" is literal. Used with ESCAPE '\'. */
const likePattern = (q) => `%${q.replace(/[\\%_]/g, (c) => '\\' + c)}%`;

const code6 = (v) => str(v, 12).replace(/\s/g, '');

module.exports = { str, registration, likePattern, code6, EMAIL_RE };
