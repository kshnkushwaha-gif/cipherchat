const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const twilio = require('twilio');
const nodemailer = require('nodemailer');
const { db } = require('./db');

const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';
const AVATAR_COLORS = [
  '#00a884', '#0284c7', '#7c3aed', '#db2777',
  '#ea580c', '#0d9488', '#4f46e5', '#b45309'
];

function normalizePhone(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const cleaned = raw.replace(/[\s\-().]/g, '');
  if (!/^\+[1-9]\d{6,14}$/.test(cleaned)) return null;
  return cleaned;
}

function normalizeEmail(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const cleaned = raw.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleaned)) return null;
  return cleaned;
}

function getTwilioClient() {
  const sid = process.env.TWILIO_ACCOUNT_SID;
  const token = process.env.TWILIO_AUTH_TOKEN;
  if (!sid || !token || sid.startsWith('ACxxxx')) return null;
  return twilio(sid, token);
}

function getSmtpTransporter() {
  const host = process.env.SMTP_HOST;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  if (!host || !user || !pass) return null;
  return nodemailer.createTransport({
    host,
    port: Number(process.env.SMTP_PORT) || 465,
    secure: process.env.SMTP_SECURE !== 'false',
    auth: { user, pass }
  });
}

function hashOtp(target, code) {
  return crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${target}:${code}`)
    .digest('hex');
}

function saveOtpRow(target, code) {
  const expiresAt = Date.now() + 5 * 60 * 1000;
  const codeHash = hashOtp(target, code);
  db.prepare(`
    INSERT INTO otp_codes (phone, code_hash, expires_at, attempts)
    VALUES (?, ?, ?, 0)
    ON CONFLICT(phone) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at, attempts = 0
  `).run(target, codeHash, expiresAt);
}

function verifyStoredOtp(target, code) {
  const row = db.prepare('SELECT * FROM otp_codes WHERE phone = ?').get(target);
  if (!row) {
    throw Object.assign(new Error('No pending verification code found.'), { status: 401 });
  }
  if (Date.now() > row.expires_at) {
    db.prepare('DELETE FROM otp_codes WHERE phone = ?').run(target);
    throw Object.assign(new Error('Verification code expired. Request a new one.'), { status: 401 });
  }
  if (row.attempts >= 5) {
    throw Object.assign(new Error('Too many failed attempts. Request a new code.'), { status: 429 });
  }
  const expectedHash = hashOtp(target, code.trim());
  if (!crypto.timingSafeEqual(Buffer.from(expectedHash), Buffer.from(row.code_hash))) {
    db.prepare('UPDATE otp_codes SET attempts = attempts + 1 WHERE phone = ?').run(target);
    throw Object.assign(new Error('Incorrect verification code.'), { status: 401 });
  }
  db.prepare('DELETE FROM otp_codes WHERE phone = ?').run(target);
}

async function sendOtp(phone) {
  const normalized = normalizePhone(phone);
  if (!normalized) {
    throw Object.assign(new Error('Invalid phone number. Use E.164 format (e.g. +14155552671).'), { status: 400 });
  }

  const client = getTwilioClient();
  const verifySid = process.env.TWILIO_VERIFY_SERVICE_SID;
  const fromPhone = process.env.TWILIO_PHONE_NUMBER;
  const textbeltKey = process.env.TEXTBELT_API_KEY;
  const devBypass = process.env.DEV_OTP_BYPASS === 'true';

  if (client && verifySid && !verifySid.startsWith('VAxxxx')) {
    await client.verify.v2.services(verifySid).verifications.create({
      to: normalized,
      channel: 'sms'
    });
    return { mode: 'twilio_verify', phone: normalized };
  }

  const code = String(crypto.randomInt(100000, 999999));

  if (client && fromPhone) {
    saveOtpRow(normalized, code);
    await client.messages.create({
      body: `Your CipherChat verification code is: ${code}. Valid for 5 minutes.`,
      from: fromPhone,
      to: normalized
    });
    return { mode: 'twilio_sms', phone: normalized };
  }

  // Ultra-cheap / 1-free-per-day SMS via Textbelt (textbelt.com)
  if (textbeltKey) {
    saveOtpRow(normalized, code);
    const tbRes = await fetch('https://textbelt.com/text', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        phone: normalized,
        message: `CipherChat: Your verification code is ${code}. Valid for 5 minutes.`,
        key: textbeltKey
      })
    });
    const tbData = await tbRes.json();
    if (!tbData.success) {
      throw Object.assign(new Error(`Textbelt SMS failed: ${tbData.error || 'Unknown error'}`), { status: 502 });
    }
    return { mode: 'textbelt_sms', phone: normalized, quotaRemaining: tbData.quotaRemaining };
  }

  if (devBypass && process.env.NODE_ENV !== 'production') {
    saveOtpRow(normalized, code);
    console.log(`[DEV_OTP_BYPASS] Phone OTP for ${normalized}: ${code}`);
    return { mode: 'dev_bypass', phone: normalized, devCode: code };
  }

  throw Object.assign(
    new Error('Twilio is not configured. Use Email OTP, Google/Yahoo sign-in, or enable DEV_OTP_BYPASS=true in .env.'),
    { status: 503 }
  );
}

async function sendEmailOtp(email) {
  const normalized = normalizeEmail(email);
  if (!normalized) {
    throw Object.assign(new Error('Invalid email address.'), { status: 400 });
  }

  const code = String(crypto.randomInt(100000, 999999));
  const transporter = getSmtpTransporter();
  const devBypass = process.env.DEV_OTP_BYPASS === 'true';

  if (transporter) {
    saveOtpRow(normalized, code);
    await transporter.sendMail({
      from: process.env.SMTP_FROM || process.env.SMTP_USER,
      to: normalized,
      subject: 'Your CipherChat Verification Code',
      text: `Your CipherChat verification code is: ${code}. It expires in 5 minutes.`,
      html: `<div style="font-family:sans-serif;padding:16px"><h2>🔒 CipherChat Verification</h2><p>Your 6-digit code is:</p><h1 style="letter-spacing:4px;color:#00a884">${code}</h1><p>Valid for 5 minutes.</p></div>`
    });
    return { mode: 'smtp_email', email: normalized };
  }

  if (devBypass && process.env.NODE_ENV !== 'production') {
    saveOtpRow(normalized, code);
    console.log(`[DEV_OTP_BYPASS] Email OTP for ${normalized}: ${code}`);
    return { mode: 'dev_bypass', email: normalized, devCode: code };
  }

  throw Object.assign(
    new Error('Email SMTP is not configured in .env. Set SMTP_HOST/SMTP_USER/SMTP_PASS or DEV_OTP_BYPASS=true.'),
    { status: 503 }
  );
}

function upsertUser({ phone = null, email = null, authProvider = 'phone', displayName, publicKey }) {
  const now = Date.now();
  let user = null;
  if (phone) user = db.prepare('SELECT * FROM users WHERE phone = ?').get(phone);
  if (!user && email) user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);

  const fallbackName = displayName && displayName.trim()
    ? displayName.trim().slice(0, 40)
    : (phone || (email ? email.split('@')[0] : 'CipherUser'));

  if (!user) {
    const id = uuidv4();
    const color = AVATAR_COLORS[crypto.randomInt(0, AVATAR_COLORS.length)];
    db.prepare(`
      INSERT INTO users (id, phone, email, auth_provider, display_name, avatar_color, public_key, last_seen, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, phone, email, authProvider, fallbackName, color, publicKey, now, now);
    user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  } else {
    const name = (displayName && displayName.trim()) ? displayName.trim().slice(0, 40) : user.display_name;
    db.prepare(`
      UPDATE users SET display_name = ?, public_key = ?, last_seen = ?, email = COALESCE(email, ?), phone = COALESCE(phone, ?) WHERE id = ?
    `).run(name, publicKey, now, email, phone, user.id);
    user = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
  }

  const token = jwt.sign({ userId: user.id, phone: user.phone, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
  return { token, user };
}

async function verifyOtpAndLogin({ phone, code, displayName, publicKey }) {
  const normalized = normalizePhone(phone);
  if (!normalized) throw Object.assign(new Error('Invalid phone number.'), { status: 400 });
  if (!code) throw Object.assign(new Error('Verification code is required.'), { status: 400 });
  if (!publicKey) throw Object.assign(new Error('Client E2EE public key is required.'), { status: 400 });

  const client = getTwilioClient();
  const verifySid = process.env.TWILIO_VERIFY_SERVICE_SID;

  if (client && verifySid && !verifySid.startsWith('VAxxxx')) {
    const check = await client.verify.v2.services(verifySid).verificationChecks.create({
      to: normalized,
      code: code.trim()
    });
    if (check.status !== 'approved') {
      throw Object.assign(new Error('Invalid or expired verification code.'), { status: 401 });
    }
  } else {
    verifyStoredOtp(normalized, code);
  }

  return upsertUser({ phone: normalized, authProvider: 'phone', displayName, publicKey });
}

async function verifyEmailOtpAndLogin({ email, code, displayName, publicKey }) {
  const normalized = normalizeEmail(email);
  if (!normalized) throw Object.assign(new Error('Invalid email address.'), { status: 400 });
  if (!code) throw Object.assign(new Error('Verification code is required.'), { status: 400 });
  if (!publicKey) throw Object.assign(new Error('Client E2EE public key is required.'), { status: 400 });

  verifyStoredOtp(normalized, code);
  return upsertUser({ email: normalized, authProvider: 'email', displayName, publicKey });
}

// --- Google & Yahoo OAuth2 ---
function getOAuthConfig(provider) {
  const baseUrl = process.env.BASE_URL || `http://localhost:${process.env.PORT || 3000}`;
  if (provider === 'google') {
    if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) return null;
    return {
      authUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
      tokenUrl: 'https://oauth2.googleapis.com/token',
      userUrl: 'https://www.googleapis.com/oauth2/v3/userinfo',
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      redirectUri: `${baseUrl}/api/auth/oauth/google/callback`,
      scope: 'openid email profile'
    };
  }
  if (provider === 'yahoo') {
    if (!process.env.YAHOO_CLIENT_ID || !process.env.YAHOO_CLIENT_SECRET) return null;
    return {
      authUrl: 'https://api.login.yahoo.com/oauth2/request_auth',
      tokenUrl: 'https://api.login.yahoo.com/oauth2/get_token',
      userUrl: 'https://api.login.yahoo.com/openid/v1/userinfo',
      clientId: process.env.YAHOO_CLIENT_ID,
      clientSecret: process.env.YAHOO_CLIENT_SECRET,
      redirectUri: `${baseUrl}/api/auth/oauth/yahoo/callback`,
      scope: 'openid email profile'
    };
  }
  return null;
}

function verifyToken(token) {
  return jwt.verify(token, JWT_SECRET);
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : req.query.token;
  if (!token) return res.status(401).json({ error: 'Authentication required' });
  try {
    const payload = verifyToken(token);
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.userId);
    if (!user) return res.status(401).json({ error: 'User not found' });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasswordHash(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hex] = stored.split(':');
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function registerWithPassword({ identifier, password, displayName, publicKey }) {
  const raw = String(identifier || '').trim();
  const email = normalizeEmail(raw);
  const phone = normalizePhone(raw);
  if (!email && !phone) {
    throw Object.assign(new Error('Enter a valid email address or E.164 phone number (+14155552671).'), { status: 400 });
  }
  if (!password || String(password).length < 6) {
    throw Object.assign(new Error('Password must be at least 6 characters.'), { status: 400 });
  }
  if (!publicKey) {
    throw Object.assign(new Error('Client E2EE public key is required.'), { status: 400 });
  }

  const existing = email
    ? db.prepare('SELECT id FROM users WHERE email = ?').get(email)
    : db.prepare('SELECT id FROM users WHERE phone = ?').get(phone);
  if (existing) {
    throw Object.assign(new Error('An account with this email or phone already exists. Please sign in instead.'), { status: 409 });
  }

  const passHash = hashPassword(String(password));
  const res = upsertUser({ phone, email, authProvider: 'password', displayName, publicKey });
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(passHash, res.user.id);
  return res;
}

function loginWithPassword({ identifier, password, publicKey }) {
  const raw = String(identifier || '').trim();
  const email = normalizeEmail(raw);
  const phone = normalizePhone(raw);
  if (!email && !phone) {
    throw Object.assign(new Error('Enter a valid email address or E.164 phone number.'), { status: 400 });
  }
  const user = email
    ? db.prepare('SELECT * FROM users WHERE email = ?').get(email)
    : db.prepare('SELECT * FROM users WHERE phone = ?').get(phone);

  if (!user) {
    throw Object.assign(new Error('Account not found. Please switch to "Create Account" to register.'), { status: 404 });
  }
  if (!user.password_hash || !verifyPasswordHash(String(password || ''), user.password_hash)) {
    throw Object.assign(new Error('Incorrect password.'), { status: 401 });
  }
  return upsertUser({
    phone: user.phone,
    email: user.email,
    authProvider: 'password',
    displayName: user.display_name,
    publicKey: publicKey || user.public_key
  });
}

module.exports = {
  normalizePhone,
  normalizeEmail,
  sendOtp,
  sendEmailOtp,
  verifyOtpAndLogin,
  verifyEmailOtpAndLogin,
  registerWithPassword,
  loginWithPassword,
  upsertUser,
  getOAuthConfig,
  verifyToken,
  requireAuth
};
