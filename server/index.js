require('dotenv').config();
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');
const express = require('express');
const cors = require('cors');
const multer = require('multer');
const { v4: uuidv4 } = require('uuid');
const QRCode = require('qrcode');

const { db, uploadsDir } = require('./db');
const {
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
  requireAuth
} = require('./auth');
const { generateBase32Secret, verifyTotp, buildOtpAuthUri } = require('./totp');
const { getPublicVapidKey, savePushSubscription } = require('./push');
const { ensureCipherBotSeeded, addBotToUserContacts, BOT_ID } = require('./bot');
const { createRateLimiter } = require('./rateLimit');
const { setupWebSocket } = require('./ws');

ensureCipherBotSeeded().catch(console.error);

const app = express();
const server = http.createServer(app);
const { isUserOnline } = setupWebSocket(server);

app.use(cors());
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));

const authLimiter = createRateLimiter({ windowMs: 60_000, max: 60, message: 'Too many authentication attempts. Please wait a minute.' });
app.use('/api/auth', authLimiter);

// Multer storage for encrypted binary blobs (max 50 MB)
const upload = multer({
  dest: uploadsDir,
  limits: { fileSize: 50 * 1024 * 1024 }
});

// --- Health & Config ---
app.get('/api/health', (req, res) => {
  const twilioConfigured = Boolean(
    process.env.TWILIO_ACCOUNT_SID &&
    !process.env.TWILIO_ACCOUNT_SID.startsWith('ACxxxx') &&
    process.env.TWILIO_AUTH_TOKEN &&
    ((process.env.TWILIO_VERIFY_SERVICE_SID && !process.env.TWILIO_VERIFY_SERVICE_SID.startsWith('VAxxxx')) || process.env.TWILIO_PHONE_NUMBER)
  );
  const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);
  res.json({
    ok: true,
    twilioConfigured,
    textbeltConfigured: Boolean(process.env.TEXTBELT_API_KEY),
    smtpConfigured,
    googleOAuth: Boolean(getOAuthConfig('google')),
    yahooOAuth: Boolean(getOAuthConfig('yahoo')),
    turnConfigured: Boolean(process.env.TURN_URL),
    devBypass: process.env.DEV_OTP_BYPASS === 'true'
  });
});

// --- WebRTC ICE / TURN Servers ---
app.get('/api/ice-servers', requireAuth, (req, res) => {
  const iceServers = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun2.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' }
  ];
  if (process.env.TURN_URL) {
    const turnUrls = process.env.TURN_URL.split(',').map(u => u.trim()).filter(Boolean);
    for (const url of turnUrls) {
      iceServers.push({
        urls: url,
        username: process.env.TURN_USERNAME || '',
        credential: process.env.TURN_CREDENTIAL || ''
      });
    }
  }
  res.json({ iceServers });
});

// --- Web Push Subscriptions ---
app.get('/api/push/vapid-key', (req, res) => {
  res.json({ publicKey: getPublicVapidKey() });
});

app.post('/api/push/subscribe', requireAuth, (req, res) => {
  try {
    savePushSubscription(req.user.id, req.body.subscription);
    res.json({ ok: true });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// --- Free TOTP Authenticator App ---
app.post('/api/auth/totp/setup', requireAuth, async (req, res) => {
  const secret = generateBase32Secret();
  const label = req.user.email || req.user.phone || req.user.display_name;
  const otpauthUri = buildOtpAuthUri(label, secret, 'CipherChat');
  const qrDataUrl = await QRCode.toDataURL(otpauthUri);
  res.json({ secret, otpauthUri, qrDataUrl });
});

app.post('/api/auth/totp/enable', requireAuth, (req, res) => {
  const { secret, code } = req.body;
  if (!verifyTotp(secret, code)) {
    return res.status(400).json({ error: 'Invalid 6-digit authenticator code.' });
  }
  db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(secret, req.user.id);
  res.json({ ok: true });
});

app.post('/api/auth/totp/login', (req, res) => {
  const raw = (req.body.identifier || '').trim();
  const code = (req.body.code || '').trim();
  const publicKey = req.body.publicKey;
  if (!raw || !code || !publicKey) {
    return res.status(400).json({ error: 'Phone/Email, 6-digit code, and public key are required.' });
  }
  const email = normalizeEmail(raw);
  const phone = normalizePhone(raw);
  const user = email
    ? db.prepare('SELECT * FROM users WHERE email = ?').get(email)
    : (phone ? db.prepare('SELECT * FROM users WHERE phone = ?').get(phone) : null);

  if (!user || !user.totp_secret) {
    return res.status(404).json({ error: 'Authenticator App is not enabled for this account.' });
  }
  if (!verifyTotp(user.totp_secret, code)) {
    return res.status(401).json({ error: 'Invalid or expired Authenticator code.' });
  }
  const result = upsertUser({
    phone: user.phone,
    email: user.email,
    authProvider: 'totp',
    displayName: user.display_name,
    publicKey
  });
  res.json(result);
});

// --- Auth Routes ---
app.post('/api/auth/send-otp', async (req, res) => {
  try {
    const result = await sendOtp(req.body.phone);
    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

app.post('/api/auth/verify-otp', async (req, res) => {
  try {
    const { phone, code, displayName, publicKey } = req.body;
    const result = await verifyOtpAndLogin({ phone, code, displayName, publicKey });
    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

app.post('/api/auth/send-email-otp', async (req, res) => {
  try {
    const result = await sendEmailOtp(req.body.email);
    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

app.post('/api/auth/verify-email-otp', async (req, res) => {
  try {
    const { email, code, displayName, publicKey } = req.body;
    const result = await verifyEmailOtpAndLogin({ email, code, displayName, publicKey });
    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

app.post('/api/auth/password/register', (req, res) => {
  try {
    const result = registerWithPassword(req.body);
    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

app.post('/api/auth/password/login', (req, res) => {
  try {
    const result = loginWithPassword(req.body);
    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

app.get('/api/auth/oauth/:provider', (req, res) => {
  const cfg = getOAuthConfig(req.params.provider);
  if (!cfg) {
    return res.status(503).send(`${req.params.provider} OAuth2 is not configured in .env.`);
  }
  const params = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    response_type: 'code',
    scope: cfg.scope,
    access_type: 'online'
  });
  res.redirect(`${cfg.authUrl}?${params.toString()}`);
});

app.get('/api/auth/oauth/:provider/callback', async (req, res) => {
  const provider = req.params.provider;
  const cfg = getOAuthConfig(provider);
  if (!cfg || !req.query.code) {
    return res.redirect('/?oauthError=Missing+configuration+or+code');
  }
  try {
    const tokenRes = await fetch(cfg.tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: req.query.code,
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        redirect_uri: cfg.redirectUri,
        grant_type: 'authorization_code'
      })
    });
    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) throw new Error('Token exchange failed');

    const userRes = await fetch(cfg.userUrl, {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    const profile = await userRes.json();
    if (!profile.email) throw new Error('Email not returned by provider');

    const { token } = upsertUser({
      email: normalizeEmail(profile.email),
      authProvider: provider,
      displayName: profile.name || profile.email.split('@')[0],
      publicKey: 'PENDING_CLIENT_KEY'
    });
    res.redirect(`/?oauthToken=${encodeURIComponent(token)}`);
  } catch (err) {
    res.redirect(`/?oauthError=${encodeURIComponent(err.message)}`);
  }
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  addBotToUserContacts(req.user.id);
  res.json({ user: req.user });
});

app.put('/api/auth/profile', requireAuth, (req, res) => {
  const { displayName, about, publicKey } = req.body;
  const name = displayName ? String(displayName).trim().slice(0, 40) : req.user.display_name;
  const aboutText = about !== undefined ? String(about).trim().slice(0, 140) : req.user.about;
  const pubKey = publicKey || req.user.public_key;

  db.prepare(`
    UPDATE users SET display_name = ?, about = ?, public_key = ? WHERE id = ?
  `).run(name, aboutText, pubKey, req.user.id);

  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  res.json({ user: updated });
});

// --- Contacts / Phonebook & Cloud Import ---
function findUserByPhoneOrEmail(raw) {
  const s = String(raw || '').trim();
  const email = normalizeEmail(s);
  const phone = normalizePhone(s);
  if (email) return db.prepare('SELECT id, phone, email, display_name, avatar_color, about, public_key, last_seen FROM users WHERE email = ?').get(email);
  if (phone) return db.prepare('SELECT id, phone, email, display_name, avatar_color, about, public_key, last_seen FROM users WHERE phone = ?').get(phone);
  return null;
}

app.get('/api/contacts', requireAuth, (req, res) => {
  addBotToUserContacts(req.user.id);
  const rows = db.prepare(`
    SELECT c.id AS contact_entry_id, c.nickname, c.source, c.created_at AS saved_at,
           u.id, u.phone, u.email, u.display_name, u.avatar_color, u.about, u.public_key, u.last_seen
    FROM contacts c
    JOIN users u ON u.id = c.contact_user_id
    WHERE c.owner_id = ?
    ORDER BY c.nickname ASC
  `).all(req.user.id);

  res.json({
    contacts: rows.map(r => ({ ...r, online: r.id === BOT_ID ? true : isUserOnline(r.id) }))
  });
});

app.post('/api/contacts', requireAuth, (req, res) => {
  const { query, nickname, source } = req.body;
  const target = findUserByPhoneOrEmail(query);
  if (!target) {
    return res.status(404).json({ error: 'No registered CipherChat user found with that phone number or email.' });
  }
  if (target.id === req.user.id) {
    return res.status(400).json({ error: 'You cannot add yourself as a contact.' });
  }
  const nick = (nickname && nickname.trim()) ? nickname.trim().slice(0, 40) : target.display_name;
  db.prepare(`
    INSERT INTO contacts (id, owner_id, contact_user_id, nickname, source, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(owner_id, contact_user_id) DO UPDATE SET nickname = excluded.nickname, source = excluded.source
  `).run(uuidv4(), req.user.id, target.id, nick, source || 'manual', Date.now());

  res.json({ contact: { ...target, nickname: nick, source: source || 'manual', online: isUserOnline(target.id) } });
});

app.post('/api/contacts/import', requireAuth, (req, res) => {
  const items = Array.isArray(req.body.contacts) ? req.body.contacts : [];
  let added = 0;
  let skipped = 0;
  const matched = [];

  for (const item of items.slice(0, 500)) {
    const target = findUserByPhoneOrEmail(item.phone) || findUserByPhoneOrEmail(item.email);
    if (!target || target.id === req.user.id) {
      skipped++;
      continue;
    }
    const nick = (item.name && String(item.name).trim()) ? String(item.name).trim().slice(0, 40) : target.display_name;
    db.prepare(`
      INSERT INTO contacts (id, owner_id, contact_user_id, nickname, source, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(owner_id, contact_user_id) DO UPDATE SET nickname = excluded.nickname, source = excluded.source
    `).run(uuidv4(), req.user.id, target.id, nick, item.source || 'phonebook', Date.now());
    added++;
    matched.push({ ...target, nickname: nick });
  }

  res.json({ added, skipped, matched });
});

app.delete('/api/contacts/:contactUserId', requireAuth, (req, res) => {
  const info = db.prepare('DELETE FROM contacts WHERE owner_id = ? AND contact_user_id = ?')
    .run(req.user.id, req.params.contactUserId);
  res.json({ deleted: info.changes > 0 });
});

// --- User Lookup (Phone OR Email) ---
app.get('/api/users/lookup', requireAuth, (req, res) => {
  const raw = (req.query.query || req.query.phone || '').trim();
  const email = normalizeEmail(raw);
  const phone = normalizePhone(raw);

  if (!email && !phone) {
    return res.status(400).json({ error: 'Enter a valid E.164 phone number (e.g. +14155552671) or email address.' });
  }

  const user = email
    ? db.prepare('SELECT id, phone, email, display_name, avatar_color, about, public_key, last_seen FROM users WHERE email = ?').get(email)
    : db.prepare('SELECT id, phone, email, display_name, avatar_color, about, public_key, last_seen FROM users WHERE phone = ?').get(phone);

  if (!user) {
    return res.status(404).json({ error: 'No registered CipherChat user found with that phone number or email.' });
  }
  res.json({
    user: { ...user, online: isUserOnline(user.id) }
  });
});

// --- Encrypted Group Chats ---
app.post('/api/groups', requireAuth, (req, res) => {
  const { name, memberIds } = req.body;
  if (!name || !String(name).trim()) {
    return res.status(400).json({ error: 'Group name is required.' });
  }
  const id = uuidv4();
  const groupKeyB64 = require('node:crypto').randomBytes(32).toString('base64');
  const now = Date.now();
  const cleanName = String(name).trim().slice(0, 50);

  db.prepare(`
    INSERT INTO groups (id, name, avatar_color, creator_id, group_key_b64, created_at)
    VALUES (?, ?, '#0284c7', ?, ?, ?)
  `).run(id, cleanName, req.user.id, groupKeyB64, now);

  const uniqueMembers = new Set([req.user.id, ...(Array.isArray(memberIds) ? memberIds : [])]);
  for (const uid of uniqueMembers) {
    db.prepare('INSERT OR IGNORE INTO group_members (group_id, user_id, joined_at) VALUES (?, ?, ?)').run(id, uid, now);
  }

  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(id);
  res.json({ group });
});

app.get('/api/groups', requireAuth, (req, res) => {
  const groups = db.prepare(`
    SELECT g.*, (SELECT COUNT(*) FROM group_members gm2 WHERE gm2.group_id = g.id) AS member_count
    FROM groups g
    JOIN group_members gm ON gm.group_id = g.id
    WHERE gm.user_id = ?
    ORDER BY g.created_at DESC
  `).all(req.user.id);
  res.json({ groups });
});

app.get('/api/groups/:groupId', requireAuth, (req, res) => {
  const member = db.prepare('SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?').get(req.params.groupId, req.user.id);
  if (!member) return res.status(403).json({ error: 'Not a member of this group.' });

  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(req.params.groupId);
  const members = db.prepare(`
    SELECT u.id, u.display_name, u.phone, u.email, u.avatar_color, gm.joined_at
    FROM group_members gm
    JOIN users u ON u.id = gm.user_id
    WHERE gm.group_id = ?
    ORDER BY gm.joined_at ASC
  `).all(req.params.groupId);

  res.json({ group, members: members.map(m => ({ ...m, online: isUserOnline(m.id) })) });
});

app.post('/api/groups/:groupId/members', requireAuth, (req, res) => {
  const member = db.prepare('SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?').get(req.params.groupId, req.user.id);
  if (!member) return res.status(403).json({ error: 'Not a member of this group.' });

  const ids = Array.isArray(req.body.memberIds) ? req.body.memberIds : [];
  const now = Date.now();
  let added = 0;
  for (const uid of ids) {
    const info = db.prepare('INSERT OR IGNORE INTO group_members (group_id, user_id, joined_at) VALUES (?, ?, ?)').run(req.params.groupId, uid, now);
    added += info.changes;
  }
  res.json({ added });
});

app.delete('/api/groups/:groupId/members/:userId', requireAuth, (req, res) => {
  const group = db.prepare('SELECT creator_id FROM groups WHERE id = ?').get(req.params.groupId);
  if (!group) return res.status(404).json({ error: 'Group not found.' });
  if (req.params.userId !== req.user.id && group.creator_id !== req.user.id) {
    return res.status(403).json({ error: 'Only the group creator can remove other members.' });
  }
  const info = db.prepare('DELETE FROM group_members WHERE group_id = ? AND user_id = ?').run(req.params.groupId, req.params.userId);
  res.json({ removed: info.changes > 0 });
});

app.get('/api/groups/:groupId/messages', requireAuth, (req, res) => {
  const member = db.prepare('SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?').get(req.params.groupId, req.user.id);
  if (!member) return res.status(403).json({ error: 'Not a member of this group.' });

  const messages = db.prepare(`
    SELECT gm.*, u.display_name AS sender_name, u.avatar_color AS sender_color
    FROM group_messages gm
    JOIN users u ON u.id = gm.sender_id
    WHERE gm.group_id = ?
    ORDER BY gm.created_at ASC
    LIMIT 200
  `).all(req.params.groupId);

  res.json({ messages });
});

// --- 24h Status / Stories ---
app.get('/api/statuses', requireAuth, (req, res) => {
  const now = Date.now();
  db.prepare('DELETE FROM statuses WHERE expires_at <= ?').run(now);
  const rows = db.prepare(`
    SELECT s.*, u.display_name, u.avatar_color
    FROM statuses s
    JOIN users u ON u.id = s.user_id
    ORDER BY s.created_at DESC
    LIMIT 50
  `).all();
  res.json({ statuses: rows });
});

app.post('/api/statuses', requireAuth, (req, res) => {
  const content = (req.body.content || '').trim().slice(0, 280);
  if (!content) return res.status(400).json({ error: 'Status text is required.' });
  const bgColor = req.body.bgColor || '#005c4b';
  const now = Date.now();
  const expiresAt = now + 24 * 60 * 60 * 1000;
  const id = uuidv4();
  db.prepare(`
    INSERT INTO statuses (id, user_id, content, bg_color, expires_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, req.user.id, content, bgColor, expiresAt, now);
  res.json({ status: { id, user_id: req.user.id, content, bg_color: bgColor, expires_at: expiresAt, created_at: now } });
});

// --- Call History ---
app.get('/api/calls', requireAuth, (req, res) => {
  const calls = db.prepare(`
    SELECT cl.*,
           u1.display_name AS caller_name, u2.display_name AS callee_name
    FROM call_logs cl
    LEFT JOIN users u1 ON u1.id = cl.caller_id
    LEFT JOIN users u2 ON u2.id = cl.callee_id
    WHERE cl.caller_id = ? OR cl.callee_id = ?
    ORDER BY cl.created_at DESC
    LIMIT 50
  `).all(req.user.id, req.user.id);
  res.json({ calls });
});

// --- Block / Unblock Users ---
app.get('/api/users/blocked', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT u.id, u.display_name, u.phone, u.email, b.created_at AS blocked_at
    FROM blocked_users b
    JOIN users u ON u.id = b.blocked_id
    WHERE b.blocker_id = ?
  `).all(req.user.id);
  res.json({ blocked: rows });
});

app.post('/api/users/block/:peerId', requireAuth, (req, res) => {
  if (req.params.peerId === req.user.id) return res.status(400).json({ error: 'Cannot block yourself.' });
  db.prepare(`
    INSERT OR IGNORE INTO blocked_users (blocker_id, blocked_id, created_at)
    VALUES (?, ?, ?)
  `).run(req.user.id, req.params.peerId, Date.now());
  res.json({ blocked: true });
});

app.delete('/api/users/block/:peerId', requireAuth, (req, res) => {
  db.prepare('DELETE FROM blocked_users WHERE blocker_id = ? AND blocked_id = ?')
    .run(req.user.id, req.params.peerId);
  res.json({ blocked: false });
});

// --- Zero-Trace Wipe ---
app.delete('/api/messages/wipe/:peerId', requireAuth, (req, res) => {
  const me = req.user.id;
  const peerId = req.params.peerId;
  const files = db.prepare(`
    SELECT DISTINCT file_id FROM messages
    WHERE ((sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)) AND file_id IS NOT NULL
  `).all(me, peerId, peerId, me);

  for (const f of files) {
    const row = db.prepare('SELECT storage_path FROM encrypted_files WHERE id = ?').get(f.file_id);
    if (row && fs.existsSync(row.storage_path)) {
      fs.unlinkSync(row.storage_path);
    }
    db.prepare('DELETE FROM encrypted_files WHERE id = ?').run(f.file_id);
  }

  const info = db.prepare(`
    DELETE FROM messages WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
  `).run(me, peerId, peerId, me);

  res.json({ wipedMessages: info.changes, wipedFiles: files.length });
});

// --- Conversations & Messages ---
app.get('/api/conversations', requireAuth, (req, res) => {
  const me = req.user.id;
  const rows = db.prepare(`
    SELECT
      u.id, u.phone, u.display_name, u.avatar_color, u.about, u.public_key, u.last_seen,
      m.id AS last_msg_id, m.sender_id AS last_msg_sender, m.msg_type AS last_msg_type,
      m.ciphertext AS last_msg_ciphertext, m.iv AS last_msg_iv, m.status AS last_msg_status,
      m.created_at AS last_msg_at,
      (
        SELECT COUNT(*) FROM messages u_m
        WHERE u_m.sender_id = u.id AND u_m.recipient_id = ? AND u_m.status != 'read'
      ) AS unread_count
    FROM users u
    JOIN (
      SELECT
        CASE WHEN sender_id = ? THEN recipient_id ELSE sender_id END AS peer_id,
        MAX(created_at) AS max_at
      FROM messages
      WHERE sender_id = ? OR recipient_id = ?
      GROUP BY peer_id
    ) latest ON latest.peer_id = u.id
    JOIN messages m ON (
      ((m.sender_id = ? AND m.recipient_id = u.id) OR (m.sender_id = u.id AND m.recipient_id = ?))
      AND m.created_at = latest.max_at
    )
    ORDER BY latest.max_at DESC
  `).all(me, me, me, me, me, me);

  const conversations = rows.map(r => ({
    peer: {
      id: r.id,
      phone: r.phone,
      display_name: r.display_name,
      avatar_color: r.avatar_color,
      about: r.about,
      public_key: r.public_key,
      last_seen: r.last_seen,
      online: isUserOnline(r.id)
    },
    lastMessage: {
      id: r.last_msg_id,
      sender_id: r.last_msg_sender,
      msg_type: r.last_msg_type,
      ciphertext: r.last_msg_ciphertext,
      iv: r.last_msg_iv,
      status: r.last_msg_status,
      created_at: r.last_msg_at
    },
    unreadCount: r.unread_count
  }));

  res.json({ conversations });
});

app.get('/api/messages/:peerId', requireAuth, (req, res) => {
  const me = req.user.id;
  const peerId = req.params.peerId;
  const limit = Math.min(Number(req.query.limit) || 100, 300);
  const now = Date.now();

  // Prune expired disappearing messages
  db.prepare('DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?').run(now);

  const rows = db.prepare(`
    SELECT * FROM messages
    WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
    ORDER BY created_at ASC
    LIMIT ?
  `).all(me, peerId, peerId, me, limit);

  const messages = rows.map(r => ({
    ...r,
    reactions: JSON.parse(r.reactions || '{}')
  }));

  res.json({ messages });
});

// --- Encrypted File Relay ---
app.post('/api/files', requireAuth, upload.single('file'), (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'Encrypted file blob is required.' });
    }
    const { encryptedMeta, metaIv, fileIv } = req.body;
    if (!encryptedMeta || !metaIv || !fileIv) {
      fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: 'Missing encryption metadata (encryptedMeta, metaIv, fileIv).' });
    }

    const id = uuidv4();
    db.prepare(`
      INSERT INTO encrypted_files (id, uploader_id, storage_path, encrypted_meta, meta_iv, file_iv, size_bytes, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, req.user.id, req.file.path, encryptedMeta, metaIv, fileIv, req.file.size, Date.now());

    res.json({ fileId: id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/files/:fileId', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM encrypted_files WHERE id = ?').get(req.params.fileId);
  if (!row || !fs.existsSync(row.storage_path)) {
    return res.status(404).json({ error: 'Encrypted file not found.' });
  }
  const encryptedBytes = fs.readFileSync(row.storage_path);
  res.json({
    id: row.id,
    encryptedMeta: row.encrypted_meta,
    metaIv: row.meta_iv,
    fileIv: row.file_iv,
    encryptedData: encryptedBytes.toString('base64')
  });
});

// SPA fallback
app.get('/{*splat}', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

const PORT = Number(process.env.PORT) || 3000;
server.listen(PORT, () => {
  console.log(`CipherChat E2EE server running at http://localhost:${PORT}`);
});
