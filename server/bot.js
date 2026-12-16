const fs = require('node:fs');
const path = require('node:path');
const { webcrypto } = require('node:crypto');
const { v4: uuidv4 } = require('uuid');
const { db } = require('./db');

const BOT_ID = 'cipherbot-system';
const BOT_EMAIL = 'bot@cipherchat.local';
const dataDir = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
const botKeysPath = path.join(dataDir, 'bot_keys.json');

let botKeysCache = null;

function bufToB64(buf) {
  return Buffer.from(buf).toString('base64');
}

function b64ToBuf(b64) {
  return Uint8Array.from(Buffer.from(b64, 'base64')).buffer;
}

async function getOrCreateBotKeys() {
  if (botKeysCache) return botKeysCache;
  if (fs.existsSync(botKeysPath)) {
    botKeysCache = JSON.parse(fs.readFileSync(botKeysPath, 'utf8'));
    return botKeysCache;
  }
  const kp = await webcrypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const publicKeyStr = JSON.stringify(await webcrypto.subtle.exportKey('jwk', kp.publicKey));
  const privateKeyStr = JSON.stringify(await webcrypto.subtle.exportKey('jwk', kp.privateKey));
  botKeysCache = { publicKeyStr, privateKeyStr };
  fs.writeFileSync(botKeysPath, JSON.stringify(botKeysCache, null, 2));
  return botKeysCache;
}

async function ensureCipherBotSeeded() {
  const keys = await getOrCreateBotKeys();
  const now = Date.now();
  const existing = db.prepare('SELECT id FROM users WHERE id = ?').get(BOT_ID);
  if (!existing) {
    db.prepare(`
      INSERT INTO users (id, phone, email, auth_provider, display_name, avatar_color, about, public_key, last_seen, created_at)
      VALUES (?, NULL, ?, 'system', 'CipherBot 🤖', '#7c3aed', 'Always-online E2EE Test & Assistant Bot', ?, ?, ?)
    `).run(BOT_ID, BOT_EMAIL, keys.publicKeyStr, now, now);
  } else {
    db.prepare('UPDATE users SET public_key = ?, last_seen = ? WHERE id = ?').run(keys.publicKeyStr, now, BOT_ID);
  }
}

function addBotToUserContacts(userId) {
  if (userId === BOT_ID) return;
  db.prepare(`
    INSERT OR IGNORE INTO contacts (id, owner_id, contact_user_id, nickname, source, created_at)
    VALUES (?, ?, ?, 'CipherBot 🤖', 'system', ?)
  `).run(uuidv4(), userId, BOT_ID, Date.now());
}

async function deriveSharedBits(peerPublicKeyStr) {
  const keys = await getOrCreateBotKeys();
  const privKey = await webcrypto.subtle.importKey(
    'jwk',
    JSON.parse(keys.privateKeyStr),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const pubKey = await webcrypto.subtle.importKey(
    'jwk',
    JSON.parse(peerPublicKeyStr),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
  return webcrypto.subtle.deriveBits({ name: 'ECDH', public: pubKey }, privKey, 256);
}

async function decryptFromUser(peerPublicKeyStr, ciphertextStr, ivB64) {
  try {
    const sharedBits = await deriveSharedBits(peerPublicKeyStr);
    const iv = new Uint8Array(b64ToBuf(ivB64));
    const hkdfKey = await webcrypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);

    if (ciphertextStr.startsWith('{')) {
      const parsed = JSON.parse(ciphertextStr);
      if (parsed.v === 2 && parsed.s && parsed.c) {
        const msgKey = await webcrypto.subtle.deriveKey(
          { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(b64ToBuf(parsed.s)), info: new TextEncoder().encode('CipherChat-Ephemeral-MsgKey-v2') },
          hkdfKey,
          { name: 'AES-GCM', length: 256 },
          false,
          ['decrypt']
        );
        const plain = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv }, msgKey, b64ToBuf(parsed.c));
        return new TextDecoder().decode(plain);
      }
    }
    const aesKey = await webcrypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: new TextEncoder().encode('CipherChat-E2EE-v1'), info: new TextEncoder().encode('AES-256-GCM-Session') },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plain = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, b64ToBuf(ciphertextStr));
    return new TextDecoder().decode(plain);
  } catch {
    return null;
  }
}

async function encryptForUser(peerPublicKeyStr, plaintext) {
  const sharedBits = await deriveSharedBits(peerPublicKeyStr);
  const hkdfKey = await webcrypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const msgSalt = webcrypto.getRandomValues(new Uint8Array(16));
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const msgKey = await webcrypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: msgSalt, info: new TextEncoder().encode('CipherChat-Ephemeral-MsgKey-v2') },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const cipherBuf = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, msgKey, new TextEncoder().encode(plaintext));
  return {
    ciphertext: JSON.stringify({ v: 2, s: bufToB64(msgSalt), c: bufToB64(cipherBuf) }),
    iv: bufToB64(iv)
  };
}

function buildBotReply(msgType, plaintext) {
  if (msgType === 'audio') return '🎙️ Received & decrypted your encrypted voice note! Audio E2EE is working.';
  if (msgType === 'image') return '📷 Received & decrypted your encrypted photo! Media E2EE is working.';
  if (msgType === 'file') return '📄 Received & decrypted your encrypted document! File E2EE is working.';
  const lower = (plaintext || '').toLowerCase();
  if (lower.includes('hello') || lower.includes('hi') || lower.includes('hey')) {
    return '👋 Hey! I am CipherBot — your always-online E2EE test contact. Every message between us uses ECDH P-256 + per-message AES-256-GCM keys!';
  }
  return `🔒 Decrypted via E2EE: "${plaintext || '...'}" — Share your Invite Link (in 💬 Contacts) to chat with friends!`;
}

module.exports = {
  BOT_ID,
  ensureCipherBotSeeded,
  addBotToUserContacts,
  decryptFromUser,
  encryptForUser,
  buildBotReply
};
