const test = require('node:test');
const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');

// Ensure auth module can run in test mode
process.env.DEV_OTP_BYPASS = 'true';
process.env.JWT_SECRET = 'test_secret_123456';

const { normalizePhone, sendOtp, sendEmailOtp, verifyOtpAndLogin, verifyEmailOtpAndLogin, verifyToken } = require('../server/auth');
const { generateBase32Secret, generateTotpCode, verifyTotp } = require('../server/totp');

test('normalizePhone validates and cleans E.164 phone numbers', () => {
  assert.equal(normalizePhone('+1 (415) 555-2671'), '+14155552671');
  assert.equal(normalizePhone('+91 98765 43210'), '+919876543210');
  assert.equal(normalizePhone('4155552671'), null);
  assert.equal(normalizePhone('+0123'), null);
});

test('OTP send and verify flow issues valid JWT and stores E2EE public key', async () => {
  const phone = '+14155550199';
  const sendRes = await sendOtp(phone);
  assert.equal(sendRes.mode, 'dev_bypass');
  assert.ok(sendRes.devCode);

  const keyPair = await webcrypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const pubJwk = JSON.stringify(await webcrypto.subtle.exportKey('jwk', keyPair.publicKey));

  const loginRes = await verifyOtpAndLogin({
    phone,
    code: sendRes.devCode,
    displayName: 'Alice Test',
    publicKey: pubJwk
  });

  assert.ok(loginRes.token);
  assert.equal(loginRes.user.phone, phone);
  assert.equal(loginRes.user.display_name, 'Alice Test');
  assert.equal(loginRes.user.public_key, pubJwk);

  const decoded = verifyToken(loginRes.token);
  assert.equal(decoded.userId, loginRes.user.id);
});

test('Email OTP send and verify flow issues valid JWT without phone', async () => {
  const email = 'bob.test@gmail.com';
  const sendRes = await sendEmailOtp(email);
  assert.equal(sendRes.mode, 'dev_bypass');
  assert.ok(sendRes.devCode);

  const loginRes = await verifyEmailOtpAndLogin({
    email,
    code: sendRes.devCode,
    displayName: 'Bob Email',
    publicKey: '{"kty":"EC"}'
  });

  assert.ok(loginRes.token);
  assert.equal(loginRes.user.email, email);
  assert.equal(loginRes.user.phone, null);
});

test('ECDH P-256 + HKDF-SHA256 + AES-256-GCM end-to-end encryption roundtrip', async () => {
  const alice = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const bob = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);

  async function deriveAes(priv, pub) {
    const bits = await webcrypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256);
    const hkdf = await webcrypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    return webcrypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: new TextEncoder().encode('CipherChat-E2EE-v1'),
        info: new TextEncoder().encode('AES-256-GCM-Session')
      },
      hkdf,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  const aliceKey = await deriveAes(alice.privateKey, bob.publicKey);
  const bobKey = await deriveAes(bob.privateKey, alice.publicKey);

  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const secretMsg = 'Hello Bob! 🔐 This is end-to-end encrypted.';
  const ciphertext = await webcrypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    aliceKey,
    new TextEncoder().encode(secretMsg)
  );

  const decrypted = await webcrypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    bobKey,
    ciphertext
  );

  assert.equal(new TextDecoder().decode(decrypted), secretMsg);
});

test('TOTP Authenticator generates and verifies 6-digit codes', () => {
  const secret = generateBase32Secret();
  const counter = Math.floor(Date.now() / 1000 / 30);
  const code = generateTotpCode(secret, counter);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotp(secret, code), true);
  assert.equal(verifyTotp(secret, '000000'), false);
});
