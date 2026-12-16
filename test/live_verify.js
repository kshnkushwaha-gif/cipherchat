const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
const WebSocket = require('ws');
const { generateTotpCode } = require('../server/totp');

const BASE = 'http://localhost:3000';

async function req(path, opts = {}) {
  const res = await fetch(`${BASE}${path}`, {
    ...opts,
    headers: {
      'Content-Type': 'application/json',
      ...(opts.token ? { Authorization: `Bearer ${opts.token}` } : {}),
      ...(opts.headers || {})
    },
    body: opts.body ? JSON.stringify(opts.body) : undefined
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`${path} -> ${res.status}: ${data.error}`);
  return data;
}

async function run() {
  console.log('1. Checking /api/health...');
  const health = await req('/api/health');
  assert.equal(health.ok, true);

  console.log('2. Registering User A (Phone OTP) & User B (Email OTP)...');
  const kpA = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubA = JSON.stringify(await webcrypto.subtle.exportKey('jwk', kpA.publicKey));
  const kpB = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubB = JSON.stringify(await webcrypto.subtle.exportKey('jwk', kpB.publicKey));

  const otpA = await req('/api/auth/send-otp', { method: 'POST', body: { phone: '+14155550111' } });
  const authA = await req('/api/auth/verify-otp', {
    method: 'POST',
    body: { phone: '+14155550111', code: otpA.devCode, displayName: 'Alice Live', publicKey: pubA }
  });
  assert.ok(authA.token);

  const otpB = await req('/api/auth/send-email-otp', { method: 'POST', body: { email: 'bob.live@gmail.com' } });
  const authB = await req('/api/auth/verify-email-otp', {
    method: 'POST',
    body: { email: 'bob.live@gmail.com', code: otpB.devCode, displayName: 'Bob Live', publicKey: pubB }
  });
  assert.ok(authB.token);

  console.log('3. Testing TOTP Authenticator setup, enable & login...');
  const totpSetup = await req('/api/auth/totp/setup', { method: 'POST', token: authA.token });
  assert.ok(totpSetup.secret && totpSetup.qrDataUrl.startsWith('data:image/png'));
  const totpCode = generateTotpCode(totpSetup.secret, Math.floor(Date.now() / 1000 / 30));
  await req('/api/auth/totp/enable', { method: 'POST', token: authA.token, body: { secret: totpSetup.secret, code: totpCode } });
  const totpLogin = await req('/api/auth/totp/login', {
    method: 'POST',
    body: { identifier: '+14155550111', code: totpCode, publicKey: pubA }
  });
  assert.equal(totpLogin.user.id, authA.user.id);

  console.log('4. Testing Contacts: Add, Bulk Phonebook Import, List, Delete...');
  const added = await req('/api/contacts', {
    method: 'POST',
    token: authA.token,
    body: { query: 'bob.live@gmail.com', nickname: 'Bob (Work)', source: 'manual' }
  });
  assert.equal(added.contact.id, authB.user.id);

  const imported = await req('/api/contacts/import', {
    method: 'POST',
    token: authA.token,
    body: {
      contacts: [
        { name: 'Bob Phonebook', email: 'bob.live@gmail.com', source: 'phonebook' },
        { name: 'Unregistered Person', phone: '+14155559999', source: 'phonebook' }
      ]
    }
  });
  assert.equal(imported.added, 1);
  assert.equal(imported.skipped, 1);

  const list1 = await req('/api/contacts', { token: authA.token });
  assert.ok(list1.contacts.some(c => c.id === 'cipherbot-system'));
  assert.ok(list1.contacts.some(c => c.id === authB.user.id && c.nickname === 'Bob Phonebook'));

  await req(`/api/contacts/${authB.user.id}`, { method: 'DELETE', token: authA.token });
  const list2 = await req('/api/contacts', { token: authA.token });
  assert.ok(!list2.contacts.some(c => c.id === authB.user.id));

  console.log('4b. Testing Encrypted Group Chats...');
  const grp = await req('/api/groups', {
    method: 'POST',
    token: authA.token,
    body: { name: 'Alpha Squad', memberIds: [authB.user.id] }
  });
  assert.equal(grp.group.name, 'Alpha Squad');
  const grps = await req('/api/groups', { token: authA.token });
  assert.ok(grps.groups.some(g => g.id === grp.group.id));

  console.log('5. Testing /api/ice-servers & /api/push/vapid-key...');
  const ice = await req('/api/ice-servers', { token: authA.token });
  assert.ok(Array.isArray(ice.iceServers) && ice.iceServers.length >= 2);
  const vapid = await req('/api/push/vapid-key');
  assert.ok(vapid.publicKey);

  console.log('6. Testing Live WebSocket E2EE message delivery + Zero-Trace Wipe...');
  const wsA = new WebSocket(`ws://localhost:3000/ws?token=${encodeURIComponent(authA.token)}`);
  const wsB = new WebSocket(`ws://localhost:3000/ws?token=${encodeURIComponent(authB.token)}`);

  await Promise.all([
    new Promise(r => wsA.on('open', r)),
    new Promise(r => wsB.on('open', r))
  ]);

  const received = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('WS delivery timeout')), 5000);
    wsB.on('message', (raw) => {
      const msg = JSON.parse(raw.toString());
      if (msg.type === 'chat:message') {
        clearTimeout(timer);
        resolve(msg);
      }
    });
  });

  wsA.send(JSON.stringify({
    type: 'chat:send',
    clientMsgId: 'test_1',
    recipientId: authB.user.id,
    msgType: 'text',
    ciphertext: '{"v":2,"s":"abc","c":"xyz"}',
    iv: 'testiv123'
  }));

  const delivered = await received;
  assert.equal(delivered.message.sender_id, authA.user.id);
  wsA.close();
  wsB.close();

  const wiped = await req(`/api/messages/wipe/${authB.user.id}`, { method: 'DELETE', token: authA.token });
  assert.ok(wiped.wipedMessages >= 1);

  console.log('✅ ALL LIVE END-TO-END CHECKS PASSED!');
}

run().catch((err) => {
  console.error('❌ Verification failed:', err);
  process.exit(1);
});
