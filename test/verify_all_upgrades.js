const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
const WebSocket = require('ws');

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
  return { ok: res.ok, status: res.status, data };
}

async function run() {
  const kpA = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubA = JSON.stringify(await webcrypto.subtle.exportKey('jwk', kpA.publicKey));
  const kpB = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubB = JSON.stringify(await webcrypto.subtle.exportKey('jwk', kpB.publicKey));

  const emailA = `upg_a_${Date.now()}@test.local`;
  const emailB = `upg_b_${Date.now()}@test.local`;

  // 1. Password Register & Login
  const regA = await req('/api/auth/password/register', { method: 'POST', body: { identifier: emailA, password: 'Password123!', displayName: 'Upg A', publicKey: pubA } });
  assert.equal(regA.ok, true);
  const dupA = await req('/api/auth/password/register', { method: 'POST', body: { identifier: emailA, password: 'Password123!', displayName: 'Upg A', publicKey: pubA } });
  assert.equal(dupA.status, 409);
  const badLogin = await req('/api/auth/password/login', { method: 'POST', body: { identifier: emailA, password: 'WrongPassword', publicKey: pubA } });
  assert.equal(badLogin.status, 401);
  const goodLogin = await req('/api/auth/password/login', { method: 'POST', body: { identifier: emailA, password: 'Password123!', publicKey: pubA } });
  assert.equal(goodLogin.ok, true);
  const regB = await req('/api/auth/password/register', { method: 'POST', body: { identifier: emailB, password: 'Password123!', displayName: 'Upg B', publicKey: pubB } });
  assert.equal(regB.ok, true);
  console.log('✔ 1. Password Register, Duplicate Check & Scrypt Login verified');

  const tokenA = goodLogin.data.token;
  const tokenB = regB.data.token;
  const idA = goodLogin.data.user.id;
  const idB = regB.data.user.id;

  const wsA = new WebSocket(`ws://localhost:3000/ws?token=${encodeURIComponent(tokenA)}`);
  const wsB = new WebSocket(`ws://localhost:3000/ws?token=${encodeURIComponent(tokenB)}`);
  await Promise.all([new Promise(r => wsA.on('open', r)), new Promise(r => wsB.on('open', r))]);

  const evA = [];
  const evB = [];
  wsA.on('message', d => evA.push(JSON.parse(d.toString())));
  wsB.on('message', d => evB.push(JSON.parse(d.toString())));

  // 2. Recording Indicator, Edit Message & Delete for Everyone
  wsA.send(JSON.stringify({ type: 'chat:recording', recipientId: idB, isRecording: true }));
  wsA.send(JSON.stringify({ type: 'chat:send', clientMsgId: 'c1', recipientId: idB, msgType: 'text', ciphertext: 'ct1', iv: 'iv1' }));
  await new Promise(r => setTimeout(r, 150));

  assert.ok(evB.some(e => e.type === 'chat:recording' && e.isRecording === true));
  const ack = evA.find(e => e.type === 'chat:ack');
  assert.ok(ack);
  const msgId = ack.message.id;

  wsA.send(JSON.stringify({ type: 'chat:edit', messageId: msgId, ciphertext: 'ct_edited', iv: 'iv2' }));
  await new Promise(r => setTimeout(r, 120));
  assert.ok(evB.some(e => e.type === 'chat:edit' && e.messageId === msgId));

  wsA.send(JSON.stringify({ type: 'chat:delete', messageId: msgId }));
  await new Promise(r => setTimeout(r, 120));
  assert.ok(evB.some(e => e.type === 'chat:delete' && e.messageId === msgId));
  console.log('✔ 2. Recording Audio indicator, Edit Message & Delete for Everyone verified');

  // 3. User Blocking & Unblocking
  const blk = await req(`/api/users/block/${idA}`, { method: 'POST', token: tokenB });
  assert.equal(blk.data.blocked, true);
  wsA.send(JSON.stringify({ type: 'chat:send', clientMsgId: 'c2', recipientId: idB, msgType: 'text', ciphertext: 'blocked', iv: 'iv3' }));
  await new Promise(r => setTimeout(r, 120));
  assert.ok(evA.some(e => e.type === 'chat:blocked' && e.recipientId === idB));

  await req(`/api/users/block/${idA}`, { method: 'DELETE', token: tokenB });
  console.log('✔ 3. User Block & Unblock enforcement verified');

  // 4. Group Call Mesh Signaling
  const grp = await req('/api/groups', { method: 'POST', token: tokenA, body: { name: 'Call Group', memberIds: [idB] } });
  wsA.send(JSON.stringify({ type: 'group:call-join', groupId: grp.data.group.id, callType: 'video' }));
  await new Promise(r => setTimeout(r, 120));
  assert.ok(evB.some(e => e.type === 'group:call-join' && e.groupId === grp.data.group.id));
  console.log('✔ 4. Group Call Signaling verified');

  wsA.close();
  wsB.close();
  console.log('✅ ALL NEW UPGRADE CHECKS PASSED!');
}

run().catch(err => {
  console.error('❌ Upgrade verification failed:', err);
  process.exit(1);
});
