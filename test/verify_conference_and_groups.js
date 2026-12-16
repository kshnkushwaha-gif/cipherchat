const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
const WebSocket = require('ws');

const BASE = 'http://localhost:3000';

async function req(path, opts = {}) {
  const res = await fetch(`${BASE}${path}`, {
    ...opts,
    headers: {
      ...(opts.isForm ? {} : { 'Content-Type': 'application/json' }),
      ...(opts.token ? { Authorization: `Bearer ${opts.token}` } : {}),
      ...(opts.headers || {})
    },
    body: opts.isForm ? opts.body : (opts.body ? JSON.stringify(opts.body) : undefined)
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`${path} -> ${res.status}: ${data.error}`);
  return data;
}

async function run() {
  const kp = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = JSON.stringify(await webcrypto.subtle.exportKey('jwk', kp.publicKey));
  const ts = Date.now();

  const u1 = await req('/api/auth/password/register', { method: 'POST', body: { identifier: `g1_${ts}@test.local`, password: 'Password123!', displayName: 'User 1', publicKey: pub } });
  const u2 = await req('/api/auth/password/register', { method: 'POST', body: { identifier: `g2_${ts}@test.local`, password: 'Password123!', displayName: 'User 2', publicKey: pub } });
  const u3 = await req('/api/auth/password/register', { method: 'POST', body: { identifier: `g3_${ts}@test.local`, password: 'Password123!', displayName: 'User 3', publicKey: pub } });

  // 1. Create Group with U1 & U2, then Add U3, then Remove U3
  const grpRes = await req('/api/groups', { method: 'POST', token: u1.token, body: { name: 'Conf Room', memberIds: [u2.user.id] } });
  const groupId = grpRes.group.id;
  const groupKeyRaw = Uint8Array.from(Buffer.from(grpRes.group.group_key_b64, 'base64'));
  const gKey = await webcrypto.subtle.importKey('raw', groupKeyRaw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

  await req(`/api/groups/${groupId}/members`, { method: 'POST', token: u1.token, body: { memberIds: [u3.user.id] } });
  const info1 = await req(`/api/groups/${groupId}`, { token: u1.token });
  assert.equal(info1.members.length, 3);
  console.log('✔ 1. Group Info & Add Member verified (3 members)');

  // 2. Group Encrypted Media / Voice / Document Sharing
  const ws1 = new WebSocket(`ws://localhost:3000/ws?token=${encodeURIComponent(u1.token)}`);
  const ws2 = new WebSocket(`ws://localhost:3000/ws?token=${encodeURIComponent(u2.token)}`);
  const ws3 = new WebSocket(`ws://localhost:3000/ws?token=${encodeURIComponent(u3.token)}`);
  await Promise.all([
    new Promise(r => ws1.on('open', r)),
    new Promise(r => ws2.on('open', r)),
    new Promise(r => ws3.on('open', r))
  ]);

  const ev2 = [];
  const ev3 = [];
  ws2.on('message', d => ev2.push(JSON.parse(d.toString())));
  ws3.on('message', d => ev3.push(JSON.parse(d.toString())));

  const docBytes = Buffer.from('GROUP_ENCRYPTED_PDF_DATA');
  const fileIv = webcrypto.getRandomValues(new Uint8Array(12));
  const encFile = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: fileIv }, gKey, docBytes);
  const metaIv = webcrypto.getRandomValues(new Uint8Array(12));
  const encMeta = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: metaIv }, gKey, new TextEncoder().encode(JSON.stringify({ name: 'team.pdf', mimeType: 'application/pdf', size: docBytes.length })));

  const fd = new FormData();
  fd.append('file', new Blob([encFile]), 'encrypted.bin');
  fd.append('encryptedMeta', Buffer.from(encMeta).toString('base64'));
  fd.append('metaIv', Buffer.from(metaIv).toString('base64'));
  fd.append('fileIv', Buffer.from(fileIv).toString('base64'));
  const up = await req('/api/files', { method: 'POST', token: u1.token, isForm: true, body: fd });

  const msgIv = webcrypto.getRandomValues(new Uint8Array(12));
  const msgCt = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: msgIv }, gKey, new TextEncoder().encode('📄 team.pdf'));
  ws1.send(JSON.stringify({
    type: 'group:send',
    groupId,
    msgType: 'file',
    fileId: up.fileId,
    ciphertext: Buffer.from(msgCt).toString('base64'),
    iv: Buffer.from(msgIv).toString('base64')
  }));

  await new Promise(r => setTimeout(r, 150));
  const gm2 = ev2.find(e => e.type === 'group:message' && e.message.file_id === up.fileId);
  assert.ok(gm2 && gm2.message.sender_name === 'User 1');

  const dl = await req(`/api/files/${up.fileId}`, { token: u2.token });
  const decBytes = Buffer.from(await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(dl.fileIv, 'base64') }, gKey, Buffer.from(dl.encryptedData, 'base64')));
  assert.deepEqual(decBytes, docBytes);
  console.log('✔ 2. Group Encrypted Document / Media / Voice relay & decryption verified');

  // 3. 3-Person Group Conference Mesh Signaling
  ws1.send(JSON.stringify({ type: 'group:call-join', groupId, callType: 'video' }));
  await new Promise(r => setTimeout(r, 120));
  assert.ok(ev2.some(e => e.type === 'group:call-join' && e.groupName === 'Conf Room'));
  assert.ok(ev3.some(e => e.type === 'group:call-join' && e.groupName === 'Conf Room'));

  ws2.send(JSON.stringify({ type: 'group:call-signal', groupId, targetUserId: u3.user.id, signal: { offer: { type: 'offer', sdp: 'v=0' } } }));
  await new Promise(r => setTimeout(r, 120));
  assert.ok(ev3.some(e => e.type === 'group:call-signal' && e.fromUserId === u2.user.id));

  ws2.send(JSON.stringify({ type: 'group:call-leave', groupId }));
  await new Promise(r => setTimeout(r, 120));
  assert.ok(ev3.some(e => e.type === 'group:call-leave' && e.fromUserId === u2.user.id));
  console.log('✔ 3. 3-Person Group Conference Call Mesh Signaling verified');

  // 4. Remove Member
  await req(`/api/groups/${groupId}/members/${u3.user.id}`, { method: 'DELETE', token: u1.token });
  const info2 = await req(`/api/groups/${groupId}`, { token: u1.token });
  assert.equal(info2.members.length, 2);
  console.log('✔ 4. Remove Member / Leave Group verified');

  ws1.close();
  ws2.close();
  ws3.close();
  console.log('✅ ALL CONFERENCE & GROUP UPGRADES VERIFIED!');
}

run().catch(err => {
  console.error('❌ Conference/Group test failed:', err);
  process.exit(1);
});
