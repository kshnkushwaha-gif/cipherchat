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

async function deriveShared(privKey, pubJwkStr) {
  const pubKey = await webcrypto.subtle.importKey('jwk', JSON.parse(pubJwkStr), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = await webcrypto.subtle.deriveBits({ name: 'ECDH', public: pubKey }, privKey, 256);
  const hkdf = await webcrypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const aesKey = await webcrypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new TextEncoder().encode('CipherChat-E2EE-v1'), info: new TextEncoder().encode('AES-256-GCM-Session') },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  return { bits, aesKey };
}

async function encryptMsg(shared, plaintext) {
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const hkdf = await webcrypto.subtle.importKey('raw', shared.bits, 'HKDF', false, ['deriveKey']);
  const msgKey = await webcrypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('CipherChat-E2EE-v2') },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  // Use v1 session aesKey for compatibility with simple test
  const ct = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, shared.aesKey, new TextEncoder().encode(plaintext));
  return { ciphertext: Buffer.from(ct).toString('base64'), iv: Buffer.from(iv).toString('base64') };
}

async function decryptMsg(shared, ciphertextB64, ivB64) {
  const ct = Buffer.from(ciphertextB64, 'base64');
  const iv = Buffer.from(ivB64, 'base64');
  const pt = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv }, shared.aesKey, ct);
  return new TextDecoder().decode(pt);
}

async function uploadEncryptedBlob(shared, token, bytes, name, mimeType) {
  const fileIv = webcrypto.getRandomValues(new Uint8Array(12));
  const encBytes = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: fileIv }, shared.aesKey, bytes);
  const metaJson = JSON.stringify({ name, mimeType, size: bytes.byteLength });
  const metaIv = webcrypto.getRandomValues(new Uint8Array(12));
  const encMeta = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: metaIv }, shared.aesKey, new TextEncoder().encode(metaJson));

  const fd = new FormData();
  fd.append('file', new Blob([encBytes]), 'encrypted.bin');
  fd.append('encryptedMeta', Buffer.from(encMeta).toString('base64'));
  fd.append('metaIv', Buffer.from(metaIv).toString('base64'));
  fd.append('fileIv', Buffer.from(fileIv).toString('base64'));

  return req('/api/files', { method: 'POST', token, isForm: true, body: fd });
}

async function downloadAndDecryptBlob(shared, token, fileId) {
  const data = await req(`/api/files/${fileId}`, { token });
  const metaBuf = await webcrypto.subtle.decrypt(
    { name: 'AES-GCM', iv: Buffer.from(data.metaIv, 'base64') },
    shared.aesKey,
    Buffer.from(data.encryptedMeta, 'base64')
  );
  const meta = JSON.parse(new TextDecoder().decode(metaBuf));
  const plainBuf = await webcrypto.subtle.decrypt(
    { name: 'AES-GCM', iv: Buffer.from(data.fileIv, 'base64') },
    shared.aesKey,
    Buffer.from(data.encryptedData, 'base64')
  );
  return { meta, bytes: Buffer.from(plainBuf) };
}

async function run() {
  // Register Alice & Bob
  const kpA = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubA = JSON.stringify(await webcrypto.subtle.exportKey('jwk', kpA.publicKey));
  const kpB = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubB = JSON.stringify(await webcrypto.subtle.exportKey('jwk', kpB.publicKey));

  const otpA = await req('/api/auth/send-email-otp', { method: 'POST', body: { email: 'alice.full@test.local' } });
  const authA = await req('/api/auth/verify-email-otp', { method: 'POST', body: { email: 'alice.full@test.local', code: otpA.devCode, displayName: 'Alice', publicKey: pubA } });

  const otpB = await req('/api/auth/send-email-otp', { method: 'POST', body: { email: 'bob.full@test.local' } });
  const authB = await req('/api/auth/verify-email-otp', { method: 'POST', body: { email: 'bob.full@test.local', code: otpB.devCode, displayName: 'Bob', publicKey: pubB } });

  const sharedA = await deriveShared(kpA.privateKey, pubB);
  const sharedB = await deriveShared(kpB.privateKey, pubA);

  const wsA = new WebSocket(`ws://localhost:3000/ws?token=${encodeURIComponent(authA.token)}`);
  const wsB = new WebSocket(`ws://localhost:3000/ws?token=${encodeURIComponent(authB.token)}`);
  await Promise.all([new Promise(r => wsA.on('open', r)), new Promise(r => wsB.on('open', r))]);

  const eventsA = [];
  const eventsB = [];
  wsA.on('message', d => eventsA.push(JSON.parse(d.toString())));
  wsB.on('message', d => eventsB.push(JSON.parse(d.toString())));

  // 1. E2EE Text + Emoji + Disappearing Timer
  const textPayload = await encryptMsg(sharedA, 'Hello Bob! 🔐🚀');
  wsA.send(JSON.stringify({ type: 'chat:send', clientMsgId: 'm1', recipientId: authB.user.id, msgType: 'text', ...textPayload, expiresInMs: 86400000 }));
  await new Promise(r => setTimeout(r, 150));
  const msgB = eventsB.find(e => e.type === 'chat:message' && e.message.msg_type === 'text');
  assert.ok(msgB, 'Text message delivered');
  assert.equal(await decryptMsg(sharedB, msgB.message.ciphertext, msgB.message.iv), 'Hello Bob! 🔐🚀');
  assert.ok(msgB.message.expires_at > Date.now(), 'Disappearing timer set');
  console.log('✔ 1. E2EE Text + Emoji + Disappearing Timer verified');

  // 2. Encrypted Audio Voice Note
  const fakeAudio = Buffer.from('WEBM_AUDIO_BYTES_1234567890');
  const audioUp = await uploadEncryptedBlob(sharedA, authA.token, fakeAudio, 'voice.webm', 'audio/webm');
  const audioMeta = await encryptMsg(sharedA, '🎙️ Voice note');
  wsA.send(JSON.stringify({ type: 'chat:send', clientMsgId: 'm2', recipientId: authB.user.id, msgType: 'audio', fileId: audioUp.fileId, ...audioMeta }));
  await new Promise(r => setTimeout(r, 150));
  const audioMsg = eventsB.find(e => e.type === 'chat:message' && e.message.msg_type === 'audio');
  assert.ok(audioMsg);
  const audioDec = await downloadAndDecryptBlob(sharedB, authB.token, audioMsg.message.file_id);
  assert.equal(audioDec.meta.name, 'voice.webm');
  assert.deepEqual(audioDec.bytes, fakeAudio);
  console.log('✔ 2. Encrypted Audio / Voice Note upload, relay & decryption verified');

  // 3. Encrypted Document (PDF)
  const fakePdf = Buffer.from('%PDF-1.4 ENCRYPTED DOCUMENT PAYLOAD');
  const docUp = await uploadEncryptedBlob(sharedA, authA.token, fakePdf, 'contract.pdf', 'application/pdf');
  const docMeta = await encryptMsg(sharedA, '📄 contract.pdf');
  wsA.send(JSON.stringify({ type: 'chat:send', clientMsgId: 'm3', recipientId: authB.user.id, msgType: 'file', fileId: docUp.fileId, ...docMeta }));
  await new Promise(r => setTimeout(r, 150));
  const docMsg = eventsB.find(e => e.type === 'chat:message' && e.message.msg_type === 'file');
  const docDec = await downloadAndDecryptBlob(sharedB, authB.token, docMsg.message.file_id);
  assert.equal(docDec.meta.name, 'contract.pdf');
  assert.deepEqual(docDec.bytes, fakePdf);
  console.log('✔ 3. Encrypted Document (PDF) upload, relay & decryption verified');

  // 4. Encrypted Image & Video
  const fakeImg = Buffer.from('PNG_IMAGE_BYTES_ABCDEF');
  const imgUp = await uploadEncryptedBlob(sharedA, authA.token, fakeImg, 'photo.png', 'image/png');
  const imgDec = await downloadAndDecryptBlob(sharedB, authB.token, imgUp.fileId);
  assert.deepEqual(imgDec.bytes, fakeImg);

  const fakeVid = Buffer.from('MP4_VIDEO_BYTES_XYZ123');
  const vidUp = await uploadEncryptedBlob(sharedA, authA.token, fakeVid, 'clip.mp4', 'video/mp4');
  const vidDec = await downloadAndDecryptBlob(sharedB, authB.token, vidUp.fileId);
  assert.equal(vidDec.meta.mimeType, 'video/mp4');
  assert.deepEqual(vidDec.bytes, fakeVid);
  console.log('✔ 4. Encrypted Image & Video sharing verified');

  // 5. Voice & Video Call Signaling + Call History
  wsA.send(JSON.stringify({ type: 'call:offer', recipientId: authB.user.id, callType: 'video', offer: { type: 'offer', sdp: 'v=0...' } }));
  await new Promise(r => setTimeout(r, 120));
  const offerEv = eventsB.find(e => e.type === 'call:offer');
  assert.ok(offerEv && offerEv.callType === 'video');
  wsB.send(JSON.stringify({ type: 'call:answer', recipientId: authA.user.id, answer: { type: 'answer', sdp: 'v=0...' } }));
  wsA.send(JSON.stringify({ type: 'call:ice', recipientId: authB.user.id, candidate: { candidate: 'cand:1' } }));
  wsA.send(JSON.stringify({ type: 'call:hangup', recipientId: authB.user.id }));
  await new Promise(r => setTimeout(r, 120));
  assert.ok(eventsA.some(e => e.type === 'call:answer'));
  assert.ok(eventsB.some(e => e.type === 'call:ice'));
  assert.ok(eventsB.some(e => e.type === 'call:hangup'));
  const calls = await req('/api/calls', { token: authA.token });
  assert.ok(calls.calls.length >= 1);
  console.log('✔ 5. WebRTC Video & Voice Call signaling + Call History verified');

  // 6. 24h Status
  await req('/api/statuses', { method: 'POST', token: authA.token, body: { content: 'Live on CipherChat!' } });
  const statuses = await req('/api/statuses', { token: authB.token });
  assert.ok(statuses.statuses.some(s => s.content === 'Live on CipherChat!'));
  console.log('✔ 6. 24h Status / Stories verified');

  // Cleanup
  wsA.close();
  wsB.close();
  await req(`/api/messages/wipe/${authB.user.id}`, { method: 'DELETE', token: authA.token });
  console.log('✅ ALL 6 FULL-FEATURE SUITES PASSED!');
}

run().catch(err => {
  console.error('❌ Full feature test failed:', err);
  process.exit(1);
});
