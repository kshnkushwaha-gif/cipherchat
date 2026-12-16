// Client-side End-to-End Encryption Engine (Web Crypto API + Non-Extractable IndexedDB Keys)
// ECDH P-256 Key Exchange + HKDF-SHA256 + AES-256-GCM (v2 Per-Message Ephemeral Keys)

const CipherCrypto = (() => {
  const sharedKeyCache = new Map();
  const IDB_NAME = 'cipherchat_keystore';
  const IDB_STORE = 'identity_keys';

  function openKeyDb() {
    return new Promise((resolve, reject) => {
      if (typeof indexedDB === 'undefined') return reject(new Error('IndexedDB unavailable'));
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(IDB_STORE)) {
          req.result.createObjectStore(IDB_STORE, { keyPath: 'id' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function idbGet(id) {
    try {
      const db = await openKeyDb();
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(IDB_STORE, 'readonly');
        const req = tx.objectStore(IDB_STORE).get(id);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => reject(req.error);
      });
    } catch {
      return null;
    }
  }

  async function idbPut(record) {
    try {
      const db = await openKeyDb();
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(IDB_STORE, 'readwrite');
        const req = tx.objectStore(IDB_STORE).put(record);
        req.onsuccess = () => resolve(true);
        req.onerror = () => reject(req.error);
      });
    } catch {
      return false;
    }
  }

  function bufToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function base64ToBuf(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  async function generateNonExtractableKeyPair() {
    // Private key is non-extractable (extractable: false) so raw bytes can never be exported by JS/DevTools
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits']
    );
    const publicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
    return {
      publicKeyStr: JSON.stringify(publicJwk),
      privateKeyObj: keyPair.privateKey
    };
  }

  async function getOrCreateKeys(accountId) {
    // 1. Check IndexedDB for non-extractable CryptoKey
    const idbRecord = await idbGet(accountId);
    if (idbRecord && idbRecord.privateKeyObj && idbRecord.publicKeyStr) {
      return {
        id: accountId,
        publicKeyStr: idbRecord.publicKeyStr,
        privateKeyObj: idbRecord.privateKeyObj
      };
    }

    // 2. Migrate legacy localStorage JWK into non-extractable IndexedDB CryptoKey if present
    const legacyRaw = localStorage.getItem(`cipherchat_keys_${accountId}`);
    if (legacyRaw) {
      try {
        const legacy = JSON.parse(legacyRaw);
        const importedPriv = await crypto.subtle.importKey(
          'jwk',
          JSON.parse(legacy.privateKeyStr),
          { name: 'ECDH', namedCurve: 'P-256' },
          false,
          ['deriveBits']
        );
        const migrated = { id: accountId, publicKeyStr: legacy.publicKeyStr, privateKeyObj: importedPriv };
        const saved = await idbPut(migrated);
        if (saved) localStorage.removeItem(`cipherchat_keys_${accountId}`);
        return migrated;
      } catch { /* fall through to generate new */ }
    }

    // 3. Generate fresh non-extractable key pair and store in IndexedDB
    const fresh = await generateNonExtractableKeyPair();
    const record = { id: accountId, publicKeyStr: fresh.publicKeyStr, privateKeyObj: fresh.privateKeyObj };
    await idbPut(record);
    return record;
  }

  async function derivePerMessageKey(baseSharedBits, saltBytes) {
    const hkdfKey = await crypto.subtle.importKey('raw', baseSharedBits, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: saltBytes,
        info: new TextEncoder().encode('CipherChat-Ephemeral-MsgKey-v2')
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function deriveSharedAesKey(myPrivateKeyOrObj, peerPublicKeyStr) {
    const cacheId = typeof myPrivateKeyOrObj === 'string' ? myPrivateKeyOrObj.slice(0, 24) : 'idb_key';
    const cacheKey = `${cacheId}:${peerPublicKeyStr}`;
    if (sharedKeyCache.has(cacheKey)) {
      return sharedKeyCache.get(cacheKey);
    }

    const privKey = typeof myPrivateKeyOrObj === 'string'
      ? await crypto.subtle.importKey(
          'jwk',
          JSON.parse(myPrivateKeyOrObj),
          { name: 'ECDH', namedCurve: 'P-256' },
          false,
          ['deriveBits']
        )
      : myPrivateKeyOrObj;

    const pubKey = await crypto.subtle.importKey(
      'jwk',
      JSON.parse(peerPublicKeyStr),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );

    const sharedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: pubKey },
      privKey,
      256
    );

    const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);

    const aesKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: new TextEncoder().encode('CipherChat-E2EE-v1'),
        info: new TextEncoder().encode('AES-256-GCM-Session')
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );

    const entry = { aesKey, sharedBits };
    sharedKeyCache.set(cacheKey, entry);
    return entry;
  }

  async function encryptText(keyEntry, plaintext) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(plaintext);

    if (keyEntry && keyEntry.sharedBits) {
      const msgSalt = crypto.getRandomValues(new Uint8Array(16));
      const msgKey = await derivePerMessageKey(keyEntry.sharedBits, msgSalt);
      const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, msgKey, encoded);
      return {
        ciphertext: JSON.stringify({ v: 2, s: bufToBase64(msgSalt), c: bufToBase64(cipherBuf) }),
        iv: bufToBase64(iv)
      };
    }

    const aesKey = keyEntry.aesKey || keyEntry;
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, encoded);
    return {
      ciphertext: bufToBase64(cipherBuf),
      iv: bufToBase64(iv)
    };
  }

  async function decryptText(keyEntry, ciphertextStr, ivB64) {
    try {
      const iv = new Uint8Array(base64ToBuf(ivB64));
      if (ciphertextStr.startsWith('{') && keyEntry && keyEntry.sharedBits) {
        const parsed = JSON.parse(ciphertextStr);
        if (parsed.v === 2 && parsed.s && parsed.c) {
          const msgKey = await derivePerMessageKey(keyEntry.sharedBits, new Uint8Array(base64ToBuf(parsed.s)));
          const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, msgKey, base64ToBuf(parsed.c));
          return new TextDecoder().decode(plainBuf);
        }
      }
      const aesKey = keyEntry.aesKey || keyEntry;
      const cipherBuf = base64ToBuf(ciphertextStr);
      const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipherBuf);
      return new TextDecoder().decode(plainBuf);
    } catch {
      return null;
    }
  }

  async function encryptBytes(keyEntry, arrayBuffer) {
    const aesKey = keyEntry.aesKey || keyEntry;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, arrayBuffer);
    return { encryptedBuffer: cipherBuf, iv: bufToBase64(iv) };
  }

  async function decryptBytes(keyEntry, encryptedB64, ivB64) {
    const aesKey = keyEntry.aesKey || keyEntry;
    const iv = new Uint8Array(base64ToBuf(ivB64));
    const cipherBuf = base64ToBuf(encryptedB64);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipherBuf);
  }

  async function computeSafetyNumber(pubKeyA, pubKeyB) {
    const sorted = [pubKeyA, pubKeyB].sort().join('|');
    const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sorted));
    const bytes = new Uint8Array(hash);
    let digits = '';
    for (let i = 0; i < 30; i++) {
      const val = ((bytes[i % bytes.length] << 8) | bytes[(i + 1) % bytes.length]) % 100;
      digits += String(val).padStart(2, '0');
    }
    const groups = [];
    for (let i = 0; i < 60; i += 5) {
      groups.push(digits.slice(i, i + 5));
    }
    return groups;
  }

  return {
    getOrCreateKeys,
    deriveSharedAesKey,
    encryptText,
    decryptText,
    encryptBytes,
    decryptBytes,
    computeSafetyNumber
  };
})();
