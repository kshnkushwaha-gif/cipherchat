(() => {
  // --- App State ---
  const state = {
    token: localStorage.getItem('cipherchat_token') || null,
    user: null,
    keys: null, // { id, publicKeyStr, privateKeyObj }
    ws: null,
    conversations: [], // [{ peer, lastMessage, unreadCount, lastPreview }]
    groups: [],
    activePeer: null,
    activeGroup: null,
    messages: [], // decrypted messages for activePeer or activeGroup
    replyTo: null,
    editingMsgId: null,
    forwardingMsg: null,
    typingTimeout: null,
    peerTyping: false,
    peerRecording: false,
    blockedIds: new Set(),
    // Voice recording
    mediaRecorder: null,
    audioChunks: [],
    recInterval: null,
    recSeconds: 0,
    // WebRTC
    pc: null,
    localStream: null,
    callPeer: null,
    callType: 'video',
    pendingOffer: null,
    pendingIce: [],
    ringTimeout: null,
    callTimer: null,
    callSeconds: 0,
    micEnabled: true,
    camEnabled: true,
    facingMode: 'user',
    screenStream: null,
    callRecorder: null,
    callRecChunks: [],
    // Group Conference Mesh
    activeCallGroupId: null,
    pendingGroupCall: null,
    groupPeers: new Map(), // peerId -> { pc, name }
    ringtoneInterval: null
  };

  let ICE_SERVERS = {
    iceServers: [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'stun:stun1.l.google.com:19302' },
      { urls: 'stun:stun2.l.google.com:19302' },
      { urls: 'stun:stun.cloudflare.com:3478' }
    ],
    iceCandidatePoolSize: 10
  };

  // --- DOM Helpers ---
  const $ = (id) => document.getElementById(id);

  function formatTime(ts) {
    return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function initials(name) {
    return (name || '?').trim().slice(0, 2).toUpperCase();
  }

  async function api(path, opts = {}) {
    const headers = opts.headers || {};
    if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
    if (opts.body && !(opts.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, { ...opts, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  // --- Initialization ---
  function applyAppearance() {
    const theme = localStorage.getItem('cipherchat_theme') || 'obsidian';
    const font = localStorage.getItem('cipherchat_font') || "'Plus Jakarta Sans', sans-serif";
    const bubble = localStorage.getItem('cipherchat_bubble') || 'rounded';

    document.documentElement.setAttribute('data-theme', theme);
    document.documentElement.setAttribute('data-bubble', bubble);
    document.documentElement.style.setProperty('--font-main', font);

    document.querySelectorAll('#theme-grid .theme-swatch').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.theme === theme);
    });
    if ($('font-select')) $('font-select').value = font;
    document.querySelectorAll('#bubble-style-group .seg-btn').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.bubble === bubble);
    });
  }

  async function init() {
    applyAppearance();
    initEmojiPicker();
    bindEvents();
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }

    // Handle OAuth redirect token or ?invite=...
    const params = new URLSearchParams(location.search);
    if (params.get('invite')) {
      localStorage.setItem('cipherchat_pending_invite', params.get('invite'));
    }
    if (params.get('oauthToken')) {
      state.token = params.get('oauthToken');
      localStorage.setItem('cipherchat_token', state.token);
      history.replaceState({}, '', '/');
    } else if (params.get('oauthError')) {
      $('auth-error').textContent = params.get('oauthError');
      $('auth-error').classList.remove('hidden');
      history.replaceState({}, '', '/');
    }

    try {
      const health = await api('/api/health');
      const emailTab = document.querySelector('#auth-method-tabs [data-method="email"]');
      const phoneTab = document.querySelector('#auth-method-tabs [data-method="phone"]');
      if (emailTab) emailTab.classList.toggle('hidden', !health.smtpConfigured && !health.devBypass);
      if (phoneTab) phoneTab.classList.toggle('hidden', !health.twilioConfigured && !health.textbeltConfigured && !health.devBypass);

      if (health.googleOAuth || health.yahooOAuth) {
        $('oauth-section').classList.remove('hidden');
        if (health.googleOAuth) $('oauth-google-btn').classList.remove('hidden');
        if (health.yahooOAuth) $('oauth-yahoo-btn').classList.remove('hidden');
      }
    } catch { /* ignore */ }

    if (state.token) {
      try {
        const { user } = await api('/api/auth/me');
        state.user = user;
        const keyId = user.phone || user.email || user.id;
        state.keys = await CipherCrypto.getOrCreateKeys(keyId);
        // Ensure server has our current public key
        if (user.public_key !== state.keys.publicKeyStr) {
          await api('/api/auth/profile', {
            method: 'PUT',
            body: { publicKey: state.keys.publicKeyStr }
          });
        }
        enterApp();
      } catch {
        logout();
      }
    }
  }

  function enterApp() {
    $('auth-screen').classList.add('hidden');
    $('app-screen').classList.remove('hidden');

    $('my-avatar').textContent = initials(state.user.display_name);
    $('my-avatar').style.background = state.user.avatar_color;
    $('my-name').textContent = state.user.display_name;
    $('my-phone').textContent = state.user.phone || state.user.email || '';

    connectWebSocket();
    loadConversations();
    api('/api/ice-servers').then(d => { if (d.iceServers) ICE_SERVERS = { iceServers: d.iceServers, iceCandidatePoolSize: 10 }; }).catch(() => {});

    // Auto-connect pending invite if present
    const pendingInvite = localStorage.getItem('cipherchat_pending_invite');
    if (pendingInvite) {
      localStorage.removeItem('cipherchat_pending_invite');
      api('/api/contacts', { method: 'POST', body: { query: pendingInvite, source: 'invite' } })
        .then(res => openChat(res.contact))
        .catch(() => {});
    }
  }

  function logout() {
    localStorage.removeItem('cipherchat_token');
    state.token = null;
    state.user = null;
    state.activePeer = null;
    state.activeGroup = null;
    if (state.ws) state.ws.close();
    $('profile-modal').classList.add('hidden');
    $('app-screen').classList.add('hidden');
    $('auth-screen').classList.remove('hidden');
  }

  // --- Auth Flow ---
  let pendingTarget = '';
  let pendingAuthMode = 'password'; // 'password' | 'email' | 'phone' | 'totp'
  let passwordMode = 'login'; // 'login' | 'register'

  $('pw-mode-login').addEventListener('click', () => {
    passwordMode = 'login';
    $('pw-mode-login').classList.add('active');
    $('pw-mode-register').classList.remove('active');
    $('pw-name-wrap').classList.add('hidden');
    $('pw-submit-btn').textContent = 'Sign In Securely';
  });

  $('pw-mode-register').addEventListener('click', () => {
    passwordMode = 'register';
    $('pw-mode-register').classList.add('active');
    $('pw-mode-login').classList.remove('active');
    $('pw-name-wrap').classList.remove('hidden');
    $('pw-submit-btn').textContent = 'Create Account & Generate Keys';
  });

  $('password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('auth-error').classList.add('hidden');
    const identifier = $('pw-identifier').value.trim();
    const password = $('pw-password').value;
    const displayName = $('pw-name').value.trim();
    $('pw-submit-btn').disabled = true;
    try {
      const keys = await CipherCrypto.getOrCreateKeys(identifier.toLowerCase());
      const endpoint = passwordMode === 'register' ? '/api/auth/password/register' : '/api/auth/password/login';
      const res = await api(endpoint, {
        method: 'POST',
        body: { identifier, password, displayName, publicKey: keys.publicKeyStr }
      });
      state.token = res.token;
      state.user = res.user;
      state.keys = keys;
      localStorage.setItem('cipherchat_token', res.token);
      enterApp();
    } catch (err) {
      $('auth-error').textContent = err.message;
      $('auth-error').classList.remove('hidden');
    } finally {
      $('pw-submit-btn').disabled = false;
    }
  });

  document.querySelectorAll('#auth-method-tabs .seg-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      pendingAuthMode = btn.dataset.method;
      document.querySelectorAll('#auth-method-tabs .seg-btn').forEach(b => b.classList.toggle('active', b === btn));
      $('password-form').classList.toggle('hidden', pendingAuthMode !== 'password');
      $('email-form').classList.toggle('hidden', pendingAuthMode !== 'email');
      $('phone-form').classList.toggle('hidden', pendingAuthMode !== 'phone');
      $('totp-form').classList.toggle('hidden', pendingAuthMode !== 'totp');
      $('otp-form').classList.add('hidden');
      $('auth-error').classList.add('hidden');
    });
  });

  $('totp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('auth-error').classList.add('hidden');
    const identifier = $('totp-identifier').value.trim();
    const code = $('totp-code').value.trim();
    $('totp-login-btn').disabled = true;
    try {
      const keys = await CipherCrypto.getOrCreateKeys(identifier);
      const res = await api('/api/auth/totp/login', {
        method: 'POST',
        body: { identifier, code, publicKey: keys.publicKeyStr }
      });
      state.token = res.token;
      state.user = res.user;
      state.keys = keys;
      localStorage.setItem('cipherchat_token', res.token);
      enterApp();
    } catch (err) {
      $('auth-error').textContent = err.message;
      $('auth-error').classList.remove('hidden');
    } finally {
      $('totp-login-btn').disabled = false;
    }
  });

  $('email-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('auth-error').classList.add('hidden');
    const email = $('email-input').value.trim();
    $('send-email-otp-btn').disabled = true;
    $('send-email-otp-btn').textContent = 'Sending Email...';
    try {
      const res = await api('/api/auth/send-email-otp', {
        method: 'POST',
        body: { email }
      });
      pendingTarget = res.email;
      pendingAuthMode = 'email';
      $('otp-channel-label').textContent = 'email';
      $('otp-target-phone').textContent = pendingTarget;
      if (res.devCode) {
        $('dev-otp-hint').textContent = `Free Local Dev Code: ${res.devCode}`;
        $('dev-otp-hint').classList.remove('hidden');
      } else {
        $('dev-otp-hint').classList.add('hidden');
      }
      $('email-form').classList.add('hidden');
      $('otp-form').classList.remove('hidden');
      $('otp-code').focus();
    } catch (err) {
      $('auth-error').textContent = err.message;
      $('auth-error').classList.remove('hidden');
    } finally {
      $('send-email-otp-btn').disabled = false;
      $('send-email-otp-btn').textContent = 'Send Email Verification Code';
    }
  });

  $('phone-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('auth-error').classList.add('hidden');
    const code = $('country-code').value;
    const rawNum = $('phone-number').value.replace(/[\s\-().]/g, '');
    const fullPhone = rawNum.startsWith('+') ? rawNum : `${code}${rawNum}`;

    $('send-otp-btn').disabled = true;
    $('send-otp-btn').textContent = 'Sending SMS...';
    try {
      const res = await api('/api/auth/send-otp', {
        method: 'POST',
        body: { phone: fullPhone }
      });
      pendingTarget = res.phone;
      pendingAuthMode = 'phone';
      $('otp-channel-label').textContent = 'SMS';
      $('otp-target-phone').textContent = pendingTarget;
      if (res.devCode) {
        $('dev-otp-hint').textContent = `Free Local Dev Code: ${res.devCode}`;
        $('dev-otp-hint').classList.remove('hidden');
      } else {
        $('dev-otp-hint').classList.add('hidden');
      }
      $('phone-form').classList.add('hidden');
      $('otp-form').classList.remove('hidden');
      $('otp-code').focus();
    } catch (err) {
      $('auth-error').textContent = err.message;
      $('auth-error').classList.remove('hidden');
    } finally {
      $('send-otp-btn').disabled = false;
      $('send-otp-btn').textContent = 'Send SMS Verification Code';
    }
  });

  $('back-to-phone-btn').addEventListener('click', () => {
    $('otp-form').classList.add('hidden');
    $('email-form').classList.toggle('hidden', pendingAuthMode !== 'email');
    $('phone-form').classList.toggle('hidden', pendingAuthMode !== 'phone');
    $('auth-error').classList.add('hidden');
  });

  $('otp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('auth-error').classList.add('hidden');
    $('verify-otp-btn').disabled = true;
    $('verify-otp-btn').textContent = 'Verifying & Generating E2EE Keys...';

    try {
      const keys = await CipherCrypto.getOrCreateKeys(pendingTarget);
      const endpoint = pendingAuthMode === 'email' ? '/api/auth/verify-email-otp' : '/api/auth/verify-otp';
      const body = pendingAuthMode === 'email'
        ? { email: pendingTarget, code: $('otp-code').value.trim(), displayName: $('display-name').value.trim(), publicKey: keys.publicKeyStr }
        : { phone: pendingTarget, code: $('otp-code').value.trim(), displayName: $('display-name').value.trim(), publicKey: keys.publicKeyStr };

      const res = await api(endpoint, { method: 'POST', body });
      state.token = res.token;
      state.user = res.user;
      state.keys = keys;
      localStorage.setItem('cipherchat_token', res.token);
      enterApp();
    } catch (err) {
      $('auth-error').textContent = err.message;
      $('auth-error').classList.remove('hidden');
    } finally {
      $('verify-otp-btn').disabled = false;
      $('verify-otp-btn').textContent = 'Verify & Generate Keys';
    }
  });

  // --- WebSocket ---
  function connectWebSocket() {
    if (!state.token) return;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${location.host}/ws?token=${encodeURIComponent(state.token)}`);
    state.ws = ws;

    ws.onopen = () => {
      flushOutbox();
    };

    ws.onmessage = async (event) => {
      const data = JSON.parse(event.data);
      switch (data.type) {
        case 'presence': {
          const conv = state.conversations.find(c => c.peer.id === data.userId);
          if (conv) {
            conv.peer.online = data.online;
            conv.peer.last_seen = data.lastSeen;
            renderConversations();
          }
          if (state.activePeer && state.activePeer.id === data.userId) {
            state.activePeer.online = data.online;
            state.activePeer.last_seen = data.lastSeen;
            updatePeerStatus();
          }
          break;
        }
        case 'chat:ack': {
          const m = data.message;
          if (state.activePeer && m.recipient_id === state.activePeer.id) {
            const existing = state.messages.find(x => x.clientMsgId && x.clientMsgId === m.clientMsgId);
            if (existing) {
              existing.id = m.id;
              existing.status = m.status;
              existing.created_at = m.created_at;
              savePlainCache(m.id, existing.plaintext);
              renderMessages();
            } else {
              await appendIncomingOrSavedMessage(m, state.activePeer);
            }
          }
          loadConversations();
          break;
        }
        case 'chat:message': {
          const { message, sender } = data;
          if (state.activePeer && sender.id === state.activePeer.id) {
            state.activePeer.public_key = sender.public_key;
            await appendIncomingOrSavedMessage(message, sender);
            wsSend({ type: 'chat:read', peerId: sender.id });
          }
          loadConversations();
          break;
        }
        case 'chat:status': {
          for (const m of state.messages) {
            if (data.messageIds.includes(m.id)) {
              m.status = data.status;
            }
          }
          renderMessages();
          loadConversations();
          break;
        }
        case 'chat:typing': {
          if (state.activePeer && data.userId === state.activePeer.id) {
            state.peerTyping = data.isTyping;
            updatePeerStatus();
          }
          break;
        }
        case 'chat:recording': {
          if (state.activePeer && data.userId === state.activePeer.id) {
            state.peerRecording = data.isRecording;
            updatePeerStatus();
          }
          break;
        }
        case 'chat:edit': {
          const target = state.messages.find(m => m.id === data.messageId);
          if (target && state.activePeer) {
            if (state.editingMsgId && state.activePeer) {
      const editId = state.editingMsgId;
      state.editingMsgId = null;
      const aesKey = await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, state.activePeer.public_key);
      const { ciphertext, iv } = await CipherCrypto.encryptText(aesKey, text);
      wsSend({ type: 'chat:edit', messageId: editId, ciphertext, iv });
      return;
    }

    const aesKey = await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, state.activePeer.public_key);
            target.plaintext = await safeDecrypt(aesKey, data.ciphertext, data.iv, target.id);
            target.edited_at = data.editedAt;
            renderMessages();
          }
          break;
        }
        case 'chat:delete': {
          const target = state.messages.find(m => m.id === data.messageId);
          if (target) {
            target.deleted_at = data.deletedAt;
            target.plaintext = '🚫 This message was deleted';
            target.file_id = null;
            renderMessages();
          }
          break;
        }
        case 'chat:blocked': {
          alert('Cannot send message: user is blocked.');
          break;
        }
        case 'chat:react': {
          const target = state.messages.find(m => m.id === data.messageId);
          if (target) {
            target.reactions = data.reactions;
            renderMessages();
          }
          break;
        }
        case 'group:message': {
          const gm = data.message;
          if (state.activeGroup && gm.group_id === state.activeGroup.id) {
            const gKey = await importGroupKey(state.activeGroup.group_key_b64);
            const plain = await CipherCrypto.decryptText(gKey, gm.ciphertext, gm.iv);
            state.messages.push({ ...gm, plaintext: plain, reactions: {} });
            renderMessages();
            scrollToBottom();
          }
          loadConversations();
          break;
        }
        // WebRTC Signaling
        case 'call:offer':
          handleIncomingCall(data);
          break;
        case 'call:answer':
          handleCallAnswer(data);
          break;
        case 'call:ice':
          handleRemoteIce(data);
          break;
        case 'call:reject':
          endCallUI('Call declined');
          break;
        case 'call:hangup':
          endCallUI('Call ended');
          break;
        case 'call:unavailable':
          endCallUI('User is offline');
          break;
        case 'group:call-join':
          handleGroupCallJoin(data);
          break;
        case 'group:call-signal':
          handleGroupCallSignal(data);
          break;
        case 'group:call-leave':
          removeGroupPeerTile(data.fromUserId);
          break;
      }
    };

    ws.onclose = () => {
      if (state.token) {
        setTimeout(connectWebSocket, 2500);
      }
    };
  }

  function wsSend(obj) {
    if (state.ws && state.ws.readyState === 1) {
      state.ws.send(JSON.stringify(obj));
      return true;
    }
    if (obj.type === 'chat:send' && state.user) {
      const key = `cipherchat_outbox_${state.user.id}`;
      const queue = JSON.parse(localStorage.getItem(key) || '[]');
      queue.push(obj);
      localStorage.setItem(key, JSON.stringify(queue));
    }
    return false;
  }

  function flushOutbox() {
    if (!state.user || !state.ws || state.ws.readyState !== 1) return;
    const key = `cipherchat_outbox_${state.user.id}`;
    const queue = JSON.parse(localStorage.getItem(key) || '[]');
    if (!queue.length) return;
    localStorage.removeItem(key);
    for (const item of queue) {
      state.ws.send(JSON.stringify(item));
    }
  }

  async function importGroupKey(b64) {
    const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  function getPlainCache() {
    if (!state.user) return {};
    try {
      return JSON.parse(localStorage.getItem(`cipherchat_plain_${state.user.id}`) || '{}');
    } catch { return {}; }
  }

  function savePlainCache(msgId, plaintext) {
    if (!state.user || !msgId || !plaintext) return;
    const cache = getPlainCache();
    cache[msgId] = plaintext;
    const keys = Object.keys(cache);
    if (keys.length > 500) {
      for (const k of keys.slice(0, keys.length - 500)) delete cache[k];
    }
    localStorage.setItem(`cipherchat_plain_${state.user.id}`, JSON.stringify(cache));
  }

  async function safeDecrypt(keyEntry, ciphertext, iv, msgId) {
    const plain = await CipherCrypto.decryptText(keyEntry, ciphertext, iv);
    if (plain !== null) {
      if (msgId) savePlainCache(msgId, plain);
      return plain;
    }
    const cached = msgId ? getPlainCache()[msgId] : null;
    return cached || '🔒 [Encrypted with a previous session key]';
  }

  function getPinnedSet() {
    if (!state.user) return new Set();
    return new Set(JSON.parse(localStorage.getItem(`cipherchat_pinned_${state.user.id}`) || '[]'));
  }

  function togglePinChat(peerId) {
    if (!state.user) return;
    const set = getPinnedSet();
    if (set.has(peerId)) set.delete(peerId);
    else set.add(peerId);
    localStorage.setItem(`cipherchat_pinned_${state.user.id}`, JSON.stringify([...set]));
    renderConversations();
  }

  function getStarredMap() {
    if (!state.user) return {};
    return JSON.parse(localStorage.getItem(`cipherchat_starred_${state.user.id}`) || '{}');
  }

  function toggleStarMessage(msg) {
    if (!state.user || !msg?.id) return;
    const map = getStarredMap();
    if (map[msg.id]) delete map[msg.id];
    else map[msg.id] = { id: msg.id, text: msg.plaintext, peer: state.activePeer?.display_name || state.activeGroup?.name || '', at: msg.created_at };
    localStorage.setItem(`cipherchat_starred_${state.user.id}`, JSON.stringify(map));
    renderMessages();
  }
  async function loadConversations() {
    try {
      const [{ conversations }, { groups }] = await Promise.all([
        api('/api/conversations'),
        api('/api/groups')
      ]);
      state.groups = groups || [];

      // If no conversations yet, show CipherBot from saved contacts so user has someone to talk to immediately!
      if (conversations.length === 0) {
        const { contacts } = await api('/api/contacts').catch(() => ({ contacts: [] }));
        for (const ct of contacts) {
          conversations.push({
            peer: ct,
            lastMessage: null,
            lastPreview: ct.about || 'Tap to start an E2EE chat',
            unreadCount: 0
          });
        }
      }

      for (const c of conversations) {
        if (c.lastMessage) {
          const aesKey = await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, c.peer.public_key);
          if (c.lastMessage.msg_type === 'text') {
            c.lastPreview = await safeDecrypt(aesKey, c.lastMessage.ciphertext, c.lastMessage.iv, c.lastMessage.id);
          } else if (c.lastMessage.msg_type === 'audio') {
            c.lastPreview = '🎙️ Voice note';
          } else if (c.lastMessage.msg_type === 'image') {
            c.lastPreview = '📷 Encrypted photo';
          } else {
            c.lastPreview = '📄 Encrypted document';
          }
        }
      }
      state.conversations = conversations;
      renderConversations();
    } catch { /* ignore */ }
  }

  function renderConversations() {
    const query = $('chat-search').value.trim().toLowerCase();
    const list = $('conversation-list');
    list.innerHTML = '';

    const filtered = state.conversations.filter(c =>
      c.peer.display_name.toLowerCase().includes(query) ||
      c.peer.phone.includes(query)
    );

    const totalUnread = state.conversations.reduce((sum, c) => sum + (c.unreadCount || 0), 0);
    document.title = totalUnread > 0 ? `(${totalUnread}) CipherChat` : 'CipherChat — End-to-End Encrypted Messaging';

    if (filtered.length === 0 && state.groups.length === 0) {
      list.innerHTML = `<div style="padding:24px;text-align:center;color:var(--text-secondary);font-size:13px;">No conversations yet. Click 💬 to start an encrypted chat.</div>`;
      return;
    }

    for (const g of state.groups) {
      if (query && !g.name.toLowerCase().includes(query)) continue;
      const gel = document.createElement('div');
      gel.className = `conv-item ${state.activeGroup?.id === g.id ? 'active' : ''}`;
      gel.innerHTML = `
        <div class="avatar" style="background:${g.avatar_color}">👥</div>
        <div class="conv-meta">
          <div class="conv-top">
            <span class="conv-name">${escapeHtml(g.name)}</span>
            <span class="conv-time">${g.member_count} members</span>
          </div>
          <div class="conv-bottom">
            <span class="conv-preview">🔒 Encrypted Group Chat</span>
          </div>
        </div>
      `;
      gel.addEventListener('click', () => openGroupChat(g));
      list.appendChild(gel);
    }

    for (const c of filtered) {
      const el = document.createElement('div');
      el.className = `conv-item ${state.activePeer?.id === c.peer.id ? 'active' : ''}`;
      el.innerHTML = `
        <div class="avatar" style="background:${c.peer.avatar_color}">
          ${initials(c.peer.display_name)}
          ${c.peer.online ? '<span class="online-dot"></span>' : ''}
        </div>
        <div class="conv-meta">
          <div class="conv-top">
            <span class="conv-name">${escapeHtml(c.peer.display_name)}</span>
            <span class="conv-time">${c.lastMessage ? formatTime(c.lastMessage.created_at) : ''}</span>
          </div>
          <div class="conv-bottom">
            <span class="conv-preview">${escapeHtml(c.lastPreview || c.peer.phone)}</span>
            ${c.unreadCount > 0 ? `<span class="unread-badge">${c.unreadCount}</span>` : ''}
          </div>
        </div>
      `;
      el.addEventListener('click', () => openChat(c.peer));
      list.appendChild(el);
    }
  }

  async function openChat(peer) {
    state.activeGroup = null;
    state.activePeer = peer;
    if (peer.id !== 'cipherbot-system' && (peer.phone || peer.email)) {
      try {
        const fresh = await api(`/api/users/lookup?query=${encodeURIComponent(peer.phone || peer.email)}`);
        if (fresh.user) {
          peer.public_key = fresh.user.public_key;
          peer.online = fresh.user.online;
          peer.last_seen = fresh.user.last_seen;
        }
      } catch { /* ignore */ }
    }
    state.peerTyping = false;
    state.replyTo = null;
    $('reply-bar').classList.add('hidden');

    $('app-screen').classList.add('in-chat');
    $('empty-chat').classList.add('hidden');
    $('active-chat').classList.remove('hidden');

    $('peer-avatar').textContent = initials(peer.display_name);
    $('peer-avatar').style.background = peer.avatar_color;
    $('peer-name').textContent = peer.display_name;
    $('group-info-btn').classList.add('hidden');
    $('safety-info-btn').classList.remove('hidden');
    updatePeerStatus();
    renderConversations();

    const { messages } = await api(`/api/messages/${peer.id}`);
    const aesKey = await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, peer.public_key);

    const decrypted = [];
    for (const m of messages) {
      const plain = await safeDecrypt(aesKey, m.ciphertext, m.iv, m.id);
      decrypted.push({ ...m, plaintext: plain });
    }
    state.messages = decrypted;
    renderMessages();
    scrollToBottom();

    wsSend({ type: 'chat:read', peerId: peer.id });
    loadConversations();
  }

  async function openGroupChat(group) {
    state.activePeer = null;
    state.activeGroup = group;
    state.replyTo = null;
    $('reply-bar').classList.add('hidden');
    $('app-screen').classList.add('in-chat');
    $('empty-chat').classList.add('hidden');
    $('active-chat').classList.remove('hidden');

    $('peer-avatar').textContent = '👥';
    $('peer-avatar').style.background = group.avatar_color;
    $('peer-name').textContent = group.name;
    $('peer-status').textContent = `${group.member_count || ''} members • AES-256-GCM Group`;
    $('peer-status').style.color = 'var(--accent)';
    $('group-info-btn').classList.remove('hidden');
    $('safety-info-btn').classList.add('hidden');
    renderConversations();

    const { messages } = await api(`/api/groups/${group.id}/messages`);
    const gKey = await importGroupKey(group.group_key_b64);
    const decrypted = [];
    for (const m of messages) {
      const plain = await CipherCrypto.decryptText(gKey, m.ciphertext, m.iv);
      decrypted.push({ ...m, plaintext: plain, reactions: {} });
    }
    state.messages = decrypted;
    renderMessages();
    scrollToBottom();
  }

  async function appendIncomingOrSavedMessage(m, peer) {
    const aesKey = await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, peer.public_key);
    const plaintext = await safeDecrypt(aesKey, m.ciphertext, m.iv, m.id);
    state.messages.push({ ...m, plaintext });
    renderMessages();
    scrollToBottom();
  }

  function updatePeerStatus() {
    if (!state.activePeer) return;
    if (state.peerRecording) {
      $('peer-status').textContent = '🎙️ recording audio...';
      $('peer-status').style.color = 'var(--accent)';
    } else if (state.peerTyping) {
      $('peer-status').textContent = 'typing...';
      $('peer-status').style.color = 'var(--accent)';
    } else if (state.activePeer.online) {
      $('peer-status').textContent = 'online';
      $('peer-status').style.color = '#22c55e';
    } else {
      $('peer-status').textContent = `last seen ${formatTime(state.activePeer.last_seen)}`;
      $('peer-status').style.color = 'var(--text-secondary)';
    }
  }

  function renderMessages() {
    const feed = $('message-feed');
    feed.innerHTML = '';
    const searchFilter = ($('in-chat-search-input')?.value || '').trim().toLowerCase();
    const starredMap = getStarredMap();

    for (const m of state.messages) {
      if (searchFilter && !(m.plaintext || '').toLowerCase().includes(searchFilter)) continue;
      const isOut = m.sender_id === state.user.id;
      const row = document.createElement('div');
      row.className = `msg-row ${isOut ? 'out' : 'in'}`;

      // Reply quote
      let quoteHtml = '';
      if (m.reply_to_id && !m.deleted_at) {
        const quoted = state.messages.find(x => x.id === m.reply_to_id);
        if (quoted) {
          quoteHtml = `<div class="msg-quote">${escapeHtml(quoted.plaintext.slice(0, 80))}</div>`;
        }
      }

      // Body by msg_type
      const senderTag = (state.activeGroup && !isOut && m.sender_name && !m.deleted_at)
        ? `<div style="font-size:11px;font-weight:600;color:${m.sender_color || 'var(--accent)'};margin-bottom:3px;">${escapeHtml(m.sender_name)}</div>`
        : '';
      let bodyHtml = '';
      if (m.deleted_at) {
        bodyHtml = `<div style="font-style:italic;opacity:0.65;">🚫 This message was deleted</div>`;
      } else if (m.msg_type === 'text') {
        bodyHtml = `<div>${escapeHtml(m.plaintext)}</div>`;
      } else if (m.msg_type === 'audio') {
        bodyHtml = `<div class="media-slot" data-file-id="${m.file_id}" data-kind="audio">🎙️ Decrypting voice note...</div>`;
      } else if (m.msg_type === 'image') {
        bodyHtml = `<div class="media-slot" data-file-id="${m.file_id}" data-kind="image">📷 Decrypting image...</div>`;
      } else if (m.msg_type === 'video') {
        bodyHtml = `<div class="media-slot" data-file-id="${m.file_id}" data-kind="video">🎬 Decrypting video...</div>`;
      } else {
        bodyHtml = `<div class="media-slot" data-file-id="${m.file_id}" data-kind="file">📄 Decrypting document...</div>`;
      }
      bodyHtml = senderTag + bodyHtml;

      const ticks = isOut
        ? `<span class="msg-ticks ${m.status === 'read' ? 'read' : ''}">${m.status === 'sent' ? '✓' : '✓✓'}</span>`
        : '';
      const timerBadge = m.expires_at ? '<span title="Disappearing Message">⏱️</span>' : '';
      const editedBadge = m.edited_at ? '<span style="opacity:0.7;">(edited)</span>' : '';
      const starBadge = starredMap[m.id] ? '<span>⭐</span>' : '';

      // Reactions
      const reactionEntries = Object.values(m.reactions || {});
      const counts = {};
      for (const r of reactionEntries) counts[r] = (counts[r] || 0) + 1;
      const reactionsHtml = Object.keys(counts).length
        ? `<div class="msg-reactions">${Object.entries(counts).map(([em, cnt]) =>
            `<span class="reaction-pill" data-msg-id="${m.id}" data-emoji="${em}">${em} ${cnt > 1 ? cnt : ''}</span>`
          ).join('')}</div>`
        : '';

      const quickBar = window.CIPHER_QUICK_REACTIONS.map(em =>
        `<button class="quick-react-btn" data-msg-id="${m.id}" data-emoji="${em}">${em}</button>`
      ).join('');

      const extraActions = m.deleted_at ? '' : `
        <button class="reply-msg-btn" data-msg-id="${m.id}" title="Reply">↩️</button>
        <button class="star-msg-btn" data-msg-id="${m.id}" title="Star">⭐</button>
        <button class="fwd-msg-btn" data-msg-id="${m.id}" title="Forward">↪️</button>
        ${isOut && m.msg_type === 'text' && !state.activeGroup ? `<button class="edit-msg-btn" data-msg-id="${m.id}" title="Edit">✏️</button>` : ''}
        ${isOut && !state.activeGroup ? `<button class="del-msg-btn" data-msg-id="${m.id}" title="Delete for Everyone">🗑️</button>` : ''}
      `;

      row.innerHTML = `
        <div class="msg-hover-actions">
          ${quickBar}
          ${extraActions}
        </div>
        <div class="msg-bubble">
          ${quoteHtml}
          ${bodyHtml}
          <div class="msg-footer">
            ${starBadge}
            ${editedBadge}
            ${timerBadge}
            <span>${formatTime(m.created_at)}</span>
            ${ticks}
          </div>
        </div>
        ${reactionsHtml}
      `;

      // Swipe-to-Reply on mobile touchscreens
      let touchStartX = 0;
      row.addEventListener('touchstart', (e) => { touchStartX = e.touches[0].clientX; }, { passive: true });
      row.addEventListener('touchend', (e) => {
        const dx = e.changedTouches[0].clientX - touchStartX;
        if (dx > 55 && !m.deleted_at) {
          state.replyTo = m;
          state.editingMsgId = null;
          $('reply-author').textContent = m.sender_id === state.user.id ? 'You' : (state.activePeer?.display_name || m.sender_name || 'Message');
          $('reply-snippet').textContent = (m.plaintext || '').slice(0, 80);
          $('reply-bar').classList.remove('hidden');
          $('message-input').focus();
        }
      }, { passive: true });

      feed.appendChild(row);
    }

    // Hydrate encrypted media slots
    feed.querySelectorAll('.media-slot').forEach(hydrateEncryptedMedia);

    // Bind reaction & reply buttons
    feed.querySelectorAll('.quick-react-btn, .reaction-pill').forEach(btn => {
      btn.addEventListener('click', () => {
        wsSend({ type: 'chat:react', messageId: btn.dataset.msgId, emoji: btn.dataset.emoji });
      });
    });

    feed.querySelectorAll('.reply-msg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const target = state.messages.find(m => m.id === btn.dataset.msgId);
        if (!target) return;
        state.replyTo = target;
        state.editingMsgId = null;
        $('reply-author').textContent = target.sender_id === state.user.id ? 'You' : state.activePeer.display_name;
        $('reply-snippet').textContent = target.plaintext.slice(0, 80);
        $('reply-bar').classList.remove('hidden');
        $('message-input').focus();
      });
    });

    feed.querySelectorAll('.star-msg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const target = state.messages.find(m => m.id === btn.dataset.msgId);
        if (target) toggleStarMessage(target);
      });
    });

    feed.querySelectorAll('.edit-msg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const target = state.messages.find(m => m.id === btn.dataset.msgId);
        if (!target) return;
        state.editingMsgId = target.id;
        state.replyTo = null;
        $('reply-author').textContent = 'Editing message';
        $('reply-snippet').textContent = target.plaintext.slice(0, 80);
        $('reply-bar').classList.remove('hidden');
        $('message-input').value = target.plaintext;
        $('message-input').focus();
      });
    });

    feed.querySelectorAll('.del-msg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        if (confirm('Delete this message for everyone?')) {
          wsSend({ type: 'chat:delete', messageId: btn.dataset.msgId });
        }
      });
    });

    feed.querySelectorAll('.fwd-msg-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const target = state.messages.find(m => m.id === btn.dataset.msgId);
        if (!target) return;
        state.forwardingMsg = target;
        const list = $('forward-contacts-list');
        list.innerHTML = '';
        const { contacts } = await api('/api/contacts').catch(() => ({ contacts: [] }));
        for (const c of contacts) {
          const item = document.createElement('button');
          item.type = 'button';
          item.className = 'btn-secondary';
          item.style.textAlign = 'left';
          item.textContent = `↪️ ${c.nickname} (${c.phone || c.email || ''})`;
          item.addEventListener('click', async () => {
            const aesKey = await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, c.public_key);
            const { ciphertext, iv } = await CipherCrypto.encryptText(aesKey, target.plaintext);
            wsSend({ type: 'chat:send', clientMsgId: `fwd_${Date.now()}`, recipientId: c.id, msgType: 'text', ciphertext, iv });
            $('forward-modal').classList.add('hidden');
            await openChat(c);
          });
          list.appendChild(item);
        }
        $('forward-modal').classList.remove('hidden');
      });
    });
  }

  const decryptedFileCache = new Map();

  async function hydrateEncryptedMedia(slot) {
    const fileId = slot.dataset.fileId;
    const kind = slot.dataset.kind;
    if (!fileId || (!state.activePeer && !state.activeGroup)) return;

    try {
      let cached = decryptedFileCache.get(fileId);
      if (!cached) {
        const fileData = await api(`/api/files/${fileId}`);
        const aesKey = state.activeGroup
          ? await importGroupKey(state.activeGroup.group_key_b64)
          : await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, state.activePeer.public_key);
        const metaStr = await CipherCrypto.decryptText(aesKey, fileData.encryptedMeta, fileData.metaIv);
        const meta = JSON.parse(metaStr);
        const plainBuf = await CipherCrypto.decryptBytes(aesKey, fileData.encryptedData, fileData.fileIv);
        const blob = new Blob([plainBuf], { type: meta.mimeType || 'application/octet-stream' });
        const url = URL.createObjectURL(blob);
        cached = { meta, url };
        decryptedFileCache.set(fileId, cached);
      }

      if (kind === 'audio') {
        slot.innerHTML = `
          <div style="display:flex;align-items:center;gap:6px;">
            <audio class="voice-player" controls src="${cached.url}"></audio>
            <a class="icon-btn" href="${cached.url}" download="${escapeHtml(cached.meta.name)}" title="Save Voice Note Locally">💾</a>
          </div>
        `;
      } else if (kind === 'image') {
        slot.innerHTML = `<a href="${cached.url}" download="${escapeHtml(cached.meta.name)}"><img class="msg-image" src="${cached.url}" alt="${escapeHtml(cached.meta.name)}" /></a>`;
      } else if (kind === 'video') {
        slot.innerHTML = `<video class="msg-image" controls src="${cached.url}"></video>`;
      } else {
        slot.innerHTML = `
          <div class="file-card">
            <span style="font-size:24px;">📄</span>
            <div class="file-card-info">
              <div class="file-name">${escapeHtml(cached.meta.name)}</div>
              <div class="file-size">${formatBytes(cached.meta.size)} • 🔒 Encrypted</div>
            </div>
            <a class="icon-btn" href="${cached.url}" download="${escapeHtml(cached.meta.name)}" title="Download">⬇️</a>
          </div>
        `;
      }
    } catch {
      slot.textContent = '[Unable to decrypt attachment]';
    }
  }

  function scrollToBottom() {
    const feed = $('message-feed');
    feed.scrollTop = feed.scrollHeight;
  }

  // --- Sending Text, Files & Voice Notes ---
  async function sendTextMessage() {
    const input = $('message-input');
    const text = input.value.trim();
    if (!text || (!state.activePeer && !state.activeGroup)) return;

    input.value = '';
    $('emoji-picker').classList.add('hidden');
    const replyToId = state.replyTo ? state.replyTo.id : null;
    state.replyTo = null;
    $('reply-bar').classList.add('hidden');

    if (state.activeGroup) {
      const gKey = await importGroupKey(state.activeGroup.group_key_b64);
      const { ciphertext, iv } = await CipherCrypto.encryptText(gKey, text);
      wsSend({
        type: 'group:send',
        groupId: state.activeGroup.id,
        msgType: 'text',
        ciphertext,
        iv
      });
      return;
    }

    if (state.editingMsgId && state.activePeer) {
      const editId = state.editingMsgId;
      state.editingMsgId = null;
      const aesKey = await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, state.activePeer.public_key);
      const { ciphertext, iv } = await CipherCrypto.encryptText(aesKey, text);
      wsSend({ type: 'chat:edit', messageId: editId, ciphertext, iv });
      return;
    }

    const aesKey = await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, state.activePeer.public_key);
    const { ciphertext, iv } = await CipherCrypto.encryptText(aesKey, text);
    const clientMsgId = `cli_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

    state.messages.push({
      id: clientMsgId,
      clientMsgId,
      sender_id: state.user.id,
      recipient_id: state.activePeer.id,
      msg_type: 'text',
      plaintext: text,
      reply_to_id: replyToId,
      reactions: {},
      status: 'sent',
      created_at: Date.now()
    });
    renderMessages();
    scrollToBottom();

    const expiresInMs = Number($('disappear-select')?.value || 0);
    wsSend({
      type: 'chat:send',
      clientMsgId,
      recipientId: state.activePeer.id,
      msgType: 'text',
      ciphertext,
      iv,
      replyToId,
      expiresInMs: expiresInMs > 0 ? expiresInMs : undefined
    });
    wsSend({ type: 'chat:typing', recipientId: state.activePeer.id, isTyping: false });
  }

  async function sendEncryptedFile(fileOrBlob, msgType, fileName, mimeType) {
    if (!state.activePeer && !state.activeGroup) return;
    const aesKey = state.activeGroup
      ? await importGroupKey(state.activeGroup.group_key_b64)
      : await CipherCrypto.deriveSharedAesKey(state.keys.privateKeyObj, state.activePeer.public_key);

    const buf = await fileOrBlob.arrayBuffer();
    const { encryptedBuffer, iv: fileIv } = await CipherCrypto.encryptBytes(aesKey, buf);

    const metaJson = JSON.stringify({
      name: fileName,
      mimeType: mimeType || 'application/octet-stream',
      size: buf.byteLength
    });
    const { ciphertext: encryptedMeta, iv: metaIv } = await CipherCrypto.encryptText(aesKey, metaJson);

    const formData = new FormData();
    formData.append('file', new Blob([encryptedBuffer]), 'encrypted.bin');
    formData.append('encryptedMeta', encryptedMeta);
    formData.append('metaIv', metaIv);
    formData.append('fileIv', fileIv);

    const { fileId } = await api('/api/files', { method: 'POST', body: formData });

    const label = msgType === 'audio' ? '🎙️ Voice note' : msgType === 'image' ? `📷 ${fileName}` : `📄 ${fileName}`;
    const { ciphertext, iv } = await CipherCrypto.encryptText(aesKey, label);
    const clientMsgId = `cli_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

    if (state.activeGroup) {
      wsSend({
        type: 'group:send',
        groupId: state.activeGroup.id,
        msgType,
        ciphertext,
        iv,
        fileId
      });
    } else {
      wsSend({
        type: 'chat:send',
        clientMsgId,
        recipientId: state.activePeer.id,
        msgType,
        ciphertext,
        iv,
        fileId
      });
    }
  }

  // --- Voice Note Recording + Live Waveform ---
  let waveAnimId = null;
  let recAudioCtx = null;

  async function startVoiceRecording() {
    if (!state.activePeer && !state.activeGroup) return;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const mr = new MediaRecorder(stream);
      state.mediaRecorder = mr;
      state.audioChunks = [];
      state.recSeconds = 0;

      if (state.activePeer) wsSend({ type: 'chat:recording', recipientId: state.activePeer.id, isRecording: true });

      // Live canvas waveform
      const canvas = $('rec-waveform');
      if (canvas && (window.AudioContext || window.webkitAudioContext)) {
        recAudioCtx = new (window.AudioContext || window.webkitAudioContext)();
        const src = recAudioCtx.createMediaStreamSource(stream);
        const analyser = recAudioCtx.createAnalyser();
        analyser.fftSize = 32;
        src.connect(analyser);
        const dataArr = new Uint8Array(analyser.frequencyBinCount);
        const ctx = canvas.getContext('2d');
        const draw = () => {
          waveAnimId = requestAnimationFrame(draw);
          analyser.getByteFrequencyData(dataArr);
          ctx.clearRect(0, 0, canvas.width, canvas.height);
          const barW = canvas.width / dataArr.length;
          for (let i = 0; i < dataArr.length; i++) {
            const h = Math.max(3, (dataArr[i] / 255) * canvas.height);
            ctx.fillStyle = '#00a884';
            ctx.fillRect(i * barW + 1, (canvas.height - h) / 2, Math.max(2, barW - 2), h);
          }
        };
        draw();
      }

      mr.ondataavailable = (e) => {
        if (e.data.size > 0) state.audioChunks.push(e.data);
      };

      mr.start();
      $('composer-normal').classList.add('hidden');
      $('composer-recording').classList.remove('hidden');
      $('rec-timer').textContent = '0:00';

      state.recInterval = setInterval(() => {
        state.recSeconds++;
        const m = Math.floor(state.recSeconds / 60);
        const s = String(state.recSeconds % 60).padStart(2, '0');
        $('rec-timer').textContent = `${m}:${s}`;
      }, 1000);
    } catch (err) {
      alert('Microphone permission denied or unavailable: ' + err.message);
    }
  }

  function stopVoiceRecording(shouldSend) {
    clearInterval(state.recInterval);
    if (waveAnimId) cancelAnimationFrame(waveAnimId);
    if (recAudioCtx) { recAudioCtx.close().catch(() => {}); recAudioCtx = null; }
    if (state.activePeer) wsSend({ type: 'chat:recording', recipientId: state.activePeer.id, isRecording: false });
    $('composer-recording').classList.add('hidden');
    $('composer-normal').classList.remove('hidden');

    const mr = state.mediaRecorder;
    if (!mr) return;
    mr.onstop = async () => {
      mr.stream.getTracks().forEach(t => t.stop());
      if (shouldSend && state.audioChunks.length > 0) {
        const blob = new Blob(state.audioChunks, { type: mr.mimeType || 'audio/webm' });
        await sendEncryptedFile(blob, 'audio', `voice-${Date.now()}.webm`, blob.type);
      }
      state.audioChunks = [];
      state.mediaRecorder = null;
    };
    if (mr.state !== 'inactive') mr.stop();
  }

  // --- WebRTC Voice & Video Calls ---
  function startRingtone() {
    stopRingtone();
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const beep = () => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(440, ctx.currentTime);
      gain.gain.setValueAtTime(0.08, ctx.currentTime);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.35);
    };
    beep();
    state.ringtoneInterval = setInterval(beep, 1600);
  }

  function stopRingtone() {
    if (state.ringtoneInterval) {
      clearInterval(state.ringtoneInterval);
      state.ringtoneInterval = null;
    }
  }

  async function startCall(callType) {
    if (state.activeGroup) {
      return startGroupConferenceCall(callType);
    }
    if (!state.activePeer) return;
    state.callPeer = state.activePeer;
    state.callType = callType;
    state.pendingIce = [];

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: callType === 'video' ? { facingMode: state.facingMode } : false
      });
      state.localStream = stream;
      showCallOverlay(state.callPeer, callType, 'Calling...');
      setupPeerConnection(state.callPeer.id, stream);

      const offer = await state.pc.createOffer();
      await state.pc.setLocalDescription(offer);
      wsSend({
        type: 'call:offer',
        recipientId: state.callPeer.id,
        offer,
        callType
      });

      clearTimeout(state.ringTimeout);
      state.ringTimeout = setTimeout(() => {
        if (!state.callSeconds && state.callPeer) {
          wsSend({ type: 'call:hangup', recipientId: state.callPeer.id });
          endCallUI('No answer');
        }
      }, 30000);
    } catch (err) {
      alert('Camera/Microphone access required for calls: ' + err.message);
      endCallUI();
    }
  }

  async function startGroupConferenceCall(callType) {
    state.activeCallGroupId = state.activeGroup.id;
    state.callType = callType;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: callType === 'video' ? { facingMode: state.facingMode } : false
      });
      state.localStream = stream;
      showConferenceOverlay(state.activeGroup.name, callType);
      wsSend({ type: 'group:call-join', groupId: state.activeCallGroupId, callType });
      startCallTimer();
    } catch (err) {
      alert('Camera/Microphone access required for group call: ' + err.message);
      endCallUI();
    }
  }

  function showConferenceOverlay(title, callType) {
    state.micEnabled = true;
    state.camEnabled = callType === 'video';
    $('call-peer-name').textContent = `👥 ${title}`;
    $('call-state-label').textContent = 'Group Conference';
    $('remote-video').classList.add('hidden');
    $('local-video').classList.add('hidden');
    $('audio-only-avatar').classList.add('hidden');
    $('conference-grid').classList.remove('hidden');
    $('conference-grid').innerHTML = '';

    // Add local tile
    const tile = document.createElement('div');
    tile.className = 'conf-tile';
    tile.id = 'conf-tile-local';
    tile.innerHTML = `<video autoplay playsinline muted></video><span class="conf-label">You</span>`;
    tile.querySelector('video').srcObject = state.localStream;
    $('conference-grid').appendChild(tile);
    $('active-call-overlay').classList.remove('hidden');
  }

  function handleGroupCallJoin({ groupId, groupName, fromUser, callType }) {
    if (state.activeCallGroupId === groupId) {
      // Already in this conference: initiate WebRTC offer to the new joiner
      initiateGroupOffer(groupId, fromUser.id, fromUser.display_name);
      return;
    }
    state.pendingGroupCall = { groupId, groupName, fromUser, callType };
    state.callPeer = null;
    $('incoming-call-avatar').textContent = '👥';
    $('incoming-call-avatar').style.background = '#0284c7';
    $('incoming-call-name').textContent = `${groupName || 'Group Call'}`;
    $('incoming-call-type').textContent = `${fromUser.display_name} started an encrypted ${callType} conference`;
    $('incoming-call-modal').classList.remove('hidden');
    startRingtone();
  }

  function createGroupPeerConnection(groupId, peerId, peerName) {
    if (state.groupPeers.has(peerId)) return state.groupPeers.get(peerId).pc;
    const pc = new RTCPeerConnection(ICE_SERVERS);
    state.localStream?.getTracks().forEach(t => pc.addTrack(t, state.localStream));

    pc.ontrack = (ev) => {
      let tile = document.getElementById(`conf-tile-${peerId}`);
      if (!tile) {
        tile = document.createElement('div');
        tile.className = 'conf-tile';
        tile.id = `conf-tile-${peerId}`;
        tile.innerHTML = `<video autoplay playsinline></video><span class="conf-label">${escapeHtml(peerName || 'Member')}</span>`;
        $('conference-grid').appendChild(tile);
      }
      tile.querySelector('video').srcObject = ev.streams[0];
    };

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        wsSend({ type: 'group:call-signal', groupId, targetUserId: peerId, signal: { candidate: ev.candidate } });
      }
    };

    state.groupPeers.set(peerId, { pc, name: peerName });
    return pc;
  }

  async function initiateGroupOffer(groupId, targetUserId, peerName) {
    const pc = createGroupPeerConnection(groupId, targetUserId, peerName);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    wsSend({ type: 'group:call-signal', groupId, targetUserId, signal: { offer } });
  }

  async function handleGroupCallSignal({ groupId, fromUserId, fromUserName, signal }) {
    if (state.activeCallGroupId !== groupId) return;
    const pc = createGroupPeerConnection(groupId, fromUserId, fromUserName);
    if (signal.offer) {
      await pc.setRemoteDescription(new RTCSessionDescription(signal.offer));
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      wsSend({ type: 'group:call-signal', groupId, targetUserId: fromUserId, signal: { answer } });
    } else if (signal.answer) {
      await pc.setRemoteDescription(new RTCSessionDescription(signal.answer));
    } else if (signal.candidate) {
      await pc.addIceCandidate(new RTCIceCandidate(signal.candidate)).catch(() => {});
    }
  }

  function removeGroupPeerTile(peerId) {
    const entry = state.groupPeers.get(peerId);
    if (entry) {
      entry.pc.close();
      state.groupPeers.delete(peerId);
    }
    const tile = document.getElementById(`conf-tile-${peerId}`);
    if (tile) tile.remove();
  }

  function handleIncomingCall({ fromUser, offer, callType }) {
    // Handle mid-call video upgrade renegotiation
    if (state.pc && state.callPeer && state.callPeer.id === fromUser.id) {
      state.pc.setRemoteDescription(new RTCSessionDescription(offer)).then(async () => {
        const answer = await state.pc.createAnswer();
        await state.pc.setLocalDescription(answer);
        wsSend({ type: 'call:answer', recipientId: fromUser.id, answer });
      }).catch(() => {});
      return;
    }

    state.pendingGroupCall = null;
    state.callPeer = fromUser;
    state.callType = callType;
    state.pendingOffer = offer;
    state.pendingIce = [];

    $('incoming-call-avatar').textContent = initials(fromUser.display_name);
    $('incoming-call-avatar').style.background = fromUser.avatar_color;
    $('incoming-call-name').textContent = fromUser.display_name;
    $('incoming-call-type').textContent = `Incoming Encrypted ${callType === 'video' ? 'Video' : 'Voice'} Call...`;
    $('incoming-call-modal').classList.remove('hidden');
    startRingtone();
  }

  async function acceptIncomingCall() {
    stopRingtone();
    $('incoming-call-modal').classList.add('hidden');

    if (state.pendingGroupCall) {
      const { groupId, groupName, callType } = state.pendingGroupCall;
      state.pendingGroupCall = null;
      state.activeCallGroupId = groupId;
      state.callType = callType;
      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: callType === 'video' });
        state.localStream = stream;
        showConferenceOverlay(groupName, callType);
        wsSend({ type: 'group:call-join', groupId, callType });
        startCallTimer();
      } catch (err) {
        alert('Could not access media devices: ' + err.message);
        endCallUI();
      }
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: state.callType === 'video' ? { facingMode: state.facingMode } : false
      });
      state.localStream = stream;
      showCallOverlay(state.callPeer, state.callType, 'Connected');
      setupPeerConnection(state.callPeer.id, stream);

      await state.pc.setRemoteDescription(new RTCSessionDescription(state.pendingOffer));
      for (const c of state.pendingIce) {
        await state.pc.addIceCandidate(new RTCIceCandidate(c)).catch(() => {});
      }
      state.pendingIce = [];

      const answer = await state.pc.createAnswer();
      await state.pc.setLocalDescription(answer);
      wsSend({
        type: 'call:answer',
        recipientId: state.callPeer.id,
        answer
      });
      startCallTimer();
    } catch (err) {
      alert('Could not access media devices: ' + err.message);
      endCallUI();
    }
  }

  async function handleCallAnswer({ answer }) {
    if (!state.pc) return;
    clearTimeout(state.ringTimeout);
    await state.pc.setRemoteDescription(new RTCSessionDescription(answer));
    for (const c of state.pendingIce) {
      await state.pc.addIceCandidate(new RTCIceCandidate(c)).catch(() => {});
    }
    state.pendingIce = [];
    if (!state.callSeconds) startCallTimer();
  }

  async function handleRemoteIce({ candidate }) {
    if (!candidate) return;
    if (state.pc && state.pc.remoteDescription) {
      try {
        await state.pc.addIceCandidate(new RTCIceCandidate(candidate));
      } catch { /* ignore */ }
    } else {
      state.pendingIce.push(candidate);
    }
  }

  function setupPeerConnection(peerId, stream) {
    const pc = new RTCPeerConnection(ICE_SERVERS);
    state.pc = pc;

    stream.getTracks().forEach(track => pc.addTrack(track, stream));
    $('local-video').srcObject = stream;

    pc.ontrack = (event) => {
      $('remote-video').srcObject = event.streams[0];
    };

    pc.onicecandidate = (event) => {
      if (event.candidate) {
        wsSend({ type: 'call:ice', recipientId: peerId, candidate: event.candidate });
      }
    };

    pc.oniceconnectionstatechange = () => {
      if (pc.iceConnectionState === 'checking') {
        $('call-state-label').textContent = 'Negotiating connection...';
      } else if (pc.iceConnectionState === 'connected' || pc.iceConnectionState === 'completed') {
        if (!state.callSeconds) startCallTimer();
      } else if (pc.iceConnectionState === 'disconnected') {
        $('call-state-label').textContent = 'Reconnecting...';
        if (typeof pc.restartIce === 'function') pc.restartIce();
      } else if (pc.iceConnectionState === 'failed') {
        endCallUI('Connection failed (TURN relay may be needed on this network)');
      }
    };

    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed') {
        endCallUI('Call disconnected');
      }
    };
  }

  function showCallOverlay(peer, callType, statusLabel) {
    state.micEnabled = true;
    state.camEnabled = callType === 'video';
    $('conference-grid').classList.add('hidden');
    $('remote-video').classList.remove('hidden');
    $('call-peer-name').textContent = peer.display_name;
    $('call-state-label').textContent = statusLabel;
    $('call-avatar-circle').textContent = initials(peer.display_name);
    $('call-avatar-circle').style.background = peer.avatar_color;
    $('audio-only-avatar').classList.toggle('hidden', callType === 'video');
    $('local-video').classList.toggle('hidden', callType !== 'video');
    $('toggle-cam-btn').style.opacity = state.camEnabled ? '1' : '0.45';
    $('active-call-overlay').classList.remove('hidden');
    $('mini-call-bar').classList.add('hidden');
  }

  function startCallTimer() {
    clearInterval(state.callTimer);
    state.callSeconds = 0;
    state.callTimer = setInterval(() => {
      state.callSeconds++;
      const m = String(Math.floor(state.callSeconds / 60)).padStart(2, '0');
      const s = String(state.callSeconds % 60).padStart(2, '0');
      $('call-state-label').textContent = `${m}:${s}`;
      $('mini-call-label').textContent = `📞 ${$('call-peer-name').textContent} • ${m}:${s}`;
    }, 1000);
  }

  function endCallUI() {
    stopRingtone();
    clearTimeout(state.ringTimeout);
    clearInterval(state.callTimer);
    $('incoming-call-modal').classList.add('hidden');
    $('active-call-overlay').classList.add('hidden');
    $('mini-call-bar').classList.add('hidden');

    if (state.callRecorder && state.callRecorder.state !== 'inactive') {
      state.callRecorder.stop();
    }
    state.callRecorder = null;

    if (state.screenStream) {
      state.screenStream.getTracks().forEach(t => t.stop());
      state.screenStream = null;
    }

    if (state.pc) {
      state.pc.close();
      state.pc = null;
    }
    for (const [, entry] of state.groupPeers) {
      entry.pc.close();
    }
    state.groupPeers.clear();
    if (state.activeCallGroupId) {
      wsSend({ type: 'group:call-leave', groupId: state.activeCallGroupId });
      state.activeCallGroupId = null;
    }

    if (state.localStream) {
      state.localStream.getTracks().forEach(t => t.stop());
      state.localStream = null;
    }
    $('remote-video').srcObject = null;
    $('local-video').srcObject = null;
    state.pendingOffer = null;
    state.pendingGroupCall = null;
    state.pendingIce = [];
    state.callSeconds = 0;
    state.callPeer = null;
  }

  // --- Emoji Picker ---
  function initEmojiPicker() {
    const categories = Object.keys(window.CIPHER_EMOJIS);
    const tabs = $('emoji-tabs');
    const grid = $('emoji-grid');

    function renderCat(cat) {
      tabs.querySelectorAll('.emoji-tab').forEach(t => t.classList.toggle('active', t.dataset.cat === cat));
      grid.innerHTML = '';
      for (const em of window.CIPHER_EMOJIS[cat]) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'emoji-cell';
        btn.textContent = em;
        btn.addEventListener('click', () => {
          $('message-input').value += em;
          $('message-input').focus();
        });
        grid.appendChild(btn);
      }
    }

    categories.forEach((cat, idx) => {
      const tab = document.createElement('button');
      tab.type = 'button';
      tab.className = `emoji-tab ${idx === 0 ? 'active' : ''}`;
      tab.dataset.cat = cat;
      tab.textContent = cat;
      tab.addEventListener('click', () => renderCat(cat));
      tabs.appendChild(tab);
    });

    renderCat(categories[0]);
  }

  // --- Sidebar Tabs: Chats / Status / Calls ---
  async function loadStatuses() {
    const list = $('status-list');
    try {
      const { statuses } = await api('/api/statuses');
      if (!statuses.length) {
        list.innerHTML = '<div style="font-size:12px;color:var(--text-secondary);text-align:center;padding:16px;">No status updates in the last 24h. Post one above!</div>';
        return;
      }
      list.innerHTML = statuses.map(s => `
        <div style="background:${s.bg_color};color:#fff;padding:12px;border-radius:12px;">
          <div style="display:flex;justify-content:space-between;font-size:11px;opacity:0.85;margin-bottom:4px;">
            <strong>${escapeHtml(s.display_name)}</strong>
            <span>${formatTime(s.created_at)}</span>
          </div>
          <div style="font-size:14px;">${escapeHtml(s.content)}</div>
        </div>
      `).join('');
    } catch { /* ignore */ }
  }

  async function loadCallHistory() {
    const list = $('calls-list');
    try {
      const { calls } = await api('/api/calls');
      if (!calls.length) {
        list.innerHTML = '<div style="font-size:12px;color:var(--text-secondary);text-align:center;padding:16px;">No voice or video calls yet.</div>';
        return;
      }
      list.innerHTML = calls.map(c => {
        const isOut = c.caller_id === state.user.id;
        const peerName = isOut ? (c.callee_name || 'Unknown') : (c.caller_name || 'Unknown');
        return `
          <div style="display:flex;align-items:center;justify-content:space-between;padding:10px;background:var(--bg-input);border-radius:10px;">
            <div>
              <div style="font-size:13px;font-weight:600;">${c.call_type === 'video' ? '📹' : '📞'} ${escapeHtml(peerName)}</div>
              <div style="font-size:11px;color:var(--text-secondary);">${isOut ? '↗️ Outgoing' : '↙️ Incoming'} • ${formatTime(c.created_at)}</div>
            </div>
            <span style="font-size:11px;color:var(--accent);">${escapeHtml(c.status)}</span>
          </div>
        `;
      }).join('');
    } catch { /* ignore */ }
  }

  // --- Event Bindings ---
  function bindEvents() {
    document.querySelectorAll('#sidebar-tabs .seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const tab = btn.dataset.tab;
        document.querySelectorAll('#sidebar-tabs .seg-btn').forEach(b => b.classList.toggle('active', b === btn));
        $('chats-search-wrap').classList.toggle('hidden', tab !== 'chats');
        $('conversation-list').classList.toggle('hidden', tab !== 'chats');
        $('status-panel').classList.toggle('hidden', tab !== 'status');
        $('calls-panel').classList.toggle('hidden', tab !== 'calls');
        if (tab === 'status') loadStatuses();
        if (tab === 'calls') loadCallHistory();
      });
    });

    $('post-status-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const content = $('status-input').value.trim();
      if (!content) return;
      await api('/api/statuses', { method: 'POST', body: { content } });
      $('status-input').value = '';
      loadStatuses();
    });

    $('in-chat-search-btn').addEventListener('click', () => {
      $('in-chat-search-bar').classList.toggle('hidden');
      $('in-chat-search-input').focus();
    });
    $('close-in-chat-search').addEventListener('click', () => {
      $('in-chat-search-input').value = '';
      $('in-chat-search-bar').classList.add('hidden');
      renderMessages();
    });
    $('in-chat-search-input').addEventListener('input', renderMessages);

    $('media-gallery-btn').addEventListener('click', () => {
      const grid = $('media-gallery-grid');
      const mediaMsgs = state.messages.filter(m => m.file_id);
      if (!mediaMsgs.length) {
        grid.innerHTML = '<div style="font-size:13px;color:var(--text-secondary);text-align:center;padding:20px;">No photos, voice notes, or documents shared in this chat yet.</div>';
      } else {
        grid.innerHTML = mediaMsgs.map(m => `
          <div style="padding:10px;background:var(--bg-input);border-radius:10px;font-size:13px;">
            <div style="font-weight:600;margin-bottom:4px;">${m.msg_type === 'image' ? '📷 Photo' : m.msg_type === 'audio' ? '🎙️ Voice Note' : '📄 Document'} • ${formatTime(m.created_at)}</div>
            <div class="media-slot" data-file-id="${m.file_id}" data-kind="${m.msg_type}">Decrypting...</div>
          </div>
        `).join('');
        grid.querySelectorAll('.media-slot').forEach(hydrateEncryptedMedia);
      }
      $('media-gallery-modal').classList.remove('hidden');
    });
    $('logout-btn').addEventListener('click', logout);
    $('modal-logout-btn').addEventListener('click', logout);
    $('chat-search').addEventListener('input', renderConversations);

    $('send-btn').addEventListener('click', sendTextMessage);
    $('message-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendTextMessage();
      }
    });

    $('message-input').addEventListener('input', () => {
      if (!state.activePeer) return;
      wsSend({ type: 'chat:typing', recipientId: state.activePeer.id, isTyping: true });
      clearTimeout(state.typingTimeout);
      state.typingTimeout = setTimeout(() => {
        wsSend({ type: 'chat:typing', recipientId: state.activePeer.id, isTyping: false });
      }, 1500);
    });

    $('emoji-btn').addEventListener('click', () => {
      $('emoji-picker').classList.toggle('hidden');
    });

    $('attach-btn').addEventListener('click', () => $('file-input').click());
    $('file-input').addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const msgType = file.type.startsWith('image/') ? 'image' : (file.type.startsWith('video/') ? 'video' : 'file');
      await sendEncryptedFile(file, msgType, file.name, file.type);
      e.target.value = '';
    });

    // Drag-and-Drop Encrypted File Upload
    const chatArea = $('active-chat');
    chatArea.addEventListener('dragover', (e) => {
      e.preventDefault();
      chatArea.style.outline = '2px dashed var(--accent)';
    });
    chatArea.addEventListener('dragleave', () => {
      chatArea.style.outline = 'none';
    });
    chatArea.addEventListener('drop', async (e) => {
      e.preventDefault();
      chatArea.style.outline = 'none';
      const file = e.dataTransfer?.files?.[0];
      if (!file || (!state.activePeer && !state.activeGroup)) return;
      const msgType = file.type.startsWith('image/') ? 'image' : (file.type.startsWith('video/') ? 'video' : 'file');
      await sendEncryptedFile(file, msgType, file.name, file.type);
    });

    $('record-voice-btn').addEventListener('click', startVoiceRecording);
    $('cancel-record-btn').addEventListener('click', () => stopVoiceRecording(false));
    $('send-record-btn').addEventListener('click', () => stopVoiceRecording(true));

    $('cancel-reply-btn').addEventListener('click', () => {
      state.replyTo = null;
      state.editingMsgId = null;
      $('reply-bar').classList.add('hidden');
    });

    $('starred-btn').addEventListener('click', () => {
      const map = getStarredMap();
      const items = Object.values(map);
      const list = $('starred-list');
      list.innerHTML = items.length
        ? items.map(s => `<div style="padding:10px;background:var(--bg-input);border-radius:10px;"><div style="font-size:11px;color:var(--accent);margin-bottom:4px;">⭐ ${escapeHtml(s.peer)} • ${formatTime(s.at)}</div><div style="font-size:13px;">${escapeHtml(s.text)}</div></div>`).join('')
        : '<div style="font-size:13px;color:var(--text-secondary);text-align:center;padding:20px;">No starred messages yet. Hover a message and click ⭐ to star it.</div>';
      $('starred-modal').classList.remove('hidden');
    });

    $('block-peer-btn').addEventListener('click', async () => {
      if (!state.activePeer) return;
      const isBlocked = state.blockedIds.has(state.activePeer.id);
      if (isBlocked) {
        await api(`/api/users/block/${state.activePeer.id}`, { method: 'DELETE' });
        state.blockedIds.delete(state.activePeer.id);
        alert(`Unblocked ${state.activePeer.display_name}`);
      } else if (confirm(`Block ${state.activePeer.display_name}? They will no longer be able to message or call you.`)) {
        await api(`/api/users/block/${state.activePeer.id}`, { method: 'POST' });
        state.blockedIds.add(state.activePeer.id);
        alert(`Blocked ${state.activePeer.display_name}`);
      }
    });

    $('mobile-back-btn').addEventListener('click', () => {
      $('app-screen').classList.remove('in-chat');
    });

    // New Chat & Contacts Modal
    async function loadSavedContacts() {
      const list = $('saved-contacts-list');
      list.innerHTML = '<div style="font-size:12px;color:var(--text-secondary);">Loading contacts...</div>';
      try {
        const { contacts } = await api('/api/contacts');
        if (!contacts.length) {
          list.innerHTML = '<div style="font-size:12px;color:var(--text-secondary);">No saved contacts yet. Add one above or import from Phonebook / .vcf / .csv.</div>';
          return;
        }
        list.innerHTML = '';
        for (const c of contacts) {
          const item = document.createElement('div');
          item.style.cssText = 'display:flex;align-items:center;justify-content:space-between;padding:8px 10px;background:var(--bg-input);border-radius:10px;gap:8px;';
          item.innerHTML = `
            <div style="display:flex;align-items:center;gap:10px;min-width:0;cursor:pointer;flex:1;" class="open-saved-contact">
              <div class="avatar" style="width:34px;height:34px;font-size:13px;background:${c.avatar_color};">${initials(c.nickname)}</div>
              <div style="min-width:0;">
                <div style="font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(c.nickname)}</div>
                <div style="font-size:11px;color:var(--text-secondary);">${escapeHtml(c.phone || c.email || '')}</div>
              </div>
            </div>
            <button type="button" class="icon-btn danger delete-contact-btn" title="Delete Contact" style="font-size:14px;">🗑️</button>
          `;
          item.querySelector('.open-saved-contact').addEventListener('click', async () => {
            $('new-chat-modal').classList.add('hidden');
            await openChat(c);
          });
          item.querySelector('.delete-contact-btn').addEventListener('click', async () => {
            await api(`/api/contacts/${c.id}`, { method: 'DELETE' });
            loadSavedContacts();
          });
          list.appendChild(item);
        }
      } catch {
        list.innerHTML = '<div style="font-size:12px;color:var(--danger);">Failed to load contacts.</div>';
      }
    }

    const openNewChat = () => {
      $('lookup-error').classList.add('hidden');
      $('import-status').textContent = '';
      $('new-chat-modal').classList.remove('hidden');
      $('lookup-query').focus();
      loadSavedContacts();
    };
    $('new-chat-btn').addEventListener('click', openNewChat);
    $('empty-new-chat-btn').addEventListener('click', openNewChat);

    $('lookup-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('lookup-error').classList.add('hidden');
      const q = $('lookup-query').value.trim();
      const nickname = $('lookup-nickname').value.trim();
      try {
        const { contact } = await api('/api/contacts', {
          method: 'POST',
          body: { query: q, nickname, source: 'manual' }
        });
        $('new-chat-modal').classList.add('hidden');
        $('lookup-query').value = '';
        $('lookup-nickname').value = '';
        await openChat(contact);
      } catch (err) {
        $('lookup-error').textContent = err.message;
        $('lookup-error').classList.remove('hidden');
      }
    });

    // Device Phonebook Contact Picker API
    $('import-phonebook-btn').addEventListener('click', async () => {
      if (!('contacts' in navigator && 'ContactsManager' in window)) {
        $('import-status').textContent = 'Device Contact Picker is only supported on mobile browsers (Android Chrome). Use "☁️ Import .vcf / .csv" on desktop!';
        return;
      }
      try {
        const picked = await navigator.contacts.select(['name', 'tel', 'email'], { multiple: true });
        const payload = picked.map(p => ({
          name: p.name?.[0] || '',
          phone: p.tel?.[0] || '',
          email: p.email?.[0] || '',
          source: 'phonebook'
        }));
        const res = await api('/api/contacts/import', { method: 'POST', body: { contacts: payload } });
        $('import-status').textContent = `✅ Imported ${res.added} registered contact(s) (${res.skipped} not on CipherChat yet).`;
        loadSavedContacts();
      } catch (err) {
        $('import-status').textContent = `❌ ${err.message}`;
      }
    });

    $('copy-invite-btn').addEventListener('click', async () => {
      const me = state.user.phone || state.user.email;
      const url = `${location.origin}/?invite=${encodeURIComponent(me)}`;
      await navigator.clipboard.writeText(url).catch(() => {});
      $('import-status').textContent = `🔗 Invite link copied! Share this with friends: ${url}`;
    });

    // Create Encrypted Group Modal
    $('new-group-btn').addEventListener('click', async () => {
      $('group-name-input').value = '';
      const box = $('group-members-checklist');
      box.innerHTML = '';
      const { contacts } = await api('/api/contacts').catch(() => ({ contacts: [] }));
      for (const c of contacts) {
        if (c.id === 'cipherbot-system') continue;
        const row = document.createElement('label');
        row.style.cssText = 'display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;';
        row.innerHTML = `<input type="checkbox" value="${c.id}" /> <span>${escapeHtml(c.nickname)} (${escapeHtml(c.phone || c.email || '')})</span>`;
        box.appendChild(row);
      }
      if (!box.children.length) {
        box.innerHTML = '<div style="font-size:12px;color:var(--text-secondary);">Add contacts via 💬 first, or create a group with just yourself to test!</div>';
      }
      $('group-modal').classList.remove('hidden');
    });

    $('create-group-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = $('group-name-input').value.trim();
      const memberIds = Array.from($('group-members-checklist').querySelectorAll('input:checked')).map(i => i.value);
      const { group } = await api('/api/groups', { method: 'POST', body: { name, memberIds } });
      $('group-modal').classList.add('hidden');
      await loadConversations();
      await openGroupChat(group);
    });

    // Cloud / vCard (.vcf) / CSV Contact Import
    $('import-cloud-btn').addEventListener('click', () => $('contacts-file-input').click());
    $('contacts-file-input').addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const text = await file.text();
      const parsed = [];

      if (file.name.toLowerCase().endsWith('.vcf')) {
        const cards = text.split(/BEGIN:VCARD/i);
        for (const card of cards) {
          const fn = card.match(/FN[^:]*:(.+)/i)?.[1]?.trim();
          const tel = card.match(/TEL[^:]*:(.+)/i)?.[1]?.trim();
          const email = card.match(/EMAIL[^:]*:(.+)/i)?.[1]?.trim();
          if (tel || email) parsed.push({ name: fn || '', phone: tel || '', email: email || '', source: 'cloud_vcf' });
        }
      } else {
        const lines = text.split(/\r?\n/).filter(Boolean);
        for (const line of lines.slice(1)) {
          const cols = line.split(',').map(s => s.replace(/^"|"$/g, '').trim());
          const email = cols.find(c => c.includes('@')) || '';
          const phone = cols.find(c => /^\+?\d[\d\s\-()]{6,}$/.test(c)) || '';
          const name = cols[0] || '';
          if (phone || email) parsed.push({ name, phone, email, source: 'cloud_csv' });
        }
      }

      const res = await api('/api/contacts/import', { method: 'POST', body: { contacts: parsed } });
      $('import-status').textContent = `✅ Imported ${res.added} registered contact(s) from ${file.name} (${res.skipped} skipped).`;
      e.target.value = '';
      loadSavedContacts();
    });

    // Export Local Backup & Zero-Trace Server Wipe
    $('export-wipe-btn').addEventListener('click', async () => {
      if (!state.activePeer) return;
      const backup = {
        exportedAt: new Date().toISOString(),
        me: { id: state.user.id, name: state.user.display_name, phone: state.user.phone, email: state.user.email },
        peer: { id: state.activePeer.id, name: state.activePeer.display_name, phone: state.activePeer.phone, email: state.activePeer.email },
        messages: state.messages.map(m => ({
          id: m.id,
          sender: m.sender_id === state.user.id ? 'me' : state.activePeer.display_name,
          type: m.msg_type,
          text: m.plaintext,
          timestamp: new Date(m.created_at).toISOString()
        }))
      };
      const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `cipherchat-backup-${state.activePeer.display_name.replace(/\W+/g, '_')}.json`;
      a.click();
      URL.revokeObjectURL(url);

      if (confirm('Local backup saved! Wipe all messages & files for this chat from the server now (Zero-Trace Mode)?')) {
        await api(`/api/messages/wipe/${state.activePeer.id}`, { method: 'DELETE' });
        state.messages = [];
        renderMessages();
        loadConversations();
      }
    });

    // Safety Number Modal
    const openSafetyModal = async () => {
      if (!state.activePeer) return;
      $('safety-peer-name').textContent = state.activePeer.display_name;
      const groups = await CipherCrypto.computeSafetyNumber(
        state.keys.publicKeyStr,
        state.activePeer.public_key
      );
      $('safety-number-grid').innerHTML = groups.map(g => `<span>${g}</span>`).join('');
      $('safety-modal').classList.remove('hidden');
    };
    $('safety-info-btn').addEventListener('click', openSafetyModal);
    $('verify-safety-btn').addEventListener('click', openSafetyModal);

    // Profile Modal
    $('open-profile-btn').addEventListener('click', () => {
      $('profile-name-input').value = state.user.display_name;
      $('profile-about-input').value = state.user.about || '';
      $('profile-modal').classList.remove('hidden');
    });

    $('profile-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const { user } = await api('/api/auth/profile', {
        method: 'PUT',
        body: {
          displayName: $('profile-name-input').value.trim(),
          about: $('profile-about-input').value.trim()
        }
      });
      state.user = user;
      $('my-name').textContent = user.display_name;
      $('my-avatar').textContent = initials(user.display_name);
      $('profile-modal').classList.add('hidden');
    });

    // TOTP Authenticator Setup
    let pendingTotpSecret = '';
    $('setup-totp-btn').addEventListener('click', async () => {
      const data = await api('/api/auth/totp/setup', { method: 'POST' });
      pendingTotpSecret = data.secret;
      $('totp-qr-img').src = data.qrDataUrl;
      $('totp-secret-text').textContent = `Secret: ${data.secret}`;
      $('totp-setup-box').classList.remove('hidden');
    });

    $('confirm-totp-btn').addEventListener('click', async () => {
      try {
        await api('/api/auth/totp/enable', {
          method: 'POST',
          body: { secret: pendingTotpSecret, code: $('totp-verify-code').value.trim() }
        });
        $('totp-setup-box').classList.add('hidden');
        $('security-status-msg').textContent = '✅ Authenticator App enabled for zero-cost login!';
      } catch (err) {
        $('security-status-msg').textContent = `❌ ${err.message}`;
      }
    });

    // Web Push Notifications
    $('enable-push-btn').addEventListener('click', async () => {
      try {
        if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
          throw new Error('Push notifications are not supported in this browser.');
        }
        const reg = await navigator.serviceWorker.register('/sw.js');
        const perm = await Notification.requestPermission();
        if (perm !== 'granted') throw new Error('Notification permission denied.');
        const { publicKey } = await api('/api/push/vapid-key');
        const padding = '='.repeat((4 - (publicKey.length % 4)) % 4);
        const b64 = (publicKey + padding).replace(/-/g, '+').replace(/_/g, '/');
        const raw = atob(b64);
        const appKey = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) appKey[i] = raw.charCodeAt(i);
        const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: appKey });
        await api('/api/push/subscribe', { method: 'POST', body: { subscription: sub } });
        $('security-status-msg').textContent = '🔔 Push notifications enabled!';
      } catch (err) {
        $('security-status-msg').textContent = `❌ ${err.message}`;
      }
    });

    // Appearance / Theme Modal
    const openAppearance = () => $('appearance-modal').classList.remove('hidden');
    $('appearance-btn').addEventListener('click', openAppearance);
    $('auth-theme-btn').addEventListener('click', openAppearance);

    document.querySelectorAll('#theme-grid .theme-swatch').forEach(btn => {
      btn.addEventListener('click', () => {
        localStorage.setItem('cipherchat_theme', btn.dataset.theme);
        applyAppearance();
      });
    });

    $('font-select').addEventListener('change', (e) => {
      localStorage.setItem('cipherchat_font', e.target.value);
      applyAppearance();
    });

    document.querySelectorAll('#bubble-style-group .seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        localStorage.setItem('cipherchat_bubble', btn.dataset.bubble);
        applyAppearance();
      });
    });

    // Close modals
    document.querySelectorAll('.close-modal').forEach(btn => {
      btn.addEventListener('click', () => {
        $(btn.dataset.modal).classList.add('hidden');
      });
    });

    // Group Info & Member Management
    async function openGroupInfo() {
      if (!state.activeGroup) return;
      const data = await api(`/api/groups/${state.activeGroup.id}`);
      $('group-info-title').textContent = `👥 ${data.group.name}`;
      const list = $('group-info-members');
      list.innerHTML = '';
      const memberIds = new Set(data.members.map(m => m.id));
      const isCreator = data.group.creator_id === state.user.id;

      for (const m of data.members) {
        const row = document.createElement('div');
        row.style.cssText = 'display:flex;align-items:center;justify-content:space-between;padding:8px 10px;background:var(--bg-input);border-radius:10px;';
        row.innerHTML = `
          <div>
            <strong style="font-size:13px;">${escapeHtml(m.display_name)} ${m.id === data.group.creator_id ? '👑' : ''}</strong>
            <div style="font-size:11px;color:var(--text-secondary);">${escapeHtml(m.phone || m.email || '')}</div>
          </div>
          ${isCreator && m.id !== state.user.id ? `<button type="button" class="icon-btn danger rm-gm-btn" data-uid="${m.id}" title="Remove">✕</button>` : ''}
        `;
        const rmBtn = row.querySelector('.rm-gm-btn');
        if (rmBtn) {
          rmBtn.addEventListener('click', async () => {
            await api(`/api/groups/${state.activeGroup.id}/members/${m.id}`, { method: 'DELETE' });
            openGroupInfo();
            loadConversations();
          });
        }
        list.appendChild(row);
      }

      const sel = $('group-add-select');
      sel.innerHTML = '';
      const { contacts } = await api('/api/contacts').catch(() => ({ contacts: [] }));
      for (const c of contacts) {
        if (c.id === 'cipherbot-system' || memberIds.has(c.id)) continue;
        const opt = document.createElement('option');
        opt.value = c.id;
        opt.textContent = `${c.nickname} (${c.phone || c.email || ''})`;
        sel.appendChild(opt);
      }
      if (!sel.options.length) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = 'All saved contacts are already in this group';
        sel.appendChild(opt);
      }
      $('group-info-modal').classList.remove('hidden');
    }

    $('group-info-btn').addEventListener('click', openGroupInfo);
    $('group-add-member-btn').addEventListener('click', async () => {
      const uid = $('group-add-select').value;
      if (!uid || !state.activeGroup) return;
      await api(`/api/groups/${state.activeGroup.id}/members`, { method: 'POST', body: { memberIds: [uid] } });
      openGroupInfo();
      loadConversations();
    });
    $('leave-group-btn').addEventListener('click', async () => {
      if (!state.activeGroup) return;
      if (!confirm(`Leave "${state.activeGroup.name}"?`)) return;
      await api(`/api/groups/${state.activeGroup.id}/members/${state.user.id}`, { method: 'DELETE' });
      $('group-info-modal').classList.add('hidden');
      state.activeGroup = null;
      $('active-chat').classList.add('hidden');
      $('empty-chat').classList.remove('hidden');
      loadConversations();
    });

    // Calls & Conference Controls
    $('voice-call-btn').addEventListener('click', () => startCall('audio'));
    $('video-call-btn').addEventListener('click', () => startCall('video'));
    $('accept-call-btn').addEventListener('click', acceptIncomingCall);
    $('decline-call-btn').addEventListener('click', () => {
      if (state.callPeer) wsSend({ type: 'call:reject', recipientId: state.callPeer.id });
      endCallUI();
    });
    const hangupAction = () => {
      if (state.callPeer) wsSend({ type: 'call:hangup', recipientId: state.callPeer.id });
      endCallUI();
    };
    $('hangup-call-btn').addEventListener('click', hangupAction);
    $('mini-hangup-btn').addEventListener('click', hangupAction);

    $('minimize-call-btn').addEventListener('click', () => {
      $('active-call-overlay').classList.add('hidden');
      $('mini-call-bar').classList.remove('hidden');
    });
    $('expand-call-btn').addEventListener('click', () => {
      $('mini-call-bar').classList.add('hidden');
      $('active-call-overlay').classList.remove('hidden');
    });

    $('toggle-mic-btn').addEventListener('click', () => {
      state.micEnabled = !state.micEnabled;
      state.localStream?.getAudioTracks().forEach(t => (t.enabled = state.micEnabled));
      $('toggle-mic-btn').style.opacity = state.micEnabled ? '1' : '0.45';
    });

    // Toggle camera OR upgrade Audio Call -> Video Call mid-call
    $('toggle-cam-btn').addEventListener('click', async () => {
      const videoTracks = state.localStream?.getVideoTracks() || [];
      if (videoTracks.length === 0) {
        try {
          const camStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: state.facingMode } });
          const newTrack = camStream.getVideoTracks()[0];
          state.localStream.addTrack(newTrack);
          $('local-video').srcObject = state.localStream;
          $('local-video').classList.remove('hidden');
          $('audio-only-avatar').classList.add('hidden');
          state.camEnabled = true;
          $('toggle-cam-btn').style.opacity = '1';
          if (state.pc && state.callPeer) {
            state.pc.addTrack(newTrack, state.localStream);
            const offer = await state.pc.createOffer();
            await state.pc.setLocalDescription(offer);
            wsSend({ type: 'call:offer', recipientId: state.callPeer.id, offer, callType: 'video' });
          }
          for (const [, entry] of state.groupPeers) {
            entry.pc.addTrack(newTrack, state.localStream);
          }
        } catch (err) {
          alert('Could not enable camera: ' + err.message);
        }
        return;
      }
      state.camEnabled = !state.camEnabled;
      videoTracks.forEach(t => (t.enabled = state.camEnabled));
      $('toggle-cam-btn').style.opacity = state.camEnabled ? '1' : '0.45';
    });

    // Flip Front / Back Camera
    $('flip-cam-btn').addEventListener('click', async () => {
      const oldTrack = state.localStream?.getVideoTracks()[0];
      if (!oldTrack) return;
      state.facingMode = state.facingMode === 'user' ? 'environment' : 'user';
      try {
        const newStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: state.facingMode } });
        const newTrack = newStream.getVideoTracks()[0];
        state.localStream.removeTrack(oldTrack);
        oldTrack.stop();
        state.localStream.addTrack(newTrack);
        $('local-video').srcObject = state.localStream;
        const sender = state.pc?.getSenders().find(s => s.track?.kind === 'video');
        if (sender) await sender.replaceTrack(newTrack);
        for (const [, entry] of state.groupPeers) {
          const gs = entry.pc.getSenders().find(s => s.track?.kind === 'video');
          if (gs) await gs.replaceTrack(newTrack);
        }
      } catch (err) {
        alert('Camera switch unavailable: ' + err.message);
      }
    });

    // Screen Share
    $('share-screen-btn').addEventListener('click', async () => {
      if (state.screenStream) {
        state.screenStream.getTracks().forEach(t => t.stop());
        state.screenStream = null;
        $('share-screen-btn').style.opacity = '1';
        return;
      }
      try {
        const scr = await navigator.mediaDevices.getDisplayMedia({ video: true });
        state.screenStream = scr;
        const scrTrack = scr.getVideoTracks()[0];
        $('share-screen-btn').style.opacity = '0.5';
        const sender = state.pc?.getSenders().find(s => s.track?.kind === 'video');
        if (sender) await sender.replaceTrack(scrTrack);
        for (const [, entry] of state.groupPeers) {
          const gs = entry.pc.getSenders().find(s => s.track?.kind === 'video');
          if (gs) await gs.replaceTrack(scrTrack);
        }
        scrTrack.onended = async () => {
          state.screenStream = null;
          $('share-screen-btn').style.opacity = '1';
          const camTrack = state.localStream?.getVideoTracks()[0];
          if (camTrack && sender) await sender.replaceTrack(camTrack);
        };
      } catch (err) {
        alert('Screen share cancelled or unavailable: ' + err.message);
      }
    });

    // Local Call Recording
    $('record-call-btn').addEventListener('click', () => {
      if (state.callRecorder && state.callRecorder.state !== 'inactive') {
        state.callRecorder.stop();
        $('record-call-btn').style.opacity = '1';
        return;
      }
      const stream = $('remote-video').srcObject || state.localStream;
      if (!stream) return;
      try {
        const rec = new MediaRecorder(stream);
        state.callRecorder = rec;
        state.callRecChunks = [];
        rec.ondataavailable = (e) => { if (e.data.size > 0) state.callRecChunks.push(e.data); };
        rec.onstop = () => {
          const blob = new Blob(state.callRecChunks, { type: 'video/webm' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = `cipherchat-call-${Date.now()}.webm`;
          a.click();
          URL.revokeObjectURL(url);
        };
        rec.start();
        $('record-call-btn').style.opacity = '0.5';
      } catch (err) {
        alert('Call recording unavailable: ' + err.message);
      }
    });
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  init();
})();
