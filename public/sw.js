const CACHE_NAME = 'cipherchat-shell-v1';
const SHELL_ASSETS = ['/', '/index.html', '/styles.css', '/crypto.js', '/emoji.js', '/app.js', '/manifest.json', '/icon.svg'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET' || event.request.url.includes('/api/')) return;
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request))
  );
});

self.addEventListener('push', (event) => {
  let data = { title: 'CipherChat', body: '🔒 New encrypted message' };
  try {
    if (event.data) data = event.data.json();
  } catch { /* ignore */ }

  event.waitUntil(
    self.registration.showNotification(data.title || 'CipherChat', {
      body: data.body || '🔒 New encrypted message',
      icon: '/icon.svg',
      tag: data.senderId || 'cipherchat-msg',
      renotify: true
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
      if (list.length > 0) return list[0].focus();
      return clients.openWindow('/');
    })
  );
});
