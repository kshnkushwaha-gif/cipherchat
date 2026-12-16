self.addEventListener('push', (event) => {
  let data = { title: 'CipherChat', body: '🔒 New encrypted message' };
  try {
    if (event.data) data = event.data.json();
  } catch { /* ignore */ }

  event.waitUntil(
    self.registration.showNotification(data.title || 'CipherChat', {
      body: data.body || '🔒 New encrypted message',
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
