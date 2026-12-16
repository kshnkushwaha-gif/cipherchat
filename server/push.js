const fs = require('node:fs');
const path = require('node:path');
const webpush = require('web-push');
const { v4: uuidv4 } = require('uuid');
const { db } = require('./db');

const dataDir = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
const vapidPath = path.join(dataDir, 'vapid.json');

function getOrCreateVapidKeys() {
  if (process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY) {
    return {
      publicKey: process.env.VAPID_PUBLIC_KEY,
      privateKey: process.env.VAPID_PRIVATE_KEY
    };
  }
  if (fs.existsSync(vapidPath)) {
    return JSON.parse(fs.readFileSync(vapidPath, 'utf8'));
  }
  const keys = webpush.generateVAPIDKeys();
  fs.writeFileSync(vapidPath, JSON.stringify(keys, null, 2));
  return keys;
}

const vapidKeys = getOrCreateVapidKeys();
webpush.setVapidDetails(
  process.env.VAPID_SUBJECT || 'mailto:admin@cipherchat.local',
  vapidKeys.publicKey,
  vapidKeys.privateKey
);

function getPublicVapidKey() {
  return vapidKeys.publicKey;
}

function savePushSubscription(userId, sub) {
  if (!sub || !sub.endpoint || !sub.keys?.p256dh || !sub.keys?.auth) {
    throw new Error('Invalid push subscription object.');
  }
  db.prepare(`
    INSERT INTO push_subscriptions (id, user_id, endpoint, p256dh, auth, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth
  `).run(uuidv4(), userId, sub.endpoint, sub.keys.p256dh, sub.keys.auth, Date.now());
}

async function sendPushToUser(userId, payload) {
  const subs = db.prepare('SELECT * FROM push_subscriptions WHERE user_id = ?').all(userId);
  if (!subs.length) return;
  const body = JSON.stringify(payload);

  for (const s of subs) {
    try {
      await webpush.sendNotification(
        { endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } },
        body
      );
    } catch (err) {
      if (err.statusCode === 404 || err.statusCode === 410) {
        db.prepare('DELETE FROM push_subscriptions WHERE id = ?').run(s.id);
      }
    }
  }
}

module.exports = {
  getPublicVapidKey,
  savePushSubscription,
  sendPushToUser
};
