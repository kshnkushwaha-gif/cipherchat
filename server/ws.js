const { WebSocketServer } = require('ws');
const { v4: uuidv4 } = require('uuid');
const { db } = require('./db');
const { verifyToken } = require('./auth');
const { sendPushToUser } = require('./push');
const { BOT_ID, decryptFromUser, encryptForUser, buildBotReply } = require('./bot');

function setupWebSocket(server) {
  const wss = new WebSocketServer({ server, path: '/ws' });
  // Map<userId, Set<WebSocket>>
  const onlineUsers = new Map();

  function sendToUser(userId, payload) {
    const sockets = onlineUsers.get(userId);
    if (!sockets) return false;
    const raw = JSON.stringify(payload);
    let sent = false;
    for (const ws of sockets) {
      if (ws.readyState === 1) {
        ws.send(raw);
        sent = true;
      }
    }
    return sent;
  }

  function broadcastPresence(userId, online) {
    const lastSeen = Date.now();
    if (!online) {
      db.prepare('UPDATE users SET last_seen = ? WHERE id = ?').run(lastSeen, userId);
    }
    const payload = JSON.stringify({
      type: 'presence',
      userId,
      online,
      lastSeen
    });
    for (const [, sockets] of onlineUsers) {
      for (const ws of sockets) {
        if (ws.readyState === 1) ws.send(payload);
      }
    }
  }

  function isUserOnline(userId) {
    const sockets = onlineUsers.get(userId);
    return Boolean(sockets && sockets.size > 0);
  }

  wss.on('connection', (ws, req) => {
    const url = new URL(req.url, 'http://localhost');
    const token = url.searchParams.get('token');
    let user;

    try {
      const decoded = verifyToken(token);
      user = db.prepare('SELECT id, phone, display_name, avatar_color, public_key FROM users WHERE id = ?').get(decoded.userId);
      if (!user) throw new Error('User not found');
    } catch {
      ws.close(4001, 'Unauthorized');
      return;
    }

    const userId = user.id;
    if (!onlineUsers.has(userId)) {
      onlineUsers.set(userId, new Set());
    }
    const wasOnline = onlineUsers.get(userId).size > 0;
    onlineUsers.get(userId).add(ws);

    if (!wasOnline) {
      broadcastPresence(userId, true);
    }

    // Mark any 'sent' messages addressed to this user as 'delivered'
    const undelivered = db.prepare(`
      SELECT id, sender_id FROM messages WHERE recipient_id = ? AND status = 'sent'
    `).all(userId);

    if (undelivered.length > 0) {
      db.prepare(`UPDATE messages SET status = 'delivered' WHERE recipient_id = ? AND status = 'sent'`).run(userId);
      const bySender = new Map();
      for (const m of undelivered) {
        if (!bySender.has(m.sender_id)) bySender.set(m.sender_id, []);
        bySender.get(m.sender_id).push(m.id);
      }
      for (const [senderId, ids] of bySender) {
        sendToUser(senderId, { type: 'chat:status', messageIds: ids, status: 'delivered', byUserId: userId });
      }
    }

    ws.on('message', async (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString());
      } catch {
        return;
      }

      switch (msg.type) {
        case 'chat:send': {
          const { clientMsgId, recipientId, msgType, ciphertext, iv, fileId, replyToId, expiresInMs } = msg;
          if (!recipientId || !ciphertext || !iv) return;

          // Enforce user blocking
          const blocked = db.prepare(`
            SELECT 1 FROM blocked_users
            WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)
          `).get(recipientId, userId, userId, recipientId);
          if (blocked) {
            sendToUser(userId, { type: 'chat:blocked', recipientId });
            return;
          }

          const id = uuidv4();
          const createdAt = Date.now();
          const expiresAt = expiresInMs && Number(expiresInMs) > 0 ? createdAt + Number(expiresInMs) : null;
          const isBot = recipientId === BOT_ID;
          const recipientOnline = isBot || isUserOnline(recipientId);
          const status = isBot ? 'read' : (recipientOnline ? 'delivered' : 'sent');

          db.prepare(`
            INSERT INTO messages (id, sender_id, recipient_id, msg_type, ciphertext, iv, file_id, reply_to_id, reactions, status, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, ?)
          `).run(id, userId, recipientId, msgType || 'text', ciphertext, iv, fileId || null, replyToId || null, status, createdAt, expiresAt);

          const saved = {
            id,
            clientMsgId,
            sender_id: userId,
            recipient_id: recipientId,
            msg_type: msgType || 'text',
            ciphertext,
            iv,
            file_id: fileId || null,
            reply_to_id: replyToId || null,
            reactions: {},
            status,
            created_at: createdAt,
            expires_at: expiresAt
          };

          // Acknowledge to sender (all tabs)
          sendToUser(userId, { type: 'chat:ack', message: saved });

          if (isBot) {
            const freshUser = db.prepare('SELECT public_key FROM users WHERE id = ?').get(userId);
            const userPubKey = freshUser ? freshUser.public_key : user.public_key;
            const plain = await decryptFromUser(userPubKey, ciphertext, iv);
            const replyText = buildBotReply(msgType || 'text', plain);
            const enc = await encryptForUser(userPubKey, replyText);
            const botMsgId = uuidv4();
            const botAt = Date.now();
            db.prepare(`
              INSERT INTO messages (id, sender_id, recipient_id, msg_type, ciphertext, iv, reactions, status, created_at)
              VALUES (?, ?, ?, 'text', ?, ?, '{}', 'read', ?)
            `).run(botMsgId, BOT_ID, userId, enc.ciphertext, enc.iv, botAt);

            const botRow = db.prepare('SELECT id, phone, email, display_name, avatar_color, public_key FROM users WHERE id = ?').get(BOT_ID);
            sendToUser(userId, {
              type: 'chat:message',
              message: {
                id: botMsgId,
                sender_id: BOT_ID,
                recipient_id: userId,
                msg_type: 'text',
                ciphertext: enc.ciphertext,
                iv: enc.iv,
                reactions: {},
                status: 'read',
                created_at: botAt
              },
              sender: botRow
            });
            break;
          }

          // Deliver to recipient or send Web Push if offline
          const delivered = sendToUser(recipientId, {
            type: 'chat:message',
            message: saved,
            sender: {
              id: user.id,
              phone: user.phone,
              display_name: user.display_name,
              avatar_color: user.avatar_color,
              public_key: user.public_key
            }
          });
          if (!delivered) {
            sendPushToUser(recipientId, {
              title: user.display_name,
              body: '🔒 New encrypted message',
              senderId: user.id
            });
          }
          break;
        }

        case 'group:send': {
          const { groupId, msgType, ciphertext, iv, fileId } = msg;
          if (!groupId || !ciphertext || !iv) return;
          const member = db.prepare('SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?').get(groupId, userId);
          if (!member) return;

          const id = uuidv4();
          const createdAt = Date.now();
          db.prepare(`
            INSERT INTO group_messages (id, group_id, sender_id, msg_type, ciphertext, iv, file_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `).run(id, groupId, userId, msgType || 'text', ciphertext, iv, fileId || null, createdAt);

          const members = db.prepare('SELECT user_id FROM group_members WHERE group_id = ?').all(groupId);
          const payload = {
            type: 'group:message',
            message: {
              id,
              group_id: groupId,
              sender_id: userId,
              sender_name: user.display_name,
              sender_color: user.avatar_color,
              msg_type: msgType || 'text',
              ciphertext,
              iv,
              file_id: fileId || null,
              created_at: createdAt
            }
          };
          for (const m of members) {
            sendToUser(m.user_id, payload);
          }
          break;
        }

        case 'chat:read': {
          const { peerId } = msg;
          if (!peerId) return;
          const unread = db.prepare(`
            SELECT id FROM messages WHERE sender_id = ? AND recipient_id = ? AND status != 'read'
          `).all(peerId, userId);

          if (unread.length > 0) {
            db.prepare(`
              UPDATE messages SET status = 'read' WHERE sender_id = ? AND recipient_id = ? AND status != 'read'
            `).run(peerId, userId);
            sendToUser(peerId, {
              type: 'chat:status',
              messageIds: unread.map(r => r.id),
              status: 'read',
              byUserId: userId
            });
          }
          break;
        }

        case 'chat:typing': {
          const { recipientId, isTyping } = msg;
          if (!recipientId) return;
          sendToUser(recipientId, {
            type: 'chat:typing',
            userId,
            isTyping: Boolean(isTyping)
          });
          break;
        }

        case 'chat:recording': {
          const { recipientId, isRecording } = msg;
          if (!recipientId) return;
          sendToUser(recipientId, {
            type: 'chat:recording',
            userId,
            isRecording: Boolean(isRecording)
          });
          break;
        }

        case 'chat:edit': {
          const { messageId, ciphertext, iv } = msg;
          if (!messageId || !ciphertext || !iv) return;
          const row = db.prepare('SELECT * FROM messages WHERE id = ?').get(messageId);
          if (!row || row.sender_id !== userId || row.deleted_at) return;
          const editedAt = Date.now();
          db.prepare('UPDATE messages SET ciphertext = ?, iv = ?, edited_at = ? WHERE id = ?')
            .run(ciphertext, iv, editedAt, messageId);
          const payload = { type: 'chat:edit', messageId, ciphertext, iv, editedAt };
          sendToUser(row.sender_id, payload);
          sendToUser(row.recipient_id, payload);
          break;
        }

        case 'chat:delete': {
          const { messageId } = msg;
          if (!messageId) return;
          const row = db.prepare('SELECT * FROM messages WHERE id = ?').get(messageId);
          if (!row || row.sender_id !== userId) return;
          const deletedAt = Date.now();
          db.prepare("UPDATE messages SET deleted_at = ?, ciphertext = '', iv = '', file_id = NULL WHERE id = ?")
            .run(deletedAt, messageId);
          const payload = { type: 'chat:delete', messageId, deletedAt };
          sendToUser(row.sender_id, payload);
          sendToUser(row.recipient_id, payload);
          break;
        }

        case 'group:call-join': {
          const { groupId, callType } = msg;
          if (!groupId) return;
          const group = db.prepare('SELECT name FROM groups WHERE id = ?').get(groupId);
          const members = db.prepare('SELECT user_id FROM group_members WHERE group_id = ?').all(groupId);
          for (const m of members) {
            if (m.user_id !== userId) {
              sendToUser(m.user_id, {
                type: 'group:call-join',
                groupId,
                groupName: group ? group.name : 'Group Call',
                fromUser: { id: user.id, display_name: user.display_name, avatar_color: user.avatar_color },
                callType: callType === 'video' ? 'video' : 'audio'
              });
            }
          }
          break;
        }

        case 'group:call-leave': {
          const { groupId } = msg;
          if (!groupId) return;
          const members = db.prepare('SELECT user_id FROM group_members WHERE group_id = ?').all(groupId);
          for (const m of members) {
            if (m.user_id !== userId) {
              sendToUser(m.user_id, { type: 'group:call-leave', groupId, fromUserId: userId });
            }
          }
          break;
        }

        case 'group:call-signal': {
          const { targetUserId, groupId, signal } = msg;
          if (!targetUserId || !signal) return;
          sendToUser(targetUserId, {
            type: 'group:call-signal',
            groupId,
            fromUserId: userId,
            fromUserName: user.display_name,
            signal
          });
          break;
        }

        case 'chat:react': {
          const { messageId, emoji } = msg;
          if (!messageId) return;
          const row = db.prepare('SELECT * FROM messages WHERE id = ?').get(messageId);
          if (!row) return;
          if (row.sender_id !== userId && row.recipient_id !== userId) return;

          let reactions = {};
          try {
            reactions = JSON.parse(row.reactions || '{}');
          } catch {
            reactions = {};
          }

          if (!emoji || reactions[userId] === emoji) {
            delete reactions[userId];
          } else {
            reactions[userId] = emoji;
          }

          db.prepare('UPDATE messages SET reactions = ? WHERE id = ?').run(JSON.stringify(reactions), messageId);
          const payload = { type: 'chat:react', messageId, reactions };
          sendToUser(row.sender_id, payload);
          sendToUser(row.recipient_id, payload);
          break;
        }

        // WebRTC Call Signaling
        case 'call:offer': {
          const { recipientId, offer, callType } = msg;
          if (!recipientId || !offer) return;
          const blocked = db.prepare(`
            SELECT 1 FROM blocked_users
            WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)
          `).get(recipientId, userId, userId, recipientId);
          if (blocked) {
            sendToUser(userId, { type: 'call:unavailable', recipientId });
            return;
          }
          db.prepare('INSERT INTO call_logs (id, caller_id, callee_id, call_type, status, created_at) VALUES (?, ?, ?, ?, ?, ?)')
            .run(uuidv4(), userId, recipientId, callType === 'video' ? 'video' : 'audio', 'initiated', Date.now());
          const delivered = sendToUser(recipientId, {
            type: 'call:offer',
            fromUser: {
              id: user.id,
              phone: user.phone,
              display_name: user.display_name,
              avatar_color: user.avatar_color
            },
            offer,
            callType: callType === 'video' ? 'video' : 'audio'
          });
          if (!delivered) {
            sendPushToUser(recipientId, {
              title: `${user.display_name} (${callType === 'video' ? 'Video' : 'Voice'} Call)`,
              body: '📞 Incoming encrypted call...',
              senderId: user.id
            });
            sendToUser(userId, { type: 'call:unavailable', recipientId });
          }
          break;
        }

        case 'call:answer': {
          const { recipientId, answer } = msg;
          if (!recipientId || !answer) return;
          sendToUser(recipientId, { type: 'call:answer', fromUserId: userId, answer });
          break;
        }

        case 'call:ice': {
          const { recipientId, candidate } = msg;
          if (!recipientId || !candidate) return;
          sendToUser(recipientId, { type: 'call:ice', fromUserId: userId, candidate });
          break;
        }

        case 'call:reject': {
          const { recipientId, reason } = msg;
          if (!recipientId) return;
          sendToUser(recipientId, { type: 'call:reject', fromUserId: userId, reason: reason || 'declined' });
          break;
        }

        case 'call:hangup': {
          const { recipientId } = msg;
          if (!recipientId) return;
          sendToUser(recipientId, { type: 'call:hangup', fromUserId: userId });
          break;
        }
      }
    });

    ws.on('close', () => {
      const sockets = onlineUsers.get(userId);
      if (sockets) {
        sockets.delete(ws);
        if (sockets.size === 0) {
          onlineUsers.delete(userId);
          broadcastPresence(userId, false);
        }
      }
    });
  });

  return { isUserOnline };
}

module.exports = { setupWebSocket };
