-- Reference PostgreSQL Schema for Multi-Instance Cloud Scaling
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY,
  phone TEXT UNIQUE,
  email TEXT UNIQUE,
  auth_provider TEXT DEFAULT 'phone',
  password_hash TEXT,
  totp_secret TEXT,
  display_name TEXT NOT NULL,
  avatar_color TEXT NOT NULL,
  about TEXT DEFAULT 'Hey there! I am using CipherChat.',
  public_key TEXT NOT NULL,
  last_seen BIGINT NOT NULL,
  created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
  id UUID PRIMARY KEY,
  sender_id UUID NOT NULL REFERENCES users(id),
  recipient_id UUID NOT NULL REFERENCES users(id),
  msg_type TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  file_id UUID,
  reply_to_id UUID,
  reactions JSONB DEFAULT '{}'::jsonb,
  status TEXT DEFAULT 'sent',
  expires_at BIGINT,
  edited_at BIGINT,
  deleted_at BIGINT,
  created_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages (sender_id, recipient_id, created_at);

CREATE TABLE IF NOT EXISTS groups (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  avatar_color TEXT NOT NULL,
  creator_id UUID NOT NULL REFERENCES users(id),
  group_key_b64 TEXT NOT NULL,
  created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS group_members (
  group_id UUID NOT NULL REFERENCES groups(id),
  user_id UUID NOT NULL REFERENCES users(id),
  joined_at BIGINT NOT NULL,
  PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS group_messages (
  id UUID PRIMARY KEY,
  group_id UUID NOT NULL REFERENCES groups(id),
  sender_id UUID NOT NULL REFERENCES users(id),
  msg_type TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  file_id UUID,
  created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS contacts (
  id UUID PRIMARY KEY,
  owner_id UUID NOT NULL REFERENCES users(id),
  contact_user_id UUID NOT NULL REFERENCES users(id),
  nickname TEXT NOT NULL,
  source TEXT DEFAULT 'manual',
  created_at BIGINT NOT NULL,
  UNIQUE(owner_id, contact_user_id)
);

CREATE TABLE IF NOT EXISTS blocked_users (
  blocker_id UUID NOT NULL REFERENCES users(id),
  blocked_id UUID NOT NULL REFERENCES users(id),
  created_at BIGINT NOT NULL,
  PRIMARY KEY (blocker_id, blocked_id)
);

CREATE TABLE IF NOT EXISTS statuses (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id),
  content TEXT NOT NULL,
  bg_color TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS call_logs (
  id UUID PRIMARY KEY,
  caller_id UUID NOT NULL,
  callee_id UUID NOT NULL,
  call_type TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at BIGINT NOT NULL
);
