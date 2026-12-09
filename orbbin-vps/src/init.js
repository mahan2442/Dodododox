require('dotenv').config();
const bcrypt = require('bcryptjs');
const { pool } = require('./db');

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(30) UNIQUE NOT NULL,
      email VARCHAR(254) UNIQUE,
      phone VARCHAR(20) UNIQUE,
      password_hash TEXT NOT NULL,
      display_name VARCHAR(80) NOT NULL,
      role VARCHAR(20) NOT NULL DEFAULT 'user' CHECK (role IN ('user','owner','admin')),
      admin_scope VARCHAR(30),
      rank VARCHAR(20) NOT NULL DEFAULT 'normal' CHECK (rank IN ('normal','gold','star','diamond','legendary')),
      followers_count INTEGER NOT NULL DEFAULT 0 CHECK (followers_count >= 0),
      orb_balance BIGINT NOT NULL DEFAULT 0 CHECK (orb_balance >= 0),
      earnings_balance_rial BIGINT NOT NULL DEFAULT 0 CHECK (earnings_balance_rial >= 0),
      stream_key_hash TEXT,
      email_verified BOOLEAN NOT NULL DEFAULT false,
      phone_verified BOOLEAN NOT NULL DEFAULT false,
      is_active BOOLEAN NOT NULL DEFAULT true,
      totp_secret TEXT,
      totp_enabled BOOLEAN NOT NULL DEFAULT false,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS follows (
      follower_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      followed_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (follower_id, followed_id),
      CHECK (follower_id <> followed_id)
    );
    CREATE TABLE IF NOT EXISTS payments (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id),
      amount_rial BIGINT NOT NULL CHECK (amount_rial > 0),
      orb_amount BIGINT NOT NULL CHECK (orb_amount > 0),
      authority TEXT UNIQUE,
      status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','paid','failed')),
      ref_id TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      verified_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS ledger (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id),
      entry_type VARCHAR(30) NOT NULL,
      orb_delta BIGINT NOT NULL,
      amount_rial BIGINT NOT NULL DEFAULT 0,
      reference TEXT,
      note TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS donations (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id),
      amount_rial BIGINT NOT NULL CHECK(amount_rial > 0), authority TEXT UNIQUE,
      status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','paid','failed')),
      ref_id TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), verified_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS withdrawals (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id),
      amount_rial BIGINT NOT NULL CHECK (amount_rial > 0),
      status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','paid','rejected')),
      payout_details TEXT NOT NULL,
      reviewed_by BIGINT REFERENCES users(id),
      reviewed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS rank_requests (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id),
      requested_rank VARCHAR(20) NOT NULL,
      message TEXT NOT NULL DEFAULT '',
      status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
      reviewed_by BIGINT REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE UNIQUE INDEX IF NOT EXISTS rank_requests_one_pending_per_user ON rank_requests(user_id) WHERE status='pending';
    CREATE TABLE IF NOT EXISTS support_tickets (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id),
      subject VARCHAR(160) NOT NULL,
      message TEXT NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'open' CHECK (status IN ('open','answered','closed')),
      reply TEXT,
      replied_by BIGINT REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      replied_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS support_attachments (
      id BIGSERIAL PRIMARY KEY, ticket_id BIGINT NOT NULL REFERENCES support_tickets(id) ON DELETE CASCADE,
      storage_name TEXT NOT NULL UNIQUE, original_name VARCHAR(180) NOT NULL, mime_type VARCHAR(100) NOT NULL,
      size_bytes BIGINT NOT NULL CHECK(size_bytes >= 0), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS support_messages (
      id BIGSERIAL PRIMARY KEY, ticket_id BIGINT NOT NULL REFERENCES support_tickets(id) ON DELETE CASCADE,
      sender_id BIGINT NOT NULL REFERENCES users(id), message TEXT NOT NULL CHECK(length(message)<=5000),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS support_messages_ticket_idx ON support_messages(ticket_id,id);
    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY,
      actor_id BIGINT REFERENCES users(id),
      action VARCHAR(100) NOT NULL,
      target_user_id BIGINT REFERENCES users(id),
      details JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS otp_codes (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      destination VARCHAR(254) NOT NULL,
      code_hash TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      consumed_at TIMESTAMPTZ,
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE otp_codes ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE IF NOT EXISTS stream_bot_messages (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      message VARCHAR(500) NOT NULL, interval_minutes INTEGER NOT NULL CHECK(interval_minutes BETWEEN 1 AND 1440),
      enabled BOOLEAN NOT NULL DEFAULT true, last_sent_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS stream_bot_due_idx ON stream_bot_messages(user_id,enabled,last_sent_at);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS earnings_balance_rial BIGINT NOT NULL DEFAULT 0 CHECK (earnings_balance_rial >= 0);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT true;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN NOT NULL DEFAULT false;
    CREATE UNIQUE INDEX IF NOT EXISTS users_single_owner_idx ON users(role) WHERE role='owner';
    CREATE TABLE IF NOT EXISTS platform_settings (setting_key TEXT PRIMARY KEY, setting_value JSONB NOT NULL, updated_by BIGINT REFERENCES users(id), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
    INSERT INTO platform_settings(setting_key,setting_value) VALUES('legendary_share_toman','8000'::jsonb) ON CONFLICT(setting_key) DO NOTHING;
    CREATE TABLE IF NOT EXISTS login_failures (
      identity_key TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0,
      first_failed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), locked_until TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS channel_bans (
      channel_owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      banned_user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      reason TEXT NOT NULL DEFAULT '', created_by BIGINT REFERENCES users(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(channel_owner_id,banned_user_id), CHECK(channel_owner_id <> banned_user_id)
    );
    CREATE TABLE IF NOT EXISTS channel_moderation_requests (
      id BIGSERIAL PRIMARY KEY, channel_owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      target_user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      action VARCHAR(10) NOT NULL CHECK(action IN ('ban','unban')), reason TEXT NOT NULL DEFAULT '',
      requested_by BIGINT NOT NULL REFERENCES users(id), status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
      reviewed_by BIGINT REFERENCES users(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), reviewed_at TIMESTAMPTZ,
      CHECK(channel_owner_id <> target_user_id)
    );
    CREATE INDEX IF NOT EXISTS channel_moderation_pending_idx ON channel_moderation_requests(status,created_at DESC);
    CREATE TABLE IF NOT EXISTS stream_settings (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, title VARCHAR(160) NOT NULL DEFAULT '',
      category_slug VARCHAR(80) NOT NULL DEFAULT 'gaming', is_live BOOLEAN NOT NULL DEFAULT false,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS gifts (
      id BIGSERIAL PRIMARY KEY, sender_id BIGINT NOT NULL REFERENCES users(id), recipient_id BIGINT NOT NULL REFERENCES users(id),
      orb_amount BIGINT NOT NULL CHECK(orb_amount > 0), gift_type VARCHAR(40) NOT NULL DEFAULT 'custom',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS subscriptions (
      id BIGSERIAL PRIMARY KEY, subscriber_id BIGINT NOT NULL REFERENCES users(id), channel_owner_id BIGINT NOT NULL REFERENCES users(id),
      tier VARCHAR(30) NOT NULL DEFAULT 'basic', status VARCHAR(20) NOT NULL DEFAULT 'active', expires_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(subscriber_id,channel_owner_id), CHECK(subscriber_id <> channel_owner_id)
    );
    ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
    CREATE TABLE IF NOT EXISTS channel_moderators (
      channel_owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      moderator_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      private_to_streamer BOOLEAN NOT NULL DEFAULT false,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY(channel_owner_id,moderator_id), CHECK(channel_owner_id <> moderator_id)
    );
    CREATE TABLE IF NOT EXISTS chat_messages (
      id BIGSERIAL PRIMARY KEY, channel_owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, message TEXT NOT NULL CHECK(length(message)<=1000),
      private_to_streamer BOOLEAN NOT NULL DEFAULT false, gift_id BIGINT REFERENCES gifts(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), deleted_at TIMESTAMPTZ, deleted_by BIGINT REFERENCES users(id)
    );
    CREATE INDEX IF NOT EXISTS chat_channel_created_idx ON chat_messages(channel_owner_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS ledger_user_created_idx ON ledger(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS payments_user_created_idx ON payments(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS withdrawals_user_created_idx ON withdrawals(user_id, created_at DESC);
  `);

  const username = process.env.OWNER_USERNAME;
  const email = process.env.OWNER_EMAIL;
  const password = process.env.OWNER_PASSWORD;
  if (!username || !email || !password || username.includes('CHANGE_ME') || email.includes('CHANGE_ME') || password.includes('CHANGE_ME')) {
    const message='OWNER_USERNAME, OWNER_EMAIL and a strong unique OWNER_PASSWORD must be set before startup.';
    if(process.env.NODE_ENV==='production')throw new Error(message);
    console.warn(message);
  } else {
    const found = await pool.query("SELECT id FROM users WHERE role='owner' LIMIT 1");
    if (found.rowCount === 0) {
      const hash = await bcrypt.hash(password, 12);
      await pool.query(
        `INSERT INTO users(username,email,password_hash,display_name,role,email_verified)
         VALUES($1,$2,$3,$4,'owner',true)`,
        [username.toLowerCase(), email.toLowerCase(), hash, process.env.OWNER_DISPLAY_NAME || 'ORB BIN Owner']
      );
      console.log('Initial owner account created from environment.');
    } else {
      console.log('Owner already exists; environment credentials will not overwrite it.');
    }
  }
}
module.exports = { init };
if (require.main === module) init().then(() => pool.end()).catch(e => { console.error(e); process.exit(1); });
