const Database = require('better-sqlite3');
const path = require('path');
const db = new Database(path.join(__dirname, '..', 'data.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    name TEXT,
    is_pro INTEGER DEFAULT 0,
    is_admin INTEGER DEFAULT 0,
    plan TEXT DEFAULT 'free',
    stripe_customer_id TEXT,
    stripe_subscription_id TEXT,
    subscription_status TEXT DEFAULT 'inactive',
    subscription_end_date TEXT,
    reset_token TEXT,
    reset_token_expires TEXT,
    gdpr_consent INTEGER DEFAULT 0,
    gdpr_consent_date TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    last_seen TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    scan_type TEXT DEFAULT 'medication',
    product_name TEXT,
    product_type TEXT,
    safety_score INTEGER DEFAULT 0,
    overall_risk TEXT DEFAULT 'Low risk',
    harmful_count INTEGER DEFAULT 0,
    result TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS promo_codes (
    code TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    used INTEGER DEFAULT 0,
    used_by TEXT,
    used_at TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS processed_webhooks (
    id TEXT PRIMARY KEY,
    processed_at TEXT DEFAULT (datetime('now'))
  );
  CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_rt_hash ON refresh_tokens(token_hash);
`);

const insertCode = db.prepare('INSERT OR IGNORE INTO promo_codes (code, type) VALUES (?, ?)');
const seedAll = db.transaction(() => {
  ['SENIOR-R9K3WX','SENIOR-HMVPQN','SENIOR-TJBZ4F','SENIOR-CYLV8S','SENIOR-3GDNKU',
   'SENIOR-WNBFQ5','SENIOR-E6PKYR','SENIOR-7ZSBT4','SENIOR-JMVH2X','SENIOR-CU8N3D',
   'SENIOR-5QGYWF','SENIOR-XKDR9L','SENIOR-4FJTV8','SENIOR-BNZM6H','SENIOR-WPCY3S',
   'SENIOR-8TLQVE','SENIOR-DKRJ5N','SENIOR-GNHF2W','SENIOR-M7XBQZ','SENIOR-6RVTP4'
  ].forEach(c => insertCode.run(c, 'vip'));
  ['SENIOR6-2KHWFM','SENIOR6-VNBXJ7','SENIOR6-Q4GRCS','SENIOR6-8FTZPD','SENIOR6-YW6MKL',
   'SENIOR6-3XRNBH','SENIOR6-CDPJ9F','SENIOR6-7GWQTV','SENIOR6-KNJZX2','SENIOR6-4BMSRY',
   'SENIOR6-FTXH5W','SENIOR6-9PGVNE','SENIOR6-ZQLK3C','SENIOR6-RWJM8D','SENIOR6-5YXBTN'
  ].forEach(c => insertCode.run(c, 'vip6'));
  ['SENIOR-LIFE-K2MXJFWN','SENIOR-LIFE-V7BRZQTH','SENIOR-LIFE-4GYCSPKW','SENIOR-LIFE-NDJHFX83','SENIOR-LIFE-8RKMZTPQ',
   'SENIOR-LIFE-WXGFV5LC','SENIOR-LIFE-3TBSKNZR','SENIOR-LIFE-PHCJY6FW','SENIOR-LIFE-DWMX4NBQ','SENIOR-LIFE-6YZTVKRJ'
  ].forEach(c => insertCode.run(c, 'lifetime'));
});
seedAll();

const userQ = {
  create: db.prepare('INSERT INTO users (id,email,password_hash,name,gdpr_consent,gdpr_consent_date) VALUES (?,?,?,?,?,?)'),
  byEmail: db.prepare('SELECT * FROM users WHERE email=?'),
  byId: db.prepare('SELECT * FROM users WHERE id=?'),
  byResetToken: db.prepare("SELECT * FROM users WHERE reset_token=? AND reset_token_expires > datetime('now')"),
  updateLastSeen: db.prepare("UPDATE users SET last_seen=datetime('now') WHERE id=?"),
  updatePro: db.prepare('UPDATE users SET is_pro=?,plan=?,stripe_customer_id=?,stripe_subscription_id=?,subscription_status=?,subscription_end_date=? WHERE id=?'),
  deactivatePro: db.prepare("UPDATE users SET is_pro=0,plan='free',subscription_status='cancelled' WHERE stripe_subscription_id=?"),
  setResetToken: db.prepare("UPDATE users SET reset_token=?,reset_token_expires=datetime('now','+1 hour') WHERE email=?"),
  clearResetToken: db.prepare('UPDATE users SET reset_token=NULL,reset_token_expires=NULL,password_hash=? WHERE id=?'),
};
const scanQ = {
  create: db.prepare('INSERT INTO scans (id,user_id,scan_type,product_name,product_type,safety_score,overall_risk,harmful_count,result) VALUES (?,?,?,?,?,?,?,?,?)'),
  monthCount: db.prepare("SELECT COUNT(*) as count FROM scans WHERE user_id=? AND strftime('%Y-%m',created_at)=strftime('%Y-%m','now')"),
  recent: db.prepare('SELECT id,scan_type,product_name,product_type,safety_score,overall_risk,harmful_count,created_at FROM scans WHERE user_id=? ORDER BY created_at DESC LIMIT 30'),
};
const promoQ = {
  find: db.prepare('SELECT * FROM promo_codes WHERE code=? AND used=0'),
  use: db.prepare('UPDATE promo_codes SET used=1,used_by=?,used_at=datetime("now") WHERE code=?'),
};
const webhookQ = {
  seen: db.prepare('SELECT id FROM processed_webhooks WHERE id=?'),
  record: db.prepare('INSERT OR IGNORE INTO processed_webhooks (id) VALUES (?)'),
};
const rtQ = {
  create: db.prepare('INSERT INTO refresh_tokens (id,user_id,token_hash,expires_at) VALUES (?,?,?,?)'),
  find: db.prepare("SELECT * FROM refresh_tokens WHERE token_hash=? AND used=0 AND expires_at > datetime('now')"),
  use: db.prepare('UPDATE refresh_tokens SET used=1 WHERE id=?'),
  revokeAll: db.prepare('UPDATE refresh_tokens SET used=1 WHERE user_id=?'),
};
module.exports = { db, userQ, scanQ, promoQ, webhookQ, rtQ };
