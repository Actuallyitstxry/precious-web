-- PreciousT Collection CMS — D1 schema (re-runnable)
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS dresses (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  category    TEXT NOT NULL,
  colour      TEXT NOT NULL DEFAULT '',
  sizes       TEXT NOT NULL DEFAULT '[]',   -- JSON array e.g. ["S","M"]
  price       INTEGER NOT NULL DEFAULT 0,   -- rand, whole number
  available   INTEGER NOT NULL DEFAULT 1,   -- 1 = available, 0 = unavailable
  published   INTEGER NOT NULL DEFAULT 1,   -- 1 = visible on website
  images      TEXT NOT NULL DEFAULT '[]',   -- JSON array of image URLs (first = cover)
  bookings    TEXT NOT NULL DEFAULT '[]',   -- JSON array [{start:"YYYY-MM-DD",days:5}]
  sort_order  INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_dresses_category ON dresses(category, sort_order);

CREATE TABLE IF NOT EXISTS categories (
  name       TEXT PRIMARY KEY,
  tagline    TEXT NOT NULL DEFAULT '',
  image_url  TEXT NOT NULL DEFAULT '',
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS pricing_tiers (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  tier       TEXT NOT NULL,
  price      TEXT NOT NULL,
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS guideline_sections (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  heading    TEXT NOT NULL,
  body_type  TEXT NOT NULL DEFAULT 'list' CHECK (body_type IN ('list','paragraph')),
  body_text  TEXT NOT NULL DEFAULT '',
  items      TEXT NOT NULL DEFAULT '[]',
  sort_order INTEGER NOT NULL DEFAULT 0
);

-- Brand name, WhatsApp number, description, hero/footer text, etc.
CREATE TABLE IF NOT EXISTS settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS admin_users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,              -- pbkdf2$iterations$salt$hash (never plaintext)
  role          TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('owner','admin')),
  created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- Only a SHA-256 hash of the session token is stored.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,              -- unix seconds
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

-- Brute-force protection
CREATE TABLE IF NOT EXISTS login_attempts (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  key        TEXT NOT NULL,                 -- email + '|' + ip
  at         INTEGER NOT NULL               -- unix seconds
);
CREATE INDEX IF NOT EXISTS idx_login_attempts ON login_attempts(key, at);
