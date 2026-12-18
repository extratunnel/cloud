-- SPDX-License-Identifier: AGPL-3.0-only
-- SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
-- Phone sign-in for the ExtraTunnel security apps (Android first, desktop too), device posture,
-- community number reports and the breach-check cache. See AUTH.md.
-- Codes and tokens are stored only as hashes. No message contents, contacts or app lists are stored.

-- users: email becomes optional (an account can start from a phone number), plus phone and verification times.
-- Every existing user signed in by an emailed link, so their email counts as verified.
CREATE TABLE users_v3 (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE,
  name TEXT,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER,
  phone TEXT UNIQUE,
  phone_verified_at INTEGER,
  email_verified_at INTEGER
);
INSERT INTO users_v3(id, email, name, created_at, last_login_at, email_verified_at)
  SELECT id, email, name, created_at, last_login_at, COALESCE(last_login_at, created_at) FROM users;
DROP TABLE users;
ALTER TABLE users_v3 RENAME TO users;

-- One SMS code request. code_hash is NULL when the SMS provider checks the code itself (Twilio Verify).
CREATE TABLE phone_challenges (
  id TEXT PRIMARY KEY,
  phone TEXT NOT NULL,
  code_hash TEXT,
  salt TEXT NOT NULL,
  delivery TEXT NOT NULL,
  provider TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  ip_hash TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  locked_at INTEGER
);
CREATE INDEX phone_challenges_phone ON phone_challenges(phone, created_at);

CREATE TABLE email_challenges (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  email TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  locked_at INTEGER
);
CREATE INDEX email_challenges_user ON email_challenges(user_id, created_at);

-- App sessions: opaque bearer tokens (ets_…), stored as SHA-256, 90 days sliding.
CREATE TABLE app_sessions (
  id_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  device_id TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX app_sessions_user ON app_sessions(user_id);

-- Devices and their latest posture: check results (pass/fail/unknown/n_a), a score and counts only.
CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  workspace_id TEXT,
  install_hash TEXT,
  platform TEXT NOT NULL,
  model TEXT,
  os TEXT,
  app_version TEXT,
  name TEXT,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  score INTEGER,
  passed INTEGER,
  failed INTEGER,
  unknown INTEGER,
  checks TEXT,
  posture_at INTEGER
);
CREATE INDEX devices_user ON devices(user_id);
CREATE INDEX devices_ws ON devices(workspace_id);

CREATE TABLE device_posture (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  ts INTEGER NOT NULL,
  score INTEGER NOT NULL,
  passed INTEGER NOT NULL,
  failed INTEGER NOT NULL,
  unknown INTEGER NOT NULL,
  checks TEXT NOT NULL
);
CREATE INDEX device_posture_dev ON device_posture(device_id, ts);

-- Community number reports: one current report per user per number.
CREATE TABLE number_reports (
  e164 TEXT NOT NULL,
  user_id TEXT NOT NULL,
  category TEXT NOT NULL,
  note TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (e164, user_id)
);
CREATE INDEX number_reports_user ON number_reports(user_id, updated_at);

-- Breach-check results, keyed by a hash of provider + email, kept 24 hours.
CREATE TABLE breach_cache (
  key_hash TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  result TEXT NOT NULL,
  fetched_at INTEGER NOT NULL
);
