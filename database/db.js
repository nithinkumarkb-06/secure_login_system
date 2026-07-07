'use strict';

const { Database } = require('node-sqlite3-wasm');
const bcrypt   = require('bcryptjs');
const path     = require('path');
const fs       = require('fs');

const DB_DIR  = path.join(__dirname);
const DB_PATH = path.join(DB_DIR, 'app.db');

// Ensure the database directory exists
if (!fs.existsSync(DB_DIR)) {
  fs.mkdirSync(DB_DIR, { recursive: true });
}

// Clean up stale lock directory left by previous abrupt process termination
const LOCK_PATH = DB_PATH + '.lock';
if (fs.existsSync(LOCK_PATH)) {
  try {
    fs.rmdirSync(LOCK_PATH);
    console.log('🧹 Stale database lock cleared.');
  } catch (err) {
    // If it cannot be removed, another active process is holding it
    console.warn('⚠️ Active database lock detected. It may be in use by another instance.');
  }
}

const db = new Database(DB_PATH);

// Enable WAL mode for better concurrent read performance
db.exec("PRAGMA journal_mode = WAL");
// Enforce foreign key constraints
db.exec("PRAGMA foreign_keys = ON");

/**
 * Initialise the database schema.
 * Uses IF NOT EXISTS — safe to call on every startup.
 */
function initDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id              INTEGER PRIMARY KEY AUTOINCREMENT,
      username        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
      email           TEXT    NOT NULL UNIQUE COLLATE NOCASE,
      password_hash   TEXT    NOT NULL,
      role            TEXT    NOT NULL DEFAULT 'user',
      totp_secret     TEXT    DEFAULT NULL,
      totp_enabled    INTEGER DEFAULT 0,
      failed_attempts INTEGER DEFAULT 0,
      locked_until    INTEGER DEFAULT NULL,
      is_active       INTEGER DEFAULT 1,
      created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
    );
  `);

  // Migration: add columns to existing DBs that were created before this version
  const cols = db.prepare("PRAGMA table_info(users)").all().map(c => c.name);
  if (!cols.includes('role'))      db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'");
  if (!cols.includes('is_active')) db.exec("ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 1");

  console.log('📦  Database initialised at', DB_PATH);
}

/**
 * Seed the default admin account.
 * Only creates it if no admin user exists yet.
 * Default credentials: admin / Admin@1234  (change after first login!)
 */
async function seedAdmin() {
  const existing = db.prepare("SELECT id FROM users WHERE role = 'admin'").get();
  if (existing) return; // Admin already exists

  const DEFAULT_PASSWORD = 'Admin@1234';
  const hash = await bcrypt.hash(DEFAULT_PASSWORD, 12);

  db.prepare(
    "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, 'admin')"
  ).run(['admin', 'admin@secureapp.local', hash]);

  console.log('👑  Default admin seeded  →  username: admin  |  password: Admin@1234');
  console.log('⚠️   Change the admin password immediately after first login!');
}

module.exports = { db, initDb, seedAdmin };
