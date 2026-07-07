'use strict';

const express   = require('express');
const bcrypt    = require('bcryptjs');
const speakeasy = require('speakeasy');
const QRCode    = require('qrcode');
const { body, validationResult } = require('express-validator');
const { db }    = require('../database/db');

const router = express.Router();

const BCRYPT_ROUNDS = 12;
const LOCK_DURATION_MS = 15 * 60 * 1000; // 15 minutes
const MAX_FAILED_ATTEMPTS = 5;

// ── Validation rules ──────────────────────────────────────────────────────────

const registerRules = [
  body('username')
    .trim()
    .isLength({ min: 3, max: 20 }).withMessage('Username must be 3–20 characters.')
    .matches(/^[a-zA-Z0-9_]+$/).withMessage('Username can only contain letters, numbers, and underscores.'),
  body('email')
    .trim()
    .isEmail().withMessage('Please enter a valid email address.')
    .normalizeEmail(),
  body('password')
    .isLength({ min: 8 }).withMessage('Password must be at least 8 characters.')
    .matches(/[A-Z]/).withMessage('Password must contain at least one uppercase letter.')
    .matches(/[a-z]/).withMessage('Password must contain at least one lowercase letter.')
    .matches(/[0-9]/).withMessage('Password must contain at least one digit.')
    .matches(/[^a-zA-Z0-9]/).withMessage('Password must contain at least one special character.'),
  body('confirmPassword')
    .custom((value, { req }) => {
      if (value !== req.body.password) throw new Error('Passwords do not match.');
      return true;
    }),
];

const loginRules = [
  body('username').trim().notEmpty().withMessage('Username is required.'),
  body('password').notEmpty().withMessage('Password is required.'),
];

// ── Helper ────────────────────────────────────────────────────────────────────

function getValidationErrors(req) {
  return validationResult(req).array().map(e => e.msg);
}

// ── POST /auth/register ───────────────────────────────────────────────────────

router.post('/register', registerRules, async (req, res) => {
  const errors = getValidationErrors(req);
  if (errors.length) {
    return res.status(400).json({ errors });
  }

  const { username, email, password } = req.body;

  try {
    // Check uniqueness — parameterized query (no SQL injection possible)
    const existingUser = db
      .prepare('SELECT id FROM users WHERE username = ? OR email = ?')
      .get([username, email]);

    if (existingUser) {
      return res.status(409).json({ errors: ['Username or email is already registered.'] });
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

    db.prepare(
      'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)'
    ).run([username, email, passwordHash]);

    return res.status(201).json({ message: 'Account created successfully. Please log in.' });
  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({ errors: ['Registration failed. Please try again.'] });
  }
});

// ── POST /auth/login ──────────────────────────────────────────────────────────

router.post('/login', loginRules, async (req, res) => {
  const errors = getValidationErrors(req);
  if (errors.length) {
    return res.status(400).json({ errors });
  }

  const { username, password } = req.body;

  try {
    // Parameterized query — safe from SQL injection
    const user = db
      .prepare('SELECT * FROM users WHERE username = ?')
      .get(username);

    // Generic error — don't reveal whether username exists
    if (!user) {
      return res.status(401).json({ errors: ['Invalid username or password.'] });
    }

    // Block deactivated accounts
    if (user.is_active === 0) {
      return res.status(403).json({ errors: ['Your account has been deactivated. Contact an administrator.'] });
    }

    // Check account lockout
    if (user.locked_until && Date.now() < user.locked_until) {
      const minutesLeft = Math.ceil((user.locked_until - Date.now()) / 60000);
      return res.status(403).json({
        errors: [`Account is temporarily locked. Try again in ${minutesLeft} minute(s).`],
      });
    }

    const passwordMatch = await bcrypt.compare(password, user.password_hash);

    if (!passwordMatch) {
      // Increment failed attempts
      const newAttempts = (user.failed_attempts || 0) + 1;
      const lockedUntil =
        newAttempts >= MAX_FAILED_ATTEMPTS ? Date.now() + LOCK_DURATION_MS : null;

      db.prepare(
        'UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?'
      ).run([newAttempts, lockedUntil, user.id]);

      const remaining = MAX_FAILED_ATTEMPTS - newAttempts;
      const msg =
        lockedUntil
          ? 'Too many failed attempts. Account locked for 15 minutes.'
          : `Invalid username or password. ${remaining > 0 ? remaining + ' attempt(s) remaining.' : ''}`;

      return res.status(401).json({ errors: [msg] });
    }

    // Reset failed attempts on successful password match
    db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(user.id);

    // If 2FA is enabled, set a temporary flag and redirect to verify
    if (user.totp_enabled) {
      req.session.pending2faUserId = user.id;
      return res.status(200).json({ requires2fa: true });
    }

    // Session fixation prevention — regenerate session ID on login
    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ errors: ['Session error. Please try again.'] });
      req.session.userId   = user.id;
      req.session.username = user.username;
      req.session.role     = user.role;
      const redirect = user.role === 'admin' ? '/admin' : '/dashboard';
      res.json({ message: 'Login successful.', redirect });
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ errors: ['Login failed. Please try again.'] });
  }
});

// ── POST /auth/verify-2fa ─────────────────────────────────────────────────────

router.post('/verify-2fa', (req, res) => {
  const pendingUserId = req.session.pending2faUserId;
  if (!pendingUserId) {
    return res.status(401).json({ errors: ['No pending 2FA session.'] });
  }

  const { token } = req.body;
  if (!token) {
    return res.status(400).json({ errors: ['TOTP token is required.'] });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(pendingUserId);
  if (!user) {
    return res.status(401).json({ errors: ['User not found.'] });
  }

  const verified = speakeasy.totp.verify({
    secret: user.totp_secret,
    encoding: 'base32',
    token: token.replace(/\s/g, ''),
    window: 1, // Allow 1 step tolerance (30s)
  });

  if (!verified) {
    return res.status(401).json({ errors: ['Invalid or expired 2FA code.'] });
  }

  delete req.session.pending2faUserId;

  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ errors: ['Session error.'] });
    req.session.userId   = user.id;
    req.session.username = user.username;
    req.session.role     = user.role;
    const redirect = user.role === 'admin' ? '/admin' : '/dashboard';
    res.json({ message: 'Login successful.', redirect });
  });
});

// ── POST /auth/setup-2fa ──────────────────────────────────────────────────────

router.post('/setup-2fa', (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({ errors: ['Not authenticated.'] });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
  if (!user) return res.status(404).json({ errors: ['User not found.'] });

  // Generate a new TOTP secret
  const secret = speakeasy.generateSecret({
    name: `SecureApp (${user.username})`,
    length: 20,
  });

  // Temporarily store secret in session until user confirms
  req.session.pending2faSecret = secret.base32;

  // Generate QR code as data URL
  QRCode.toDataURL(secret.otpauth_url, (err, dataUrl) => {
    if (err) return res.status(500).json({ errors: ['Failed to generate QR code.'] });
    res.json({ qrCode: dataUrl, secret: secret.base32 });
  });
});

// ── POST /auth/confirm-2fa ────────────────────────────────────────────────────

router.post('/confirm-2fa', (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({ errors: ['Not authenticated.'] });
  }

  const { token } = req.body;
  const secret = req.session.pending2faSecret;

  if (!secret) {
    return res.status(400).json({ errors: ['No pending 2FA setup. Start setup first.'] });
  }

  const verified = speakeasy.totp.verify({
    secret,
    encoding: 'base32',
    token: token.replace(/\s/g, ''),
    window: 1,
  });

  if (!verified) {
    return res.status(401).json({ errors: ['Invalid code. Please try again with your authenticator app.'] });
  }

  db.prepare('UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?').run([
    secret,
    req.session.userId
  ]);

  delete req.session.pending2faSecret;

  res.json({ message: '2FA enabled successfully.' });
});

// ── POST /auth/disable-2fa ────────────────────────────────────────────────────

router.post('/disable-2fa', async (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({ errors: ['Not authenticated.'] });
  }

  const { password } = req.body;
  if (!password) {
    return res.status(400).json({ errors: ['Password is required to disable 2FA.'] });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
  const match = await bcrypt.compare(password, user.password_hash);

  if (!match) {
    return res.status(401).json({ errors: ['Incorrect password.'] });
  }

  db.prepare('UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?').run(
    req.session.userId
  );

  res.json({ message: '2FA disabled.' });
});

// ── POST /auth/logout ─────────────────────────────────────────────────────────

router.post('/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ errors: ['Logout failed.'] });
    }
    res.clearCookie('sid');
    res.json({ message: 'Logged out successfully.', redirect: '/' });
  });
});

// ── GET /auth/csrf-token ──────────────────────────────────────────────────────
// Endpoint for the frontend to fetch a fresh CSRF token

router.get('/csrf-token', (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

// ── GET /auth/status ──────────────────────────────────────────────────────────

router.get('/status', (req, res) => {
  if (req.session && req.session.userId) {
    const user = db
      .prepare('SELECT id, username, email, totp_enabled, created_at FROM users WHERE id = ?')
      .get(req.session.userId);
    return res.json({ loggedIn: true, user });
  }
  res.json({ loggedIn: false });
});

module.exports = router;
