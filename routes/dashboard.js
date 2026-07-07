'use strict';

const express = require('express');
const { requireAuth } = require('../middleware/auth');
const { db } = require('../database/db');

const router = express.Router();

// ── GET /dashboard ────────────────────────────────────────────────────────────

router.get('/dashboard', requireAuth, (req, res) => {
  const user = db
    .prepare('SELECT id, username, email, totp_enabled, created_at FROM users WHERE id = ?')
    .get(req.session.userId);

  if (!user) {
    req.session.destroy(() => {});
    return res.redirect('/');
  }

  // Serve the dashboard HTML (static file handled separately)
  res.sendFile('dashboard.html', { root: './public' });
});

// ── GET /api/me — JSON user info for the dashboard page ──────────────────────

router.get('/api/me', requireAuth, (req, res) => {
  const user = db
    .prepare('SELECT id, username, email, totp_enabled, created_at FROM users WHERE id = ?')
    .get(req.session.userId);

  if (!user) {
    return res.status(404).json({ error: 'User not found.' });
  }

  res.json({ user });
});

module.exports = router;
