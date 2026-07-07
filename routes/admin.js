'use strict';

const express = require('express');
const bcrypt  = require('bcryptjs');
const { body, validationResult } = require('express-validator');
const { db }  = require('../database/db');
const { requireAuth, requireAdmin } = require('../middleware/auth');

const router = express.Router();

// Apply auth + admin guard to every admin route
router.use(requireAuth, requireAdmin);

// ── GET /admin  →  serve admin panel HTML ────────────────────────────────────
router.get('/', (req, res) => {
  res.sendFile('admin.html', { root: './public' });
});

// ── GET /admin/api/stats  →  dashboard KPIs ──────────────────────────────────
router.get('/api/stats', (req, res) => {
  const total   = db.prepare("SELECT COUNT(*) AS n FROM users").get().n;
  const admins  = db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").get().n;
  const locked  = db.prepare("SELECT COUNT(*) AS n FROM users WHERE locked_until IS NOT NULL AND locked_until > ?").get(Date.now()).n;
  const with2fa = db.prepare("SELECT COUNT(*) AS n FROM users WHERE totp_enabled = 1").get().n;
  const inactive = db.prepare("SELECT COUNT(*) AS n FROM users WHERE is_active = 0").get().n;

  res.json({ total, admins, locked, with2fa, inactive });
});

// ── GET /admin/api/users  →  paginated user list ──────────────────────────────
router.get('/api/users', (req, res) => {
  const page    = Math.max(1, parseInt(req.query.page)  || 1);
  const limit   = Math.min(50, parseInt(req.query.limit) || 20);
  const search  = (req.query.search || '').trim();
  const offset  = (page - 1) * limit;

  let query      = "SELECT id, username, email, role, totp_enabled, is_active, failed_attempts, locked_until, created_at FROM users";
  let countQuery = "SELECT COUNT(*) AS n FROM users";
  const params   = [];

  if (search) {
    const like = `%${search}%`;
    query      += " WHERE username LIKE ? OR email LIKE ?";
    countQuery += " WHERE username LIKE ? OR email LIKE ?";
    params.push(like, like);
  }

  query += " ORDER BY created_at DESC LIMIT ? OFFSET ?";

  const users = db.prepare(query).all([...params, limit, offset]);
  const total = db.prepare(countQuery).get(params).n;

  res.json({ users, total, page, limit, pages: Math.ceil(total / limit) });
});

// ── GET /admin/api/users/:id  →  single user detail ──────────────────────────
router.get('/api/users/:id', (req, res) => {
  const user = db
    .prepare("SELECT id, username, email, role, totp_enabled, is_active, failed_attempts, locked_until, created_at FROM users WHERE id = ?")
    .get(req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json({ user });
});

// ── PATCH /admin/api/users/:id/role  →  promote/demote ───────────────────────
router.patch('/api/users/:id/role', [
  body('role').isIn(['user', 'admin']).withMessage('Role must be "user" or "admin".')
], (req, res) => {
  const errors = validationResult(req).array();
  if (errors.length) return res.status(400).json({ errors: errors.map(e => e.msg) });

  const targetId = parseInt(req.params.id);

  // Prevent admin from demoting themselves
  if (targetId === req.session.userId && req.body.role !== 'admin') {
    return res.status(400).json({ errors: ['You cannot demote your own admin account.'] });
  }

  const result = db.prepare("UPDATE users SET role = ? WHERE id = ?").run([req.body.role, targetId]);
  if (result.changes === 0) return res.status(404).json({ error: 'User not found.' });

  res.json({ message: `Role updated to "${req.body.role}".` });
});

// ── PATCH /admin/api/users/:id/status  →  activate / deactivate ──────────────
router.patch('/api/users/:id/status', [
  body('is_active').isBoolean().withMessage('is_active must be boolean.')
], (req, res) => {
  const errors = validationResult(req).array();
  if (errors.length) return res.status(400).json({ errors: errors.map(e => e.msg) });

  const targetId  = parseInt(req.params.id);
  const isActive  = req.body.is_active ? 1 : 0;

  if (targetId === req.session.userId && !isActive) {
    return res.status(400).json({ errors: ['You cannot deactivate your own account.'] });
  }

  const result = db.prepare("UPDATE users SET is_active = ? WHERE id = ?").run([isActive, targetId]);
  if (result.changes === 0) return res.status(404).json({ error: 'User not found.' });

  res.json({ message: isActive ? 'User activated.' : 'User deactivated.' });
});

// ── PATCH /admin/api/users/:id/unlock  →  clear lockout ──────────────────────
router.patch('/api/users/:id/unlock', (req, res) => {
  const result = db
    .prepare("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?")
    .run(req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'User not found.' });
  res.json({ message: 'Account unlocked and failed attempts reset.' });
});

// ── PATCH /admin/api/users/:id/reset-2fa  →  disable 2FA for a user ──────────
router.patch('/api/users/:id/reset-2fa', (req, res) => {
  const result = db
    .prepare("UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?")
    .run(req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'User not found.' });
  res.json({ message: '2FA has been reset for this user.' });
});

// ── DELETE /admin/api/users/:id  →  delete user ──────────────────────────────
router.delete('/api/users/:id', (req, res) => {
  const targetId = parseInt(req.params.id);

  if (targetId === req.session.userId) {
    return res.status(400).json({ errors: ['You cannot delete your own account.'] });
  }

  const result = db.prepare("DELETE FROM users WHERE id = ?").run(targetId);
  if (result.changes === 0) return res.status(404).json({ error: 'User not found.' });

  res.json({ message: 'User deleted permanently.' });
});

module.exports = router;
