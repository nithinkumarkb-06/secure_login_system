'use strict';

const { db } = require('../database/db');

/**
 * requireAuth middleware
 * Protects routes that need an authenticated session.
 */
function requireAuth(req, res, next) {
  if (req.session && req.session.userId) {
    return next();
  }
  req.session.returnTo = req.originalUrl;
  res.redirect('/');
}

/**
 * requireAdmin middleware
 * Protects routes that require the admin role.
 * Must be used AFTER requireAuth.
 */
function requireAdmin(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.redirect('/');
  }
  const user = db
    .prepare("SELECT role FROM users WHERE id = ?")
    .get(req.session.userId);

  if (!user || user.role !== 'admin') {
    return res.status(403).sendFile('403.html', { root: './public' });
  }
  next();
}

/**
 * requireGuest middleware
 * Prevents already-logged-in users from seeing login/register pages.
 */
function requireGuest(req, res, next) {
  if (req.session && req.session.userId) {
    return res.redirect('/dashboard');
  }
  next();
}

module.exports = { requireAuth, requireAdmin, requireGuest };

