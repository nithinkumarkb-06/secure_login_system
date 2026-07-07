'use strict';

require('dotenv').config();

const express      = require('express');
const session      = require('express-session');
const FileStore    = require('session-file-store')(session);
const helmet       = require('helmet');
const rateLimit    = require('express-rate-limit');
const csurf        = require('csurf');
const path         = require('path');

const authRoutes      = require('./routes/auth');
const dashboardRoutes = require('./routes/dashboard');
const adminRoutes     = require('./routes/admin');
const { initDb, seedAdmin } = require('./database/db');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Database ────────────────────────────────────────────────────────────────
initDb();
seedAdmin().catch(err => console.error('Admin seed failed:', err));

// ── Security headers via Helmet ──────────────────────────────────────────────
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc:  ["'self'"],
        scriptSrc:   ["'self'"],
        styleSrc:    ["'self'", 'https://fonts.googleapis.com', "'unsafe-inline'"],
        fontSrc:     ["'self'", 'https://fonts.gstatic.com'],
        imgSrc:      ["'self'", 'data:'],
        connectSrc:  ["'self'"],
      },
    },
  })
);

// ── Body parsers ─────────────────────────────────────────────────────────────
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

// ── Session ───────────────────────────────────────────────────────────────────
app.use(
  session({
    store: new FileStore({
      path: path.join(__dirname, 'sessions'),
      ttl: 60 * 60 * 2,     // 2 hours in seconds
      reapInterval: 3600,
      logFn: () => {},       // Suppress verbose file-store logs
    }),
    secret: process.env.SESSION_SECRET || 'changeme-in-production',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 1000 * 60 * 60 * 2, // 2 hours
    },
    name: 'sid', // Don't use default 'connect.sid'
  })
);

// ── CSRF protection ───────────────────────────────────────────────────────────
const csrfProtection = csurf();
app.use(csrfProtection);

// Make CSRF token available to all responses
app.use((req, res, next) => {
  res.locals.csrfToken = req.csrfToken();
  next();
});

// ── Rate limiting (applied to auth routes) ────────────────────────────────────
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: process.env.NODE_ENV === 'production' ? 10 : 1000,
  message: { error: 'Too many attempts from this IP. Please try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// ── Static files ──────────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')));

// ── Routes ────────────────────────────────────────────────────────────────────
app.use('/auth', authLimiter, authRoutes);
app.use('/', dashboardRoutes);
app.use('/admin', adminRoutes);

// ── CSRF error handler ────────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  if (err.code === 'EBADCSRFTOKEN') {
    return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
  }
  console.error(err.stack);
  res.status(500).json({ error: 'Internal server error.' });
});

// ── Start ─────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`✅  Secure app running at http://localhost:${PORT}`);
  console.log(`   Environment: ${process.env.NODE_ENV || 'development'}`);
});

module.exports = app;
