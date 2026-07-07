# 🔐 SecureApp — Secure Login System

A full-stack secure authentication web application built with Node.js and Express.

![Node.js](https://img.shields.io/badge/Node.js-18%2B-green?style=flat-square&logo=node.js)
![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)
![Security](https://img.shields.io/badge/Security-bcrypt%20%7C%202FA%20%7C%20CSRF-purple?style=flat-square)

---

## ✨ Features

| Feature | Details |
|---|---|
| 🔑 **Password Hashing** | bcrypt with cost factor 12 — never stored in plaintext |
| 🛡️ **SQL Injection Protection** | 100% parameterized queries via `better-sqlite3` |
| 🍪 **Session Management** | Server-side sessions with `httpOnly`, `sameSite: strict` cookies |
| 🔄 **Session Fixation Prevention** | Session ID regenerated on every login |
| 🚫 **Brute-Force Protection** | Rate limiting (10 attempts / 15 min per IP) + account lockout (5 failed attempts) |
| 🔒 **CSRF Protection** | Token-based CSRF defense on all state-changing routes |
| 🪖 **Security Headers** | Helmet.js — CSP, X-Frame-Options, HSTS, and more |
| 📱 **Two-Factor Auth (2FA)** | TOTP via Google Authenticator / Authy (opt-in) |
| ✅ **Input Validation** | Server-side via `express-validator` + client-side UX feedback |
| 🎨 **Premium UI** | Dark glassmorphism design with animated security score |

---

## 🚀 Quick Start

### Prerequisites
- [Node.js](https://nodejs.org/) **v18 or higher**
- npm (comes with Node.js)

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/secure_web_app.git
cd secure_web_app
```

### 2. Install dependencies
```bash
npm install
```

### 3. Set up environment variables
```bash
# Copy the example file
cp .env.example .env
```

Then open `.env` and fill in your `SESSION_SECRET`:
```env
SESSION_SECRET=your_very_long_random_secret_here
NODE_ENV=development
PORT=3000
```

> **Tip:** Generate a strong secret with:
> ```bash
> node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
> ```

### 4. Run the application
```bash
# Development (with auto-reload)
npm run dev

# Production
npm start
```

### 5. Open in your browser
```
http://localhost:3000
```

---

## 🗂️ Project Structure

```
secure_web_app/
├── .gitignore              # Excludes secrets, DB files, node_modules
├── .env.example            # Environment variable template (safe to commit)
├── .env                    # Your real secrets (NOT committed)
├── README.md
├── package.json
├── server.js               # Express app + middleware setup
├── database/
│   └── db.js               # SQLite schema & connection
├── routes/
│   ├── auth.js             # Register, login, logout, 2FA routes
│   └── dashboard.js        # Protected dashboard + /api/me
├── middleware/
│   └── auth.js             # requireAuth & requireGuest guards
└── public/
    ├── index.html          # Login page
    ├── register.html       # Registration page
    ├── dashboard.html      # Protected dashboard
    ├── verify-2fa.html     # 2FA verification
    ├── css/style.css       # Glassmorphism dark theme
    └── js/main.js          # Client-side logic
```

---

## 🔒 Security Details

### What's protected
- **Passwords** are hashed with bcrypt (cost 12) — even if the DB is leaked, passwords are safe
- **SQL injection** is impossible — all queries use parameterized statements
- **CSRF attacks** are blocked — every mutating request requires a valid CSRF token
- **Brute-force** is mitigated — rate limiting + temporary account lockout after 5 failed attempts
- **Session hijacking** is mitigated — `httpOnly` + `sameSite: strict` cookies, server-side sessions
- **Clickjacking** is prevented — `X-Frame-Options: DENY` via Helmet

### What's NOT stored in the repo
- `.env` — your session secret
- `database/*.db` — user data (SQLite files)
- `sessions/` — session store files
- `node_modules/` — npm packages

---

## 📱 Two-Factor Authentication

2FA is **opt-in**. After logging in:
1. Go to your dashboard
2. Click **"Enable 2FA"**
3. Scan the QR code with Google Authenticator, Authy, or any TOTP app
4. Enter the 6-digit code to confirm
5. 2FA is now active — future logins will require your code

---

## 🧪 Testing Security Features

```bash
# Test SQL injection (should be safely handled)
# Username: ' OR 1=1 --

# Test rate limiting: attempt login >10 times in 15 minutes
# Test brute-force lockout: fail login 5 times with a real username
```

---

## 📦 Dependencies

| Package | Purpose |
|---|---|
| `express` | Web framework |
| `bcryptjs` | Password hashing |
| `better-sqlite3` | SQLite database (sync API) |
| `express-session` | Session middleware |
| `connect-sqlite3` | Session store |
| `csurf` | CSRF protection |
| `express-rate-limit` | Rate limiting |
| `express-validator` | Input validation |
| `helmet` | Security headers |
| `speakeasy` | TOTP 2FA |
| `qrcode` | QR code generation |
| `dotenv` | Environment variables |

---

## 📄 License

MIT — see [LICENSE](LICENSE) for details.
