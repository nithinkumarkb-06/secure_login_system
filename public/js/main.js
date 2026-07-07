/* ── Shared utility: fetch CSRF token ─────────────────────────── */
async function getCsrfToken() {
  const res = await fetch('/auth/csrf-token');
  const data = await res.json();
  return data.csrfToken;
}

/* ── Show alert banner ────────────────────────────────────────── */
function showAlert(containerId, message, type = 'error') {
  const el = document.getElementById(containerId);
  if (!el) return;
  const icon = type === 'error' ? '⚠️' : type === 'success' ? '✅' : 'ℹ️';
  el.className = `alert alert-${type}`;
  el.innerHTML = `<span>${icon}</span><span>${message}</span>`;
  el.style.display = 'flex';
  el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function hideAlert(containerId) {
  const el = document.getElementById(containerId);
  if (el) el.style.display = 'none';
}

/* ── Set button loading state ─────────────────────────────────── */
function setLoading(btn, loading) {
  if (loading) {
    btn.classList.add('btn-loading');
    btn.disabled = true;
  } else {
    btn.classList.remove('btn-loading');
    btn.disabled = false;
  }
}

/* ── Password strength calculator ────────────────────────────── */
function calcStrength(pw) {
  let score = 0;
  if (pw.length >= 8)  score++;
  if (pw.length >= 12) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++;
  if (/[^a-zA-Z0-9]/.test(pw)) score++;
  return Math.min(4, Math.floor(score * 0.9));
}

function updateStrengthMeter(pw, barsSelector, labelId) {
  const bars   = document.querySelectorAll(barsSelector);
  const label  = document.getElementById(labelId);
  if (!bars.length) return;

  const strength = calcStrength(pw);
  const labels   = ['', 'Weak', 'Fair', 'Good', 'Strong'];
  const colors   = ['', 'active-1', 'active-2', 'active-3', 'active-4'];

  bars.forEach((bar, i) => {
    bar.className = 'strength-bar';
    if (pw.length && i < strength) {
      bar.classList.add(colors[strength]);
    }
  });

  if (label) {
    label.textContent = pw.length ? labels[strength] : '';
    label.style.color =
      strength === 1 ? 'var(--clr-danger)'  :
      strength === 2 ? 'var(--clr-warning)' :
      strength === 3 ? '#84cc16'            :
      strength === 4 ? 'var(--clr-success)' : 'var(--clr-text-muted)';
  }
}

/* ── Toggle password visibility ──────────────────────────────── */
function bindTogglePassword(toggleBtnId, inputId) {
  const btn   = document.getElementById(toggleBtnId);
  const input = document.getElementById(inputId);
  if (!btn || !input) return;

  btn.addEventListener('click', () => {
    const isText = input.type === 'text';
    input.type = isText ? 'password' : 'text';
    btn.textContent = isText ? '👁' : '🙈';
  });
}

/* ── Real-time field validation helpers ──────────────────────── */
function setFieldError(inputId, message) {
  const input = document.getElementById(inputId);
  if (!input) return;
  input.classList.add('input-error');
  input.classList.remove('input-success');

  let errEl = document.getElementById(inputId + '-error');
  if (!errEl) {
    errEl = document.createElement('p');
    errEl.id = inputId + '-error';
    errEl.className = 'field-error';
    input.closest('.input-wrap').after(errEl);
  }
  errEl.innerHTML = `<span>⚠</span> ${message}`;
}

function clearFieldError(inputId) {
  const input = document.getElementById(inputId);
  if (!input) return;
  input.classList.remove('input-error');

  const errEl = document.getElementById(inputId + '-error');
  if (errEl) errEl.remove();
}

function setFieldSuccess(inputId) {
  const input = document.getElementById(inputId);
  if (!input) return;
  input.classList.add('input-success');
  input.classList.remove('input-error');
  clearFieldError(inputId);
}

/* ═══════════════════════════════════════════════════════════════
   LOGIN PAGE
   ═══════════════════════════════════════════════════════════════ */
(function loginPage() {
  const form = document.getElementById('login-form');
  if (!form) return;

  bindTogglePassword('toggle-pw', 'password');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideAlert('form-alert');

    const btn      = document.getElementById('login-btn');
    const username = document.getElementById('username').value.trim();
    const password = document.getElementById('password').value;

    if (!username) { setFieldError('username', 'Username is required.'); return; }
    if (!password) { setFieldError('password', 'Password is required.'); return; }

    clearFieldError('username');
    clearFieldError('password');
    setLoading(btn, true);

    try {
      const csrfToken = await getCsrfToken();
      const res = await fetch('/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CSRF-Token': csrfToken,
        },
        body: JSON.stringify({ username, password, _csrf: csrfToken }),
      });

      const data = await res.json();

      if (res.ok) {
        if (data.requires2fa) {
          window.location.href = '/verify-2fa.html';
        } else {
          window.location.href = data.redirect || '/dashboard';
        }
      } else {
        const msg = data.errors ? data.errors.join(' ') : 'Login failed.';
        showAlert('form-alert', msg, 'error');
      }
    } catch {
      showAlert('form-alert', 'Network error. Please try again.', 'error');
    } finally {
      setLoading(btn, false);
    }
  });
})();

/* ═══════════════════════════════════════════════════════════════
   REGISTER PAGE
   ═══════════════════════════════════════════════════════════════ */
(function registerPage() {
  const form = document.getElementById('register-form');
  if (!form) return;

  bindTogglePassword('toggle-pw', 'password');
  bindTogglePassword('toggle-pw2', 'confirmPassword');

  // Password strength
  const passwordInput = document.getElementById('password');
  if (passwordInput) {
    passwordInput.addEventListener('input', () => {
      updateStrengthMeter(
        passwordInput.value,
        '.strength-bar',
        'strength-label'
      );
    });
  }

  // Real-time confirm password check
  const confirmInput = document.getElementById('confirmPassword');
  if (confirmInput && passwordInput) {
    confirmInput.addEventListener('input', () => {
      if (confirmInput.value && confirmInput.value !== passwordInput.value) {
        setFieldError('confirmPassword', 'Passwords do not match.');
      } else if (confirmInput.value) {
        setFieldSuccess('confirmPassword');
      }
    });
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideAlert('form-alert');

    const btn             = document.getElementById('register-btn');
    const username        = document.getElementById('username').value.trim();
    const email           = document.getElementById('email').value.trim();
    const password        = passwordInput.value;
    const confirmPassword = confirmInput.value;

    setLoading(btn, true);

    try {
      const csrfToken = await getCsrfToken();
      const res = await fetch('/auth/register', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CSRF-Token': csrfToken,
        },
        body: JSON.stringify({ username, email, password, confirmPassword, _csrf: csrfToken }),
      });

      const data = await res.json();

      if (res.ok) {
        showAlert('form-alert', '🎉 Account created! Redirecting to login...', 'success');
        setTimeout(() => window.location.href = '/', 1800);
      } else {
        const msg = data.errors ? data.errors.join('<br>') : 'Registration failed.';
        showAlert('form-alert', msg, 'error');
      }
    } catch {
      showAlert('form-alert', 'Network error. Please try again.', 'error');
    } finally {
      setLoading(btn, false);
    }
  });
})();

/* ═══════════════════════════════════════════════════════════════
   VERIFY 2FA PAGE
   ═══════════════════════════════════════════════════════════════ */
(function verify2faPage() {
  const form = document.getElementById('verify2fa-form');
  if (!form) return;

  const tokenInput = document.getElementById('token');
  if (tokenInput) tokenInput.focus();

  // Auto-format OTP input
  if (tokenInput) {
    tokenInput.addEventListener('input', () => {
      tokenInput.value = tokenInput.value.replace(/\D/g, '').slice(0, 6);
    });
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn   = document.getElementById('verify2fa-btn');
    const token = tokenInput.value.trim();

    if (token.length !== 6) {
      showAlert('form-alert', 'Please enter the 6-digit code from your authenticator app.', 'error');
      return;
    }

    setLoading(btn, true);

    try {
      const csrfToken = await getCsrfToken();
      const res = await fetch('/auth/verify-2fa', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CSRF-Token': csrfToken },
        body: JSON.stringify({ token, _csrf: csrfToken }),
      });

      const data = await res.json();

      if (res.ok) {
        window.location.href = data.redirect || '/dashboard';
      } else {
        showAlert('form-alert', data.errors?.join(' ') || 'Invalid code.', 'error');
        tokenInput.value = '';
        tokenInput.focus();
      }
    } catch {
      showAlert('form-alert', 'Network error.', 'error');
    } finally {
      setLoading(btn, false);
    }
  });
})();

/* ═══════════════════════════════════════════════════════════════
   DASHBOARD PAGE
   ═══════════════════════════════════════════════════════════════ */
(function dashboardPage() {
  if (!document.getElementById('dashboard-root')) return;

  let userData = null;

  async function loadUser() {
    try {
      const res = await fetch('/api/me');
      if (!res.ok) { window.location.href = '/'; return; }
      const data = await res.json();
      userData = data.user;
      renderDashboard(userData);
    } catch {
      window.location.href = '/';
    }
  }

  function renderDashboard(user) {
    // Avatar initials
    document.querySelectorAll('.user-initial').forEach(el => {
      el.textContent = user.username.charAt(0).toUpperCase();
    });

    // Greeting
    const hour = new Date().getHours();
    const greetWord = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';
    const greeting = document.getElementById('greeting');
    if (greeting) greeting.textContent = `${greetWord}, ${user.username} 👋`;

    // Stats
    setText('stat-username', user.username);
    setText('stat-email', user.email);
    setText('stat-member-since', new Date(user.created_at).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' }));

    // 2FA badge
    update2faBadge(user.totp_enabled);

    // Security score
    updateSecurityScore(user);
  }

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }

  function update2faBadge(enabled) {
    const badge = document.getElementById('2fa-badge');
    const btn   = document.getElementById('toggle-2fa-btn');
    if (badge) {
      badge.textContent = enabled ? 'Enabled' : 'Disabled';
      badge.className   = enabled ? 'badge badge-enabled' : 'badge badge-disabled';
    }
    if (btn) {
      btn.textContent   = enabled ? 'Disable 2FA' : 'Enable 2FA';
      btn.className     = enabled ? 'btn btn-danger' : 'btn btn-primary';
      btn.style.width   = 'auto';
      btn.style.padding = '0.5rem 1rem';
      btn.style.fontSize = '0.82rem';
    }
  }

  function updateSecurityScore(user) {
    let score = 40; // base: password is hashed
    if (user.totp_enabled) score += 40;
    score += 20; // session management always on

    const pct    = score / 100;
    const circle = document.querySelector('.score-ring .fill');
    const label  = document.getElementById('score-value');
    const desc   = document.getElementById('score-desc');

    if (circle) {
      const circumference = 219.9;
      circle.style.strokeDashoffset = circumference * (1 - pct);
    }
    if (label) label.textContent = score + '%';
    if (desc) {
      desc.textContent =
        score >= 100 ? 'Excellent — all protections active.' :
        score >= 60  ? 'Good — enable 2FA for maximum security.' :
                       'Enable 2FA to improve your score.';
    }
  }

  // ── Logout ──────────────────────────────────────────────────
  const logoutBtn = document.getElementById('logout-btn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      setLoading(logoutBtn, true);
      try {
        const csrfToken = await getCsrfToken();
        await fetch('/auth/logout', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CSRF-Token': csrfToken },
          body: JSON.stringify({ _csrf: csrfToken }),
        });
        window.location.href = '/';
      } catch {
        window.location.href = '/';
      }
    });
  }

  // ── 2FA Toggle ───────────────────────────────────────────────
  const toggle2faBtn = document.getElementById('toggle-2fa-btn');
  if (toggle2faBtn) {
    toggle2faBtn.addEventListener('click', () => {
      if (userData && userData.totp_enabled) {
        openModal('disable2fa-modal');
      } else {
        startSetup2fa();
      }
    });
  }

  // ── Setup 2FA ────────────────────────────────────────────────
  async function startSetup2fa() {
    try {
      const csrfToken = await getCsrfToken();
      const res = await fetch('/auth/setup-2fa', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CSRF-Token': csrfToken },
        body: JSON.stringify({ _csrf: csrfToken }),
      });
      const data = await res.json();
      if (!res.ok) { alert(data.errors?.join(' ')); return; }

      const qrImg = document.getElementById('qr-img');
      const secretEl = document.getElementById('totp-secret');
      if (qrImg) qrImg.src = data.qrCode;
      if (secretEl) secretEl.textContent = data.secret;

      openModal('setup2fa-modal');
    } catch {
      alert('Failed to start 2FA setup.');
    }
  }

  // Confirm 2FA form
  const confirm2faForm = document.getElementById('confirm2fa-form');
  if (confirm2faForm) {
    const otpInput = document.getElementById('setup-otp');
    if (otpInput) {
      otpInput.addEventListener('input', () => {
        otpInput.value = otpInput.value.replace(/\D/g, '').slice(0, 6);
      });
    }

    confirm2faForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn   = document.getElementById('confirm2fa-btn');
      const token = otpInput?.value.trim();
      if (!token || token.length !== 6) {
        showAlert('setup-alert', 'Enter the 6-digit code from your app.', 'error');
        return;
      }
      setLoading(btn, true);
      try {
        const csrfToken = await getCsrfToken();
        const res = await fetch('/auth/confirm-2fa', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CSRF-Token': csrfToken },
          body: JSON.stringify({ token, _csrf: csrfToken }),
        });
        const data = await res.json();
        if (res.ok) {
          closeModal('setup2fa-modal');
          userData.totp_enabled = true;
          update2faBadge(true);
          updateSecurityScore(userData);
          showDashboardToast('✅ Two-Factor Authentication enabled!', 'success');
        } else {
          showAlert('setup-alert', data.errors?.join(' ') || 'Invalid code.', 'error');
        }
      } catch {
        showAlert('setup-alert', 'Network error.', 'error');
      } finally {
        setLoading(btn, false);
      }
    });
  }

  // Disable 2FA form
  const disable2faForm = document.getElementById('disable2fa-form');
  if (disable2faForm) {
    disable2faForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn      = document.getElementById('disable2fa-btn');
      const password = document.getElementById('disable-password').value;
      if (!password) { showAlert('disable-alert', 'Password is required.', 'error'); return; }

      setLoading(btn, true);
      try {
        const csrfToken = await getCsrfToken();
        const res = await fetch('/auth/disable-2fa', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CSRF-Token': csrfToken },
          body: JSON.stringify({ password, _csrf: csrfToken }),
        });
        const data = await res.json();
        if (res.ok) {
          closeModal('disable2fa-modal');
          document.getElementById('disable-password').value = '';
          userData.totp_enabled = false;
          update2faBadge(false);
          updateSecurityScore(userData);
          showDashboardToast('2FA has been disabled.', 'info');
        } else {
          showAlert('disable-alert', data.errors?.join(' ') || 'Failed.', 'error');
        }
      } catch {
        showAlert('disable-alert', 'Network error.', 'error');
      } finally {
        setLoading(btn, false);
      }
    });
  }

  // ── Modal helpers ─────────────────────────────────────────────
  function openModal(id) {
    const m = document.getElementById(id);
    if (m) m.classList.add('open');
  }

  function closeModal(id) {
    const m = document.getElementById(id);
    if (m) m.classList.remove('open');
  }

  document.querySelectorAll('.modal-overlay').forEach(overlay => {
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) overlay.classList.remove('open');
    });
  });

  document.querySelectorAll('.modal-close').forEach(btn => {
    btn.addEventListener('click', () => {
      btn.closest('.modal-overlay')?.classList.remove('open');
    });
  });

  // ── Toast notification ────────────────────────────────────────
  function showDashboardToast(message, type = 'success') {
    const toast = document.getElementById('toast');
    if (!toast) return;
    toast.textContent = message;
    toast.className = `toast toast-${type} show`;
    setTimeout(() => toast.classList.remove('show'), 3500);
  }

  // Copy secret to clipboard
  const secretEl = document.getElementById('totp-secret');
  if (secretEl) {
    secretEl.addEventListener('click', () => {
      navigator.clipboard.writeText(secretEl.textContent).then(() => {
        secretEl.textContent = 'Copied!';
        setTimeout(() => { secretEl.textContent = userData?.pendingSecret || secretEl.dataset.secret || ''; }, 1500);
      });
    });
  }

  loadUser();
})();
