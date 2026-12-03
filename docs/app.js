(() => {
  'use strict';

  const STORAGE_KEY = 'codealpha_users_db_v1';
  const PBKDF2_ITERATIONS = 10000;
  const SALT_BYTES = 16;
  const KEY_BYTES = 32;

  // -------------------------------------------------------------------------
  // Pure-JS SHA-256 / HMAC / PBKDF2 fallback (used only if Web Crypto is
  // unavailable, e.g. file:// origin without secure context)
  // -------------------------------------------------------------------------

  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(bytes) {
    const bitLen = bytes.length * 8;
    const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let offset = 0; offset < paddedLen; offset += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;

      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => outView.setUint32(idx * 4, val, false));
    return out;
  }

  function hmacSha256Js(keyBytes, messageBytes) {
    const keyBlock = new Uint8Array(64);
    if (keyBytes.length > 64) {
      keyBlock.set(sha256Bytes(keyBytes));
    } else {
      keyBlock.set(keyBytes);
    }
    const iPad = new Uint8Array(64 + messageBytes.length);
    const oPad = new Uint8Array(64 + 32);
    for (let i = 0; i < 64; i++) {
      iPad[i] = keyBlock[i] ^ 0x36;
      oPad[i] = keyBlock[i] ^ 0x5c;
    }
    iPad.set(messageBytes, 64);
    oPad.set(sha256Bytes(iPad), 64);
    return sha256Bytes(oPad);
  }

  function pbkdf2Js(passwordBytes, saltBytes, iterations, dkLen) {
    const blockCount = Math.ceil(dkLen / 32);
    const derived = new Uint8Array(dkLen);
    let offset = 0;
    for (let block = 1; block <= blockCount; block++) {
      const saltIdx = new Uint8Array(saltBytes.length + 4);
      saltIdx.set(saltBytes);
      saltIdx[saltBytes.length] = (block >>> 24) & 0xff;
      saltIdx[saltBytes.length + 1] = (block >>> 16) & 0xff;
      saltIdx[saltBytes.length + 2] = (block >>> 8) & 0xff;
      saltIdx[saltBytes.length + 3] = block & 0xff;

      let u = hmacSha256Js(passwordBytes, saltIdx);
      const t = new Uint8Array(u);
      for (let iter = 2; iter <= iterations; iter++) {
        u = hmacSha256Js(passwordBytes, u);
        for (let j = 0; j < 32; j++) {
          t[j] ^= u[j];
        }
      }
      const take = Math.min(32, dkLen - offset);
      derived.set(t.subarray(0, take), offset);
      offset += take;
    }
    return derived;
  }

  // -------------------------------------------------------------------------
  // Crypto Helpers (Web Crypto PBKDF2 with JS fallback)
  // -------------------------------------------------------------------------

  const textEncoder = new TextEncoder();

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function hexToBytes(hex) {
    if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
      return null;
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function constantTimeEquals(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff === 0;
  }

  function generateSalt(numBytes) {
    const salt = new Uint8Array(numBytes);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(salt);
    } else {
      for (let i = 0; i < numBytes; i++) {
        salt[i] = Math.floor(Math.random() * 256);
      }
    }
    return salt;
  }

  async function derivePbkdf2(password, salt, iterations, keyBytes) {
    const pwBytes = textEncoder.encode(password);
    if (window.isSecureContext && window.crypto && window.crypto.subtle) {
      const baseKey = await window.crypto.subtle.importKey(
        'raw',
        pwBytes,
        { name: 'PBKDF2' },
        false,
        ['deriveBits']
      );
      const bits = await window.crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
        baseKey,
        keyBytes * 8
      );
      return new Uint8Array(bits);
    }
    return pbkdf2Js(pwBytes, salt, iterations, keyBytes);
  }

  async function hashPassword(password) {
    const salt = generateSalt(SALT_BYTES);
    const derived = await derivePbkdf2(password, salt, PBKDF2_ITERATIONS, KEY_BYTES);
    return `pbkdf2_sha256$${PBKDF2_ITERATIONS}$${bytesToHex(salt)}$${bytesToHex(derived)}`;
  }

  async function verifyPasswordHash(password, encoded) {
    const parts = encoded.split('$');
    if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
    const iterations = Number(parts[1]);
    const salt = hexToBytes(parts[2]);
    const expected = hexToBytes(parts[3]);
    if (!Number.isInteger(iterations) || iterations <= 0 || !salt || !expected) return false;
    const actual = await derivePbkdf2(password, salt, iterations, expected.length);
    return constantTimeEquals(actual, expected);
  }

  // -------------------------------------------------------------------------
  // Validation Rules (mirrored from main.cpp)
  // -------------------------------------------------------------------------

  function validateUsername(raw) {
    const username = raw.trim();
    if (!username) return { ok: false, message: 'Username cannot be empty.' };
    if (username !== raw) return { ok: false, message: 'Username must not start or end with spaces.' };
    if (username.length < 3 || username.length > 24) {
      return { ok: false, message: 'Username must be between 3 and 24 characters long.' };
    }
    if (!/^[A-Za-z0-9]/.test(username)) {
      return { ok: false, message: 'Username must start with a letter or digit.' };
    }
    if (!/^[A-Za-z0-9_.-]+$/.test(username)) {
      return { ok: false, message: "Username may only contain letters, digits, '_', '-', and '.'." };
    }
    if (/([_.-])\1/.test(username)) {
      return { ok: false, message: 'Username cannot contain consecutive special characters.' };
    }
    if (username.endsWith('.')) {
      return { ok: false, message: 'Username cannot end with a period.' };
    }
    return { ok: true, message: 'Valid username.' };
  }

  function validatePassword(password, username = '') {
    if (!password) return { ok: false, message: 'Password cannot be empty.' };
    if (password.length < 8 || password.length > 64) {
      return { ok: false, message: 'Password must be between 8 and 64 characters long.' };
    }
    if (/\s/.test(password)) {
      return { ok: false, message: 'Password cannot contain whitespace.' };
    }
    const missing = [];
    if (!/[A-Z]/.test(password)) missing.push('1 uppercase letter');
    if (!/[a-z]/.test(password)) missing.push('1 lowercase letter');
    if (!/\d/.test(password)) missing.push('1 digit');
    if (!/[^A-Za-z0-9\s]/.test(password)) missing.push('1 special character');
    if (missing.length) {
      return { ok: false, message: `Password is too weak. Missing at least: ${missing.join(', ')}.` };
    }
    if (username && password.toLowerCase() === username.toLowerCase()) {
      return { ok: false, message: 'Password cannot be the same as your username.' };
    }
    return { ok: true, message: 'Valid password.' };
  }

  // -------------------------------------------------------------------------
  // Credential Store (localStorage + users.db format)
  // -------------------------------------------------------------------------

  function loadUsers() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveUsers(users) {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(users));
  }

  function findUser(users, username) {
    const target = username.trim().toLowerCase();
    return users.find((u) => u.username.toLowerCase() === target) || null;
  }

  async function registerUser(username, password) {
    const userCheck = validateUsername(username);
    if (!userCheck.ok) return userCheck;

    const passCheck = validatePassword(password, username);
    if (!passCheck.ok) return passCheck;

    const users = loadUsers();
    if (findUser(users, username)) {
      return {
        ok: false,
        message: `Username '${username}' is already registered. Please choose another.`
      };
    }

    const passwordHash = await hashPassword(password);
    const createdAtUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    users.push({ username, passwordHash, createdAtUtc });
    saveUsers(users);
    return { ok: true, message: `Registration successful! Account '${username}' has been created.` };
  }

  async function loginUser(username, password) {
    const cleaned = username.trim();
    if (!cleaned) return { ok: false, message: 'Username cannot be empty.' };
    if (!password) return { ok: false, message: 'Password cannot be empty.' };

    const users = loadUsers();
    if (!users.length) {
      return { ok: false, message: 'No registered users found. Please register an account first.' };
    }

    const user = findUser(users, cleaned);
    if (!user || !(await verifyPasswordHash(password, user.passwordHash))) {
      return { ok: false, message: 'Invalid username or password.' };
    }
    return {
      ok: true,
      username: user.username,
      message: `Login successful! Welcome back, ${user.username}.`
    };
  }

  async function changePassword(username, currentPassword, newPassword) {
    const cleaned = username.trim();
    if (!cleaned || !currentPassword) {
      return { ok: false, message: 'Username and current password are required.' };
    }
    const passCheck = validatePassword(newPassword, cleaned);
    if (!passCheck.ok) return passCheck;
    if (currentPassword === newPassword) {
      return { ok: false, message: 'New password must be different from your current password.' };
    }

    const users = loadUsers();
    const user = findUser(users, cleaned);
    if (!user || !(await verifyPasswordHash(currentPassword, user.passwordHash))) {
      return { ok: false, message: 'Current username or password is incorrect.' };
    }

    user.passwordHash = await hashPassword(newPassword);
    saveUsers(users);
    return { ok: true, message: `Password updated successfully for '${user.username}'.` };
  }

  // -------------------------------------------------------------------------
  // Accessible :user-invalid ARIA Sync + Fallback
  // -------------------------------------------------------------------------

  const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
  const dirtyState = new WeakMap();
  const flagged = new WeakSet();
  const announced = new WeakSet();
  let announceTimer;
  let announcedField;

  const announcer = document.createElement('div');
  announcer.setAttribute('aria-live', 'polite');
  announcer.classList.add('visually-hidden');
  document.body.append(announcer);

  function linkError(el, shown) {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute('aria-describedby') || '')
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
    else el.removeAttribute('aria-describedby');
  }

  function spokenText(node) {
    const copy = node.cloneNode(true);
    copy.querySelectorAll('[aria-hidden="true"]').forEach((n) => n.remove());
    copy.querySelectorAll('[role="img"][aria-label]').forEach((n) => {
      n.replaceWith(`${n.getAttribute('aria-label')}: `);
    });
    return copy.textContent.replace(/\s+/g, ' ').trim();
  }

  function announceError(el) {
    const error = document.getElementById(el.dataset.error);
    if (!error) return;
    const label = el.labels?.[0] ? `${spokenText(el.labels[0])}: ` : '';
    clearTimeout(announceTimer);
    announcer.textContent = '';
    announcedField = el;
    announceTimer = setTimeout(() => {
      announcer.textContent = label + spokenText(error);
    }, 500);
  }

  function syncAria(el, announce = false) {
    if (!el.matches?.('input')) return;
    const invalid = supportsUserInvalid
      ? el.matches(':user-invalid')
      : el.classList.contains('user-invalid-fallback');
    if (invalid) {
      if (announce && !announced.has(el)) {
        announceError(el);
        announced.add(el);
      }
      el.setAttribute('aria-invalid', 'true');
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute('aria-invalid') !== 'true') {
      el.setAttribute('aria-invalid', 'false');
      linkError(el, false);
      flagged.delete(el);
      announced.delete(el);
      if (announcedField === el) {
        clearTimeout(announceTimer);
        announcer.textContent = '';
      }
    }
  }

  function resetFormValidationState(form) {
    [...form.elements].forEach((el) => {
      dirtyState.delete(el);
      el.classList.remove('user-invalid-fallback', 'user-valid-fallback');
      el.setCustomValidity('');
      if (el.matches('input')) {
        el.setAttribute('aria-invalid', 'false');
        linkError(el, false);
      }
    });
  }

  if (!supportsUserInvalid) {
    const handleFallback = (event) => {
      const input = event.target;
      if (!input.checkValidity) return;
      if (event.type === 'invalid') {
        dirtyState.set(input, { hasInteracted: true, hasBlurred: true });
        const valid = input.validity.valid;
        input.classList.toggle('user-invalid-fallback', !valid);
        input.classList.toggle('user-valid-fallback', valid);
        return;
      }
      const state = dirtyState.get(input) || { hasInteracted: false, hasBlurred: false };
      if (event.type === 'input' || event.type === 'change') {
        state.hasInteracted = true;
      } else if (event.type === 'blur') {
        state.hasBlurred = true;
      }
      dirtyState.set(input, state);
      if (state.hasInteracted && state.hasBlurred) {
        const valid = input.validity.valid;
        input.classList.toggle('user-invalid-fallback', !valid);
        input.classList.toggle('user-valid-fallback', valid);
      }
    };
    document.addEventListener('blur', handleFallback, true);
    document.addEventListener('input', handleFallback);
    document.addEventListener('invalid', handleFallback, true);
  }

  document.querySelectorAll('input').forEach((el) => syncAria(el));
  document.addEventListener('blur', (e) => syncAria(e.target, true), true);
  document.addEventListener('input', (e) => {
    if (e.target.hasAttribute('aria-invalid')) syncAria(e.target);
  });
  document.addEventListener(
    'invalid',
    (e) => {
      announced.add(e.target);
      syncAria(e.target);
    },
    true
  );

  // -------------------------------------------------------------------------
  // UI Wiring
  // -------------------------------------------------------------------------

  const statusBanner = document.getElementById('status-banner');
  const sessionHero = document.querySelector('.session-hero');
  const sessionState = document.getElementById('session-state');
  const sessionSubtext = document.getElementById('session-subtext');
  const btnLogout = document.getElementById('btn-logout');
  const metricUsers = document.getElementById('metric-users');
  const usersList = document.getElementById('users-list');
  const activityLog = document.getElementById('activity-log');

  const regForm = document.getElementById('register-form');
  const regUsername = document.getElementById('reg-username');
  const regPassword = document.getElementById('reg-password');
  const regRules = document.getElementById('reg-password-rules');

  const loginForm = document.getElementById('login-form');
  const loginUsername = document.getElementById('login-username');
  const loginPassword = document.getElementById('login-password');

  const passwordForm = document.getElementById('password-form');
  const chgUsername = document.getElementById('chg-username');
  const chgCurrentPw = document.getElementById('chg-current-pw');
  const chgNewPw = document.getElementById('chg-new-pw');

  let currentUser = null;
  let consecutiveLoginFailures = 0;

  function showStatus(ok, message) {
    statusBanner.hidden = false;
    statusBanner.className = `status-banner ${ok ? 'is-success' : 'is-error'}`;
    statusBanner.textContent = message;
  }

  function addLog(ok, message) {
    const first = activityLog.firstElementChild;
    if (first && first.classList.contains('muted')) {
      activityLog.innerHTML = '';
    }
    const li = document.createElement('li');
    li.className = `log-item ${ok ? 'is-success' : 'is-error'}`;
    const time = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    li.textContent = `[${time}] ${message}`;
    activityLog.prepend(li);
  }

  function renderStore() {
    const users = loadUsers();
    metricUsers.textContent = String(users.length);
    usersList.innerHTML = '';

    if (!users.length) {
      const empty = document.createElement('p');
      empty.className = 'empty-cell';
      empty.textContent = 'No users registered yet.';
      usersList.append(empty);
      return;
    }

    users.forEach((user) => {
      const row = document.createElement('div');
      row.className = 'user-row';

      const top = document.createElement('div');
      top.className = 'user-row-top';
      const nameSpan = document.createElement('span');
      nameSpan.textContent = user.username;
      const dateSpan = document.createElement('span');
      dateSpan.className = 'muted small';
      dateSpan.textContent = user.createdAtUtc;
      top.append(nameSpan, dateSpan);

      const hashDiv = document.createElement('div');
      hashDiv.className = 'user-hash';
      hashDiv.textContent = user.passwordHash;

      row.append(top, hashDiv);
      usersList.append(row);
    });
  }

  function renderSession() {
    if (currentUser) {
      sessionHero.classList.add('is-authenticated');
      sessionState.textContent = `Signed in as ${currentUser}`;
      sessionSubtext.textContent = 'Identity verified via salted PBKDF2-SHA256.';
      btnLogout.hidden = false;
    } else {
      sessionHero.classList.remove('is-authenticated');
      sessionState.textContent = 'Signed out';
      sessionSubtext.textContent = 'Register or sign in to authenticate an account.';
      btnLogout.hidden = true;
    }
  }

  // Tab switching
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const panels = [...document.querySelectorAll('[role="tabpanel"]')];

  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      tabs.forEach((t) => {
        const active = t === tab;
        t.classList.toggle('is-active', active);
        t.setAttribute('aria-selected', String(active));
      });
      panels.forEach((p) => {
        p.hidden = p.id !== tab.getAttribute('aria-controls');
      });
      statusBanner.hidden = true;
    });
  });

  // Show/hide password toggles
  document.querySelectorAll('.toggle-pw').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = document.getElementById(btn.dataset.target);
      if (!input) return;
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Hide' : 'Show';
      btn.setAttribute('aria-pressed', String(show));
      btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    });
  });

  // Live password rule checklist highlight + custom validity sync
  function updateRuleChecklist() {
    const pw = regPassword.value;
    const checks = {
      length: pw.length >= 8 && pw.length <= 64 && !/\s/.test(pw),
      upper: /[A-Z]/.test(pw),
      lower: /[a-z]/.test(pw),
      digit: /\d/.test(pw),
      special: /[^A-Za-z0-9\s]/.test(pw)
    };
    regRules.querySelectorAll('[data-rule]').forEach((item) => {
      item.classList.toggle('is-met', Boolean(checks[item.dataset.rule]));
    });
  }

  regUsername.addEventListener('input', () => {
    const res = validateUsername(regUsername.value);
    regUsername.setCustomValidity(res.ok ? '' : res.message);
    const errText = document.querySelector('#reg-username-error .error-text');
    if (errText && !res.ok) errText.textContent = res.message;
  });

  regPassword.addEventListener('input', () => {
    updateRuleChecklist();
    const res = validatePassword(regPassword.value, regUsername.value.trim());
    regPassword.setCustomValidity(res.ok ? '' : res.message);
    const errText = document.querySelector('#reg-password-error .error-text');
    if (errText && !res.ok) errText.textContent = res.message;
  });

  chgNewPw.addEventListener('input', () => {
    const res = validatePassword(chgNewPw.value, chgUsername.value.trim());
    chgNewPw.setCustomValidity(res.ok ? '' : res.message);
    const errText = document.querySelector('#chg-new-error .error-text');
    if (errText && !res.ok) errText.textContent = res.message;
  });

  // Submit: Register
  regForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const userRes = validateUsername(regUsername.value);
    regUsername.setCustomValidity(userRes.ok ? '' : userRes.message);
    const passRes = validatePassword(regPassword.value, regUsername.value.trim());
    regPassword.setCustomValidity(passRes.ok ? '' : passRes.message);

    if (!regForm.checkValidity()) {
      const firstInvalid = regForm.querySelector(':invalid');
      if (firstInvalid) firstInvalid.focus();
      showStatus(false, !userRes.ok ? userRes.message : passRes.message);
      return;
    }

    const result = await registerUser(regUsername.value, regPassword.value);
    showStatus(result.ok, result.message);
    addLog(result.ok, result.message);
    renderStore();

    if (result.ok) {
      loginUsername.value = regUsername.value;
      regForm.reset();
      updateRuleChecklist();
      resetFormValidationState(regForm);
    }
  });

  // Submit: Login
  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!loginForm.checkValidity()) {
      const firstInvalid = loginForm.querySelector(':invalid');
      if (firstInvalid) firstInvalid.focus();
      showStatus(false, 'Please enter both username and password.');
      return;
    }

    const result = await loginUser(loginUsername.value, loginPassword.value);
    if (result.ok) {
      consecutiveLoginFailures = 0;
      currentUser = result.username;
      renderSession();
      showStatus(true, result.message);
      addLog(true, result.message);
      loginForm.reset();
      resetFormValidationState(loginForm);
    } else {
      consecutiveLoginFailures += 1;
      const notice =
        consecutiveLoginFailures >= 3
          ? `${result.message} (${consecutiveLoginFailures} failed attempts.)`
          : result.message;
      showStatus(false, notice);
      addLog(false, notice);
    }
  });

  // Submit: Change Password
  passwordForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const passRes = validatePassword(chgNewPw.value, chgUsername.value.trim());
    chgNewPw.setCustomValidity(passRes.ok ? '' : passRes.message);

    if (!passwordForm.checkValidity()) {
      const firstInvalid = passwordForm.querySelector(':invalid');
      if (firstInvalid) firstInvalid.focus();
      showStatus(false, passRes.ok ? 'Please fill out all required fields.' : passRes.message);
      return;
    }

    const result = await changePassword(chgUsername.value, chgCurrentPw.value, chgNewPw.value);
    showStatus(result.ok, result.message);
    addLog(result.ok, result.message);
    renderStore();
    if (result.ok) {
      passwordForm.reset();
      resetFormValidationState(passwordForm);
    }
  });

  btnLogout.addEventListener('click', () => {
    const previous = currentUser;
    currentUser = null;
    renderSession();
    showStatus(true, `Signed out of '${previous}'.`);
    addLog(true, `Signed out of '${previous}'.`);
  });

  document.getElementById('btn-export-db').addEventListener('click', () => {
    const users = loadUsers();
    const lines = [
      '# CodeAlpha Login & Registration Credential Store',
      '# Format: username|pbkdf2_sha256$iterations$salt_hex$hash_hex|created_utc',
      ...users.map((u) => `${u.username}|${u.passwordHash}|${u.createdAtUtc}`)
    ];
    const blob = new Blob([`${lines.join('\n')}\n`], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'users.db';
    link.click();
    URL.revokeObjectURL(url);
    addLog(true, `Exported ${users.length} record(s) to users.db.`);
  });

  document.getElementById('btn-clear-db').addEventListener('click', () => {
    localStorage.removeItem(STORAGE_KEY);
    currentUser = null;
    consecutiveLoginFailures = 0;
    renderSession();
    renderStore();
    showStatus(true, 'Cleared all stored credentials from browser storage.');
    addLog(true, 'Credential store reset.');
  });

  renderSession();
  renderStore();
})();
