/**
 * Sentinel Frontend Application Core (with JWT Auth & RBAC Support)
 */

const AUTH_TOKEN_KEY = "sentinel_jwt_token";
const AUTH_USER_KEY = "sentinel_auth_user";

let _authPromise = null;

function escapeHtml(str) {
  return String(str == null ? "" : str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// Theme Management
function initTheme() {
  const saved = localStorage.getItem("sentinel_theme");
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  const theme = saved || (prefersDark ? "dark" : "light");
  document.documentElement.setAttribute("data-theme", theme);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  const next = current === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("sentinel_theme", next);
}

// Auth Session Helpers
function getAuthToken() {
  return localStorage.getItem(AUTH_TOKEN_KEY) || "";
}

function getAuthUser() {
  try {
    const raw = localStorage.getItem(AUTH_USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch (e) {
    return null;
  }
}

function setAuthSession(token, user) {
  localStorage.setItem(AUTH_TOKEN_KEY, token);
  localStorage.setItem(AUTH_USER_KEY, JSON.stringify(user || {}));
  renderAuthHeaderStatus();
}

function clearAuthSession() {
  localStorage.removeItem(AUTH_TOKEN_KEY);
  localStorage.removeItem(AUTH_USER_KEY);
  renderAuthHeaderStatus();
}

function isReadOnlyAuditor() {
  const user = getAuthUser();
  return user && user.role === "External Auditor";
}

function canDeleteRecords() {
  const user = getAuthUser();
  return Boolean(user && (user.role === "Super Admin" || user.role === "CISO"));
}

function renderAuthHeaderStatus() {
  const headerActions = document.querySelector(".header-actions");
  if (!headerActions) return;

  const existing = document.getElementById("sentinel-auth-controls");
  if (existing) existing.remove();

  const wrap = document.createElement("div");
  wrap.id = "sentinel-auth-controls";
  wrap.style.display = "inline-flex";
  wrap.style.alignItems = "center";
  wrap.style.gap = "8px";

  const token = getAuthToken();
  const user = getAuthUser();

  if (token && user && user.username) {
    wrap.innerHTML = `
      <span class="auth-user-pill">
        <span>@${escapeHtml(user.username)}</span>
        <span class="auth-role-tag">${escapeHtml(user.role || "User")}</span>
        ${user.role === "External Auditor" ? '<span style="font-size:10.5px; color: var(--warning); font-weight:600;">READ-ONLY</span>' : ''}
      </span>
      <button type="button" class="btn btn-outline" id="sentinel-signout-btn" style="font-size: 12px; padding: 4px 10px;">Sign out</button>
    `;
  } else {
    wrap.innerHTML = `
      <button type="button" class="btn btn-primary" id="sentinel-signin-btn" style="font-size: 12px; padding: 5px 12px;">Sign in</button>
    `;
  }

  const themeBtn = document.getElementById("theme-toggle-btn");
  if (themeBtn) {
    headerActions.insertBefore(wrap, themeBtn);
  } else {
    headerActions.appendChild(wrap);
  }

  const signOutBtn = document.getElementById("sentinel-signout-btn");
  if (signOutBtn) {
    signOutBtn.addEventListener("click", () => {
      clearAuthSession();
      toast.info("Signed out cleanly.");
      window.location.reload();
    });
  }

  const signInBtn = document.getElementById("sentinel-signin-btn");
  if (signInBtn) {
    signInBtn.addEventListener("click", () => {
      promptLoginModal().then(() => window.location.reload());
    });
  }
}

function promptLoginModal(message = "") {
  if (_authPromise) return _authPromise;

  _authPromise = new Promise((resolve) => {
    const existing = document.getElementById("sentinel-auth-modal");
    if (existing) existing.remove();

    const backdrop = document.createElement("div");
    backdrop.id = "sentinel-auth-modal";
    backdrop.className = "auth-modal-backdrop";
    backdrop.innerHTML = `
      <div class="auth-modal-card" role="dialog" aria-modal="true" aria-labelledby="auth-modal-title">
        <h2 id="auth-modal-title" style="font-size: 18px; font-weight: 700; margin-bottom: 4px;">SentinelAI Sign In</h2>
        <p style="font-size: 12.5px; color: var(--fg-muted); margin-bottom: 14px;">
          Authenticate with your SentinelAI account to access inspection APIs.
        </p>
        ${message ? `<p id="auth-modal-error" style="font-size: 12.5px; color: var(--destructive); margin-bottom: 10px;">${escapeHtml(message)}</p>` : `<p id="auth-modal-error" style="font-size: 12.5px; color: var(--destructive); margin-bottom: 10px; display: none;"></p>`}
        <form id="sentinel-login-form">
          <div class="form-group">
            <label class="form-label" for="auth-username">Username</label>
            <input type="text" id="auth-username" class="form-control" placeholder="e.g. ai_engineer, compliance, auditor" required autocomplete="username">
          </div>
          <div class="form-group">
            <label class="form-label" for="auth-password">Password</label>
            <input type="password" id="auth-password" class="form-control" placeholder="Enter password" required autocomplete="current-password">
          </div>
          <button type="submit" class="btn btn-primary" id="auth-submit-btn" style="width: 100%; justify-content: center;">
            Sign in with JWT
          </button>
        </form>
      </div>
    `;

    document.body.appendChild(backdrop);

    const form = document.getElementById("sentinel-login-form");
    const errEl = document.getElementById("auth-modal-error");
    const submitBtn = document.getElementById("auth-submit-btn");
    const userInput = document.getElementById("auth-username");
    if (userInput) userInput.focus();

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const username = document.getElementById("auth-username").value.trim();
      const password = document.getElementById("auth-password").value;
      errEl.style.display = "none";
      submitBtn.disabled = true;
      submitBtn.textContent = "Verifying…";

      try {
        const res = await fetch("/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, password }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.token) {
          throw new Error(data.detail || "Invalid credentials.");
        }
        setAuthSession(data.token, data.user);
        backdrop.remove();
        _authPromise = null;
        toast.success(`Signed in as ${data.user.username} (${data.user.role})`);
        resolve(data.user);
      } catch (err) {
        errEl.textContent = err.message || "Authentication failed.";
        errEl.style.display = "block";
        submitBtn.disabled = false;
        submitBtn.textContent = "Sign in with JWT";
      }
    });
  });

  return _authPromise;
}

async function ensureAuthenticated() {
  const token = getAuthToken();
  if (token) {
    try {
      const meRes = await fetch("/auth/me", {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (meRes.ok) {
        const verifiedUser = await meRes.json();
        setAuthSession(token, verifiedUser);
        return verifiedUser;
      }
    } catch (e) {}
    clearAuthSession();
    return promptLoginModal("Your session expired or was revoked. Please sign in again.");
  }
  return promptLoginModal();
}

async function authFetch(url, options = {}) {
  const token = getAuthToken();
  const headers = Object.assign({}, options.headers || {});
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  const res = await fetch(url, Object.assign({}, options, { headers }));
  if (res.status === 401) {
    clearAuthSession();
    await promptLoginModal("Authentication required. Please sign in to continue.");
    const freshToken = getAuthToken();
    const retryHeaders = Object.assign({}, options.headers || {}, {
      Authorization: `Bearer ${freshToken}`,
    });
    return fetch(url, Object.assign({}, options, { headers: retryHeaders }));
  }
  return res;
}

async function downloadAuthenticatedReport(recordId, format, fallbackFilename) {
  try {
    const res = await authFetch(`/api/reports/${encodeURIComponent(recordId)}/${format}`);
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Download failed (${res.status})`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fallbackFilename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) {
    toast.error(err.message || "Failed to download report.");
  }
}

// Toast Notifications
const toast = {
  show(message, type = "info") {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      document.body.appendChild(container);
    }
    const item = document.createElement("div");
    item.className = `toast toast-${type}`;
    item.textContent = message;
    container.appendChild(item);
    setTimeout(() => {
      item.style.opacity = "0";
      setTimeout(() => item.remove(), 250);
    }, 3200);
  },
  success(msg) {
    this.show(msg, "success");
  },
  error(msg) {
    this.show(msg, "error");
  },
  info(msg) {
    this.show(msg, "info");
  },
};

// Score Gauge SVG Generator
function renderScoreGauge(value, size = 64) {
  const strokeWidth = 5;
  const radius = (size - strokeWidth * 2) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (value / 100) * circumference;

  let strokeColor = "#2F7A59"; // success
  if (value < 60) strokeColor = "#BD3429"; // destructive
  else if (value < 80) strokeColor = "#B36B15"; // warning

  return `
    <div class="score-gauge-wrap" style="width: ${size}px; height: ${size}px;">
      <svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
        <circle cx="${size / 2}" cy="${size / 2}" r="${radius}" fill="none" stroke="var(--bg-surface-3)" stroke-width="${strokeWidth}" />
        <circle cx="${size / 2}" cy="${size / 2}" r="${radius}" fill="none" stroke="${strokeColor}" stroke-width="${strokeWidth}"
          stroke-dasharray="${circumference}" stroke-dashoffset="${offset}" stroke-linecap="round" />
      </svg>
      <span class="score-gauge-val" style="font-size: ${Math.round(size * 0.28)}px;">${value}</span>
    </div>
  `;
}

// Helper to format severity badge
function getSeverityBadge(severity) {
  const s = String(severity || "low").toLowerCase();
  return `<span class="badge badge-${escapeHtml(s)}">${escapeHtml(severity)}</span>`;
}

// Helper to format verdict badge
function getVerdictBadge(verdict) {
  let cls = "verdict-approve";
  if (verdict === "Block") cls = "verdict-block";
  else if (verdict === "Request changes") cls = "verdict-request";
  else if (verdict === "Approve with suggestions") cls = "verdict-approve-sugg";
  return `<span class="verdict-badge ${cls}">${escapeHtml(verdict)}</span>`;
}

// Current Analysis Cache
function setCurrentAnalysis(record) {
  if (record && record.id) {
    localStorage.setItem("sentinel_current_id", record.id);
  }
}

async function getCurrentAnalysis() {
  const currentId = localStorage.getItem("sentinel_current_id");
  if (currentId) {
    try {
      const res = await authFetch(`/api/analyses/${encodeURIComponent(currentId)}`);
      if (res.ok) return await res.json();
    } catch (e) {}
  }
  // Fallback to latest
  try {
    const listRes = await authFetch("/api/analyses");
    if (listRes.ok) {
      const list = await listRes.json();
      if (Array.isArray(list) && list.length > 0) {
        localStorage.setItem("sentinel_current_id", list[0].id);
        return list[0];
      }
    }
  } catch (e) {}
  return null;
}

// Initialize on DOM load
document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  renderAuthHeaderStatus();
  const toggleBtn = document.getElementById("theme-toggle-btn");
  if (toggleBtn) {
    toggleBtn.addEventListener("click", toggleTheme);
  }
});
