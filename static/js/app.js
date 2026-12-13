/* SecChat v2 — Shared UI Controller (Theme, Drawer, Toasts, Account Preview, Auth Tabs) */
(() => {
  "use strict";

  const THEME_KEY = "secchat_theme";

  function getPreferredTheme() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch (_) {}
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
      ? "light"
      : "dark";
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      btn.textContent = theme === "light" ? "🌙 Dark" : "☀️ Light";
      btn.setAttribute("aria-label", theme === "light" ? "Switch to dark theme" : "Switch to light theme");
    });
  }

  applyTheme(getPreferredTheme());

  // Wipe local browser state after explicit account deletion redirect
  const params = new URLSearchParams(window.location.search);
  if (params.get("notice") === "account_deleted") {
    try {
      Object.keys(localStorage).forEach((k) => {
        if (k.startsWith("secchat_")) localStorage.removeItem(k);
      });
      Object.keys(sessionStorage).forEach((k) => {
        if (k.startsWith("secchat_")) sessionStorage.removeItem(k);
      });
    } catch (_) {}
  }

  // Global toast helper
  window.secchatToast = function (message, type = "info") {
    let stack = document.getElementById("secchat-toasts");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "secchat-toasts";
      stack.className = "toast-stack";
      stack.setAttribute("aria-live", "polite");
      document.body.appendChild(stack);
    }
    const item = document.createElement("div");
    item.className = "toast" + (type === "error" ? " toast-error" : type === "success" ? " toast-success" : "");
    item.textContent = message;
    stack.appendChild(item);
    setTimeout(() => item.remove(), 4200);
  };

  document.addEventListener("DOMContentLoaded", () => {
    // Theme toggle buttons
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
        try { localStorage.setItem(THEME_KEY, next); } catch (_) {}
        applyTheme(next);
      });
    });

    // Mobile sidebar drawer
    const sidebar = document.getElementById("app-sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    const openBtn = document.getElementById("mobile-menu-btn");
    const closeDrawer = () => {
      if (sidebar) sidebar.classList.remove("open");
      if (backdrop) backdrop.classList.remove("open");
    };
    if (openBtn && sidebar) {
      openBtn.addEventListener("click", () => {
        sidebar.classList.toggle("open");
        if (backdrop) backdrop.classList.toggle("open");
      });
    }
    if (backdrop) backdrop.addEventListener("click", closeDrawer);

    // Login / Register tabs
    const tabBtns = document.querySelectorAll("[data-auth-tab]");
    const tabPanels = document.querySelectorAll("[data-auth-panel]");
    if (tabBtns.length) {
      tabBtns.forEach((btn) => {
        btn.addEventListener("click", () => {
          const target = btn.getAttribute("data-auth-tab");
          tabBtns.forEach((b) => {
            const active = b.getAttribute("data-auth-tab") === target;
            b.classList.toggle("active", active);
            b.setAttribute("aria-selected", active ? "true" : "false");
          });
          tabPanels.forEach((p) => {
            p.classList.toggle("hidden", p.getAttribute("data-auth-panel") !== target);
          });
        });
      });
    }

    // Passphrase strength meter (registration & passphrase change)
    document.querySelectorAll("[data-passphrase-meter]").forEach((input) => {
      const targetId = input.getAttribute("data-passphrase-meter");
      const bar = document.getElementById(targetId);
      const label = document.getElementById(targetId + "-label");
      if (!bar) return;
      input.addEventListener("input", () => {
        const v = input.value || "";
        bar.classList.remove("strength-weak", "strength-fair", "strength-strong");
        if (!v) {
          if (label) label.textContent = "Minimum 10 characters";
          return;
        }
        let score = 0;
        if (v.length >= 10) score += 1;
        if (v.length >= 14) score += 1;
        if (/[a-z]/.test(v) && /[A-Z]/.test(v)) score += 1;
        if (/[0-9]/.test(v) || /[^a-zA-Z0-9]/.test(v)) score += 1;
        if (score <= 1) {
          bar.classList.add("strength-weak");
          if (label) label.textContent = "Too short or predictable — aim for 12+ chars";
        } else if (score <= 3) {
          bar.classList.add("strength-fair");
          if (label) label.textContent = "Good — add length or symbols for maximum vault strength";
        } else {
          bar.classList.add("strength-strong");
          if (label) label.textContent = "Strong passphrase — Argon2id + PQ vault ready";
        }
      });
    });

    // Account page: live nickname preview
    const nickInput = document.getElementById("nickname-input");
    const nickPreview = document.getElementById("nickname-preview");
    const nickAvatar = document.getElementById("nickname-avatar-preview");
    if (nickInput && nickPreview) {
      nickInput.addEventListener("input", () => {
        const val = (nickInput.value || "").trim() || "?";
        nickPreview.textContent = val;
        if (nickAvatar) {
          nickAvatar.textContent = Array.from(val)[0].toUpperCase();
        }
      });
    }

    // Account page: gate Delete button until "DELETE" is typed
    const delConfirm = document.getElementById("delete-confirm-input");
    const delBtn = document.getElementById("delete-account-btn");
    if (delConfirm && delBtn) {
      const updateDelState = () => {
        delBtn.disabled = delConfirm.value.trim() !== "DELETE";
      };
      delConfirm.addEventListener("input", updateDelState);
      updateDelState();
    }
  });
})();
