/* SecChat v2 — Real-Time SSE Chat, Emoji Picker, Encrypted GIFs & Optional Zero-Knowledge E2EE
 * Security invariant: ZERO innerHTML with untrusted data (100% DOM API + textContent).
 */
(() => {
  "use strict";

  const bootEl = document.getElementById("secchat-boot-data");
  if (!bootEl) return;
  const BOOT = JSON.parse(bootEl.textContent);

  const CSRF = BOOT.csrf;
  const ROOM = BOOT.room;
  const SELF_UID = BOOT.user_id;
  const CURATED_GIFS = BOOT.curated_gifs || [];
  const MAX_MSG_LEN = BOOT.max_msg_len || 2000;
  const MAX_GIF_BYTES = (BOOT.max_gif_mb || 4) * 1024 * 1024;

  const feedEl = document.getElementById("messages-feed");
  const formEl = document.getElementById("chat-composer-form");
  const inputEl = document.getElementById("message-input");
  const sendBtn = document.getElementById("send-btn");
  const charCountEl = document.getElementById("char-count");
  const liveDotEl = document.getElementById("live-dot");
  const liveTextEl = document.getElementById("live-status-text");
  const onlineEl = document.getElementById("online-count");
  const newMsgPill = document.getElementById("new-msg-pill");

  const pqToggleBtn = document.getElementById("pq-drawer-toggle");
  const pqDrawer = document.getElementById("pq-drawer");
  const epochLabelEl = document.getElementById("room-epoch-label");
  const epochFpEl = document.getElementById("room-epoch-fp");
  const rekeyBtn = document.getElementById("rekey-btn");

  const e2eeInput = document.getElementById("e2ee-passphrase-input");
  const e2eeEnableBtn = document.getElementById("e2ee-enable-btn");
  const e2eeClearBtn = document.getElementById("e2ee-clear-btn");
  const e2eeStatusPill = document.getElementById("e2ee-status-pill");

  const emojiBtn = document.getElementById("emoji-toggle-btn");
  const emojiPopover = document.getElementById("emoji-popover");
  const emojiSearch = document.getElementById("emoji-search");
  const emojiCatsEl = document.getElementById("emoji-cats");
  const emojiGridEl = document.getElementById("emoji-grid");

  const gifBtn = document.getElementById("gif-toggle-btn");
  const gifPopover = document.getElementById("gif-popover");
  const gifTabBtns = document.querySelectorAll("[data-gif-tab]");
  const gifCuratedPane = document.getElementById("gif-curated-pane");
  const gifUploadPane = document.getElementById("gif-upload-pane");
  const gifSearch = document.getElementById("gif-search");
  const gifGridEl = document.getElementById("gif-grid");
  const gifDropzone = document.getElementById("gif-dropzone");
  const gifFileInput = document.getElementById("gif-file-input");
  const gifCaptionInput = document.getElementById("gif-caption-input");
  const gifPreviewWrap = document.getElementById("gif-preview-wrap");
  const gifPreviewImg = document.getElementById("gif-preview-img");
  const gifUploadSendBtn = document.getElementById("gif-upload-send-btn");

  const renderedIds = new Set();
  const messageStore = new Map();
  let pendingGifFile = null;
  let pendingGifPreviewUrl = null;
  let roomE2eePassphrase = "";

  // ── Optional Zero-Knowledge Browser E2EE (WebCrypto PBKDF2-SHA-512 + AES-256-GCM) ──
  const E2EE_STORAGE_KEY = "secchat_e2ee_" + ROOM;
  try {
    roomE2eePassphrase = sessionStorage.getItem(E2EE_STORAGE_KEY) || "";
  } catch (_) {}

  function b64Encode(bytes) {
    let bin = "";
    const arr = new Uint8Array(bytes);
    for (let i = 0; i < arr.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, arr.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }

  function b64Decode(str) {
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveE2eeKey(passphrase, saltBytes) {
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: 600000, hash: "SHA-512" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptE2eePayload(plainBytes, kind) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveE2eeKey(roomE2eePassphrase, salt);
    const aad = new TextEncoder().encode("secchat-e2ee-v2:" + ROOM + ":" + kind);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, plainBytes);
    return { kind, salt: b64Encode(salt), iv: b64Encode(iv), ct: b64Encode(ct) };
  }

  async function decryptE2eeEnvelope(env) {
    if (!roomE2eePassphrase || !window.crypto || !crypto.subtle) return null;
    try {
      const salt = b64Decode(env.salt);
      const iv = b64Decode(env.iv);
      const ct = b64Decode(env.ct);
      const key = await deriveE2eeKey(roomE2eePassphrase, salt);
      const aad = new TextEncoder().encode("secchat-e2ee-v2:" + ROOM + ":" + env.kind);
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, ct);
      return new Uint8Array(pt);
    } catch (_) {
      return null;
    }
  }

  function updateE2eeBadge() {
    if (!e2eeStatusPill) return;
    if (roomE2eePassphrase) {
      e2eeStatusPill.textContent = "🔒 Zero-Knowledge E2EE Active";
      e2eeStatusPill.classList.remove("hidden");
      if (e2eeClearBtn) e2eeClearBtn.classList.remove("hidden");
    } else {
      e2eeStatusPill.classList.add("hidden");
      if (e2eeClearBtn) e2eeClearBtn.classList.add("hidden");
    }
  }
  updateE2eeBadge();

  // ── Emoji Helpers ──────────────────────────────────────────────────────────
  const EMOJI_CATS = [
    {
      id: "recent", icon: "🕒", label: "Recent",
      items: []
    },
    {
      id: "smileys", icon: "😀", label: "Smileys",
      items: [
        ["😀","grin smile happy"],["😃","smile joy"],["😄","laugh happy"],["😁","beam grin"],
        ["😂","lol laugh tears"],["🤣","rofl funny"],["😊","blush smile warm"],["😇","angel innocent"],
        ["🙂","slight smile"],["😉","wink"],["😍","love heart eyes"],["🥰","hearts adore"],
        ["😘","kiss"],["😋","yum tasty"],["😎","cool shades"],["🤩","star eyes wow"],
        ["🥳","party celebrate"],["🤔","think hmm"],["🤨","skeptical"],["😐","neutral"],
        ["😏","smirk"],["😮","surprised wow"],["🤯","mind blown"],["😴","sleep tired"],
        ["😅","sweat relief"],["😭","cry sob"],["😤","triumph huff"],["😡","angry"],
        ["🤗","hug"],["🤭","giggle oops"],["🤫","shh quiet"],["🫠","melting"]
      ]
    },
    {
      id: "gestures", icon: "👍", label: "Gestures",
      items: [
        ["👍","thumbs up yes ok"],["👎","thumbs down no"],["👏","clap bravo"],["🙌","hooray hands"],
        ["🤝","handshake deal"],["🙏","please thanks pray"],["✌️","peace victory"],["🤞","fingers crossed luck"],
        ["🤟","love you"],["🤘","rock on"],["👌","ok perfect"],["👋","wave hello hi"],
        ["💪","strong flex"],["🫡","salute respect"],["🫶","heart hands"],["👀","eyes looking"],
        ["🧠","brain smart"],["✍️","write note"]
      ]
    },
    {
      id: "security", icon: "🛡️", label: "Security & Tech",
      items: [
        ["🛡️","shield security defend"],["🔐","lock encrypted key"],["🔒","locked secure"],["🔓","unlocked"],
        ["🔑","key secret"],["🗝️","old key vault"],["⚛️","quantum atom pq"],["🛰️","satellite signal"],
        ["💻","laptop code"],["🖥️","desktop server"],["⚙️","settings gear"],["🧪","test lab"],
        ["📡","antenna stream"],["🚀","rocket ship deploy"],["⚡","fast lightning"],["🔥","fire lit"],
        ["✅","verified check done"],["❌","error cross"],["⚠️","warning alert"],["🔍","search audit"]
      ]
    },
    {
      id: "hearts", icon: "❤️", label: "Hearts & Fun",
      items: [
        ["❤️","red heart love"],["🧡","orange heart"],["💛","yellow heart"],["💚","green heart"],
        ["💙","blue heart"],["💜","purple heart"],["🖤","black heart"],["🤍","white heart"],
        ["💖","sparkling heart"],["💯","100 perfect"],["✨","sparkles magic"],["🎉","party confetti"],
        ["🎊","celebration"],["🏆","trophy win gg"],["🎯","target bullseye"],["🌟","star glow"],
        ["💎","gem diamond"],["☕","coffee tea"],["🍕","pizza"],["🌮","taco"],
        ["🎂","cake birthday"],["🎵","music"],["🌈","rainbow"],["🌙","moon night"]
      ]
    }
  ];

  const RECENT_KEY = "secchat_recent_emojis";
  function loadRecentEmojis() {
    try {
      const arr = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]");
      return Array.isArray(arr) ? arr.slice(0, 16) : [];
    } catch (_) {
      return [];
    }
  }
  function saveRecentEmoji(em) {
    const list = [em, ...loadRecentEmojis().filter((x) => x !== em)].slice(0, 16);
    try { localStorage.setItem(RECENT_KEY, JSON.stringify(list)); } catch (_) {}
  }

  let activeEmojiCat = "smileys";
  function renderEmojiCats() {
    if (!emojiCatsEl) return;
    emojiCatsEl.textContent = "";
    EMOJI_CATS.forEach((c) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "emoji-cat-btn" + (c.id === activeEmojiCat ? " active" : "");
      b.textContent = c.icon;
      b.title = c.label;
      b.setAttribute("aria-label", c.label);
      b.addEventListener("click", () => {
        activeEmojiCat = c.id;
        if (emojiSearch) emojiSearch.value = "";
        renderEmojiCats();
        renderEmojiGrid("");
      });
      emojiCatsEl.appendChild(b);
    });
  }

  function renderEmojiGrid(query) {
    if (!emojiGridEl) return;
    emojiGridEl.textContent = "";
    const q = (query || "").trim().toLowerCase();
    let list = [];
    if (q) {
      EMOJI_CATS.forEach((c) => {
        c.items.forEach(([em, kw]) => {
          if (kw.includes(q) || em.includes(q)) list.push(em);
        });
      });
    } else if (activeEmojiCat === "recent") {
      list = loadRecentEmojis();
      if (!list.length) list = ["😀", "👍", "🔥", "❤️", "🛡️", "🚀", "🎉", "😂"];
    } else {
      const cat = EMOJI_CATS.find((c) => c.id === activeEmojiCat) || EMOJI_CATS[1];
      list = cat.items.map(([em]) => em);
    }

    list.forEach((em) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "emoji-item";
      btn.textContent = em;
      btn.addEventListener("click", () => {
        insertAtCursor(inputEl, em);
        saveRecentEmoji(em);
        inputEl.focus();
      });
      emojiGridEl.appendChild(btn);
    });
  }

  function insertAtCursor(el, text) {
    if (!el) return;
    const start = el.selectionStart ?? el.value.length;
    const end = el.selectionEnd ?? el.value.length;
    el.value = el.value.slice(0, start) + text + el.value.slice(end);
    const pos = start + text.length;
    el.selectionStart = el.selectionEnd = pos;
    autoResizeInput();
  }

  function isEmojiOnly(text) {
    if (!text) return false;
    const trimmed = text.trim();
    if (!trimmed || trimmed.length > 24) return false;
    // Strip standard emoji presentation & spaces; if nothing remains, render big
    const stripped = trimmed.replace(/[\p{Extended_Pictographic}\uFE0F\u200D\s]/gu, "");
    return stripped.length === 0;
  }

  // ── Message Rendering (100% DOM API — Zero innerHTML) ──────────────────────
  function formatTime(ms) {
    try {
      return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    } catch (_) {
      return "";
    }
  }

  function hueClass(hue) {
    const bucket = Math.floor(((Number(hue) || 0) % 360) / 30);
    return "av-" + bucket;
  }

  function openLightbox(src, alt) {
    const overlay = document.createElement("div");
    overlay.className = "lightbox";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    const img = document.createElement("img");
    img.src = src;
    img.alt = alt || "GIF preview";
    overlay.appendChild(img);
    const close = () => overlay.remove();
    overlay.addEventListener("click", close);
    document.addEventListener("keydown", function esc(e) {
      if (e.key === "Escape") { close(); document.removeEventListener("keydown", esc); }
    });
    document.body.appendChild(overlay);
  }

  function buildMessageNode(msg) {
    const isSelf = msg.author_uid === SELF_UID;
    const row = document.createElement("div");
    row.className = "msg-row " + (isSelf ? "msg-self" : "msg-other");
    row.dataset.msgId = msg.id;
    row.dataset.authorUid = msg.author_uid;

    const av = document.createElement("div");
    av.className = "avatar avatar-sm " + hueClass(msg.avatar_hue);
    av.dataset.avatarFor = msg.author_uid;
    av.textContent = (Array.from(msg.author_nickname || "?")[0] || "?").toUpperCase();
    row.appendChild(av);

    const bubble = document.createElement("div");
    bubble.className = "msg-bubble";

    const head = document.createElement("div");
    head.className = "msg-head";

    const author = document.createElement("span");
    author.className = "msg-author";
    author.dataset.nicknameFor = msg.author_uid;
    author.textContent = msg.author_nickname;
    head.appendChild(author);

    const tm = document.createElement("span");
    tm.className = "msg-time";
    tm.textContent = formatTime(msg.created_at_ms);
    head.appendChild(tm);

    if (msg.pq_verified) {
      const pq = document.createElement("span");
      pq.className = "msg-pq-badge";
      pq.title = "Verified ML-DSA-87 + Ed25519 signature · Epoch #" + msg.epoch;
      pq.textContent = "🛡️";
      head.appendChild(pq);
    }

    if (isSelf) {
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "msg-del-btn";
      delBtn.title = "Delete message";
      delBtn.setAttribute("aria-label", "Delete message");
      delBtn.textContent = "✕";
      delBtn.addEventListener("click", () => deleteMessage(msg.id));
      head.appendChild(delBtn);
    }
    bubble.appendChild(head);

    const bodyHost = document.createElement("div");
    bodyHost.className = "msg-content-host";
    populateMessageContent(bodyHost, msg);
    bubble.appendChild(bodyHost);

    row.appendChild(bubble);
    return row;
  }

  function populateMessageContent(host, msg) {
    host.textContent = "";
    const p = msg.payload || {};

    if (msg.content_type === "e2ee" && p.e2ee) {
      const locked = document.createElement("div");
      locked.className = "msg-e2ee-locked";
      locked.textContent = roomE2eePassphrase
        ? "🔓 Decrypting Zero-Knowledge E2EE message..."
        : "🔒 Zero-Knowledge E2EE message — unlock with room passphrase in PQ Shield.";
      host.appendChild(locked);

      if (roomE2eePassphrase) {
        decryptE2eeEnvelope(p.e2ee).then((bytes) => {
          if (!bytes) {
            locked.textContent = "🔒 Wrong E2EE room passphrase — unable to decrypt locally.";
            return;
          }
          host.textContent = "";
          if (p.e2ee.kind === "text") {
            const text = new TextDecoder().decode(bytes);
            const tdiv = document.createElement("div");
            tdiv.className = "msg-text" + (isEmojiOnly(text) ? " msg-text-emoji-only" : "");
            tdiv.textContent = text;
            host.appendChild(tdiv);
          } else {
            const blob = new Blob([bytes], { type: "image/gif" });
            const url = URL.createObjectURL(blob);
            const wrap = document.createElement("div");
            wrap.className = "msg-gif-wrap";
            const img = document.createElement("img");
            img.className = "msg-gif-img";
            img.src = url;
            img.alt = "Zero-Knowledge encrypted GIF";
            img.addEventListener("click", () => openLightbox(url, img.alt));
            wrap.appendChild(img);
            host.appendChild(wrap);
          }
        });
      }
      return;
    }

    if ((msg.content_type === "gif" && p.gif) || (msg.content_type === "curated_gif" && p.curated_gif)) {
      const g = p.gif || p.curated_gif;
      const wrap = document.createElement("div");
      wrap.className = "msg-gif-wrap";
      const img = document.createElement("img");
      img.className = "msg-gif-img";
      img.loading = "lazy";
      img.decoding = "async";
      img.src = g.url;
      img.alt = g.title || "Animated GIF";
      if (g.width && g.height) {
        img.width = g.width;
        img.height = g.height;
      }
      img.addEventListener("click", () => openLightbox(g.url, img.alt));
      wrap.appendChild(img);
      host.appendChild(wrap);
      if (p.text) {
        const cap = document.createElement("div");
        cap.className = "msg-gif-caption";
        cap.textContent = p.text;
        host.appendChild(cap);
      }
      return;
    }

    const text = p.text || "";
    const tdiv = document.createElement("div");
    tdiv.className = "msg-text" + (isEmojiOnly(text) ? " msg-text-emoji-only" : "");
    tdiv.textContent = text;
    host.appendChild(tdiv);
  }

  function isNearBottom() {
    return feedEl.scrollHeight - feedEl.scrollTop - feedEl.clientHeight < 120;
  }

  function scrollToBottom(smooth = false) {
    feedEl.scrollTo({ top: feedEl.scrollHeight, behavior: smooth ? "smooth" : "auto" });
    if (newMsgPill) newMsgPill.classList.add("hidden");
  }

  function appendMessage(msg, fromLive = false) {
    if (!msg || !msg.id || renderedIds.has(msg.id)) return;
    const empty = feedEl.querySelector(".empty-chat");
    if (empty) empty.remove();

    const shouldScroll = !fromLive || isNearBottom() || msg.author_uid === SELF_UID;
    renderedIds.add(msg.id);
    messageStore.set(msg.id, msg);
    feedEl.appendChild(buildMessageNode(msg));

    if (shouldScroll) {
      scrollToBottom(fromLive);
    } else if (newMsgPill) {
      newMsgPill.classList.remove("hidden");
    }
  }

  // Render initial messages
  (BOOT.messages || []).forEach((m) => appendMessage(m, false));
  scrollToBottom(false);

  if (newMsgPill) {
    newMsgPill.addEventListener("click", () => scrollToBottom(true));
  }
  feedEl.addEventListener("scroll", () => {
    if (isNearBottom() && newMsgPill) newMsgPill.classList.add("hidden");
  });

  // ── API Actions ────────────────────────────────────────────────────────────
  async function sendTextOrE2ee(text) {
    const clean = text.trim();
    if (!clean) return;
    sendBtn.disabled = true;
    try {
      let body;
      if (roomE2eePassphrase && window.crypto && crypto.subtle) {
        const env = await encryptE2eePayload(new TextEncoder().encode(clean), "text");
        body = { e2ee: env };
      } else {
        body = { text: clean };
      }
      const res = await fetch("/api/chat/" + encodeURIComponent(ROOM) + "/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": CSRF,
          "X-Requested-With": "fetch",
        },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || data.error || "Could not send message");
      appendMessage(data.message, true);
      inputEl.value = "";
      autoResizeInput();
    } catch (err) {
      window.secchatToast(err.message || "Send failed", "error");
    } finally {
      sendBtn.disabled = false;
      inputEl.focus();
    }
  }

  async function sendCuratedGif(slug) {
    closePopovers();
    try {
      const res = await fetch("/api/chat/" + encodeURIComponent(ROOM) + "/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": CSRF,
          "X-Requested-With": "fetch",
        },
        body: JSON.stringify({ curated_gif: slug, text: (inputEl.value || "").trim().slice(0, 300) }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Could not send GIF");
      appendMessage(data.message, true);
      inputEl.value = "";
      autoResizeInput();
    } catch (err) {
      window.secchatToast(err.message || "GIF send failed", "error");
    }
  }

  async function uploadCustomGif() {
    if (!pendingGifFile) return;
    if (pendingGifFile.size > MAX_GIF_BYTES) {
      window.secchatToast("GIF exceeds maximum size limit.", "error");
      return;
    }
    gifUploadSendBtn.disabled = true;
    gifUploadSendBtn.textContent = "Encrypting & sending...";
    try {
      if (roomE2eePassphrase && window.crypto && crypto.subtle) {
        const buf = await pendingGifFile.arrayBuffer();
        const env = await encryptE2eePayload(new Uint8Array(buf), "gif");
        const res = await fetch("/api/chat/" + encodeURIComponent(ROOM) + "/messages", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": CSRF,
            "X-Requested-With": "fetch",
          },
          body: JSON.stringify({ e2ee: env }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "E2EE GIF send failed");
        appendMessage(data.message, true);
      } else {
        const fd = new FormData();
        fd.append("file", pendingGifFile);
        fd.append("caption", (gifCaptionInput.value || "").trim());
        fd.append("csrf_token", CSRF);
        const res = await fetch("/api/chat/" + encodeURIComponent(ROOM) + "/gif", {
          method: "POST",
          headers: { "X-CSRF-Token": CSRF, "X-Requested-With": "fetch" },
          body: fd,
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "GIF upload failed");
        appendMessage(data.message, true);
      }
      clearPendingGif();
      closePopovers();
    } catch (err) {
      window.secchatToast(err.message || "GIF upload failed", "error");
    } finally {
      gifUploadSendBtn.disabled = false;
      gifUploadSendBtn.textContent = "Send Encrypted GIF";
    }
  }

  async function deleteMessage(msgId) {
    try {
      const res = await fetch(
        "/api/chat/" + encodeURIComponent(ROOM) + "/messages/" + encodeURIComponent(msgId),
        {
          method: "DELETE",
          headers: { "X-CSRF-Token": CSRF, "X-Requested-With": "fetch" },
        }
      );
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.detail || "Delete failed");
      }
      removeMessageDom(msgId);
    } catch (err) {
      window.secchatToast(err.message || "Could not delete message", "error");
    }
  }

  function removeMessageDom(msgId) {
    const node = feedEl.querySelector('[data-msg-id="' + CSS.escape(msgId) + '"]');
    if (node) node.remove();
    renderedIds.delete(msgId);
    messageStore.delete(msgId);
  }

  // ── Composer Events ────────────────────────────────────────────────────────
  function autoResizeInput() {
    if (!inputEl) return;
    inputEl.style.height = "auto";
    inputEl.style.height = Math.min(inputEl.scrollHeight, 130) + "px";
    if (charCountEl) {
      const len = inputEl.value.length;
      charCountEl.textContent = len > MAX_MSG_LEN * 0.7 ? len + " / " + MAX_MSG_LEN : "";
    }
  }

  if (formEl) {
    formEl.addEventListener("submit", (e) => {
      e.preventDefault();
      sendTextOrE2ee(inputEl.value);
    });
  }
  if (inputEl) {
    inputEl.addEventListener("input", autoResizeInput);
    inputEl.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        sendTextOrE2ee(inputEl.value);
      }
    });
    // Allow pasting GIF directly into composer!
    inputEl.addEventListener("paste", (e) => {
      const items = e.clipboardData && e.clipboardData.items;
      if (!items) return;
      for (const item of items) {
        if (item.type === "image/gif" || item.type === "image/webp") {
          const f = item.getAsFile();
          if (f) {
            e.preventDefault();
            openGifPopover("upload");
            setPendingGif(f);
            break;
          }
        }
      }
    });
  }

  // ── Emoji & GIF Popovers ───────────────────────────────────────────────────
  function closePopovers() {
    if (emojiPopover) emojiPopover.classList.add("hidden");
    if (gifPopover) gifPopover.classList.add("hidden");
  }

  if (emojiBtn && emojiPopover) {
    renderEmojiCats();
    renderEmojiGrid("");
    emojiBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = emojiPopover.classList.contains("hidden");
      closePopovers();
      if (willOpen) {
        emojiPopover.classList.remove("hidden");
        if (emojiSearch) emojiSearch.focus();
      }
    });
    if (emojiSearch) {
      emojiSearch.addEventListener("input", () => renderEmojiGrid(emojiSearch.value));
    }
  }

  function renderCuratedGifs(query) {
    if (!gifGridEl) return;
    gifGridEl.textContent = "";
    const q = (query || "").trim().toLowerCase();
    const list = CURATED_GIFS.filter(
      (g) => !q || g.slug.includes(q) || g.title.toLowerCase().includes(q) || (g.tags || []).some((t) => t.includes(q))
    );
    list.forEach((g) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "gif-tile";
      btn.title = g.title;
      const img = document.createElement("img");
      img.src = g.url;
      img.alt = g.title;
      img.loading = "lazy";
      btn.appendChild(img);
      btn.addEventListener("click", () => sendCuratedGif(g.slug));
      gifGridEl.appendChild(btn);
    });
  }

  function setPendingGif(file) {
    if (!file) return;
    if (!["image/gif", "image/webp"].includes(file.type) && !/\.(gif|webp)$/i.test(file.name)) {
      window.secchatToast("Please select a .gif or animated .webp file.", "error");
      return;
    }
    if (file.size > MAX_GIF_BYTES) {
      window.secchatToast("File is too large (max " + (BOOT.max_gif_mb || 4) + " MiB).", "error");
      return;
    }
    clearPendingGif();
    pendingGifFile = file;
    pendingGifPreviewUrl = URL.createObjectURL(file);
    gifPreviewImg.src = pendingGifPreviewUrl;
    gifPreviewWrap.classList.remove("hidden");
    gifUploadSendBtn.disabled = false;
  }

  function clearPendingGif() {
    pendingGifFile = null;
    if (pendingGifPreviewUrl) {
      URL.revokeObjectURL(pendingGifPreviewUrl);
      pendingGifPreviewUrl = null;
    }
    if (gifPreviewWrap) gifPreviewWrap.classList.add("hidden");
    if (gifFileInput) gifFileInput.value = "";
    if (gifCaptionInput) gifCaptionInput.value = "";
    if (gifUploadSendBtn) gifUploadSendBtn.disabled = true;
  }

  function openGifPopover(tab) {
    closePopovers();
    if (!gifPopover) return;
    gifPopover.classList.remove("hidden");
    gifTabBtns.forEach((b) => b.classList.toggle("active", b.getAttribute("data-gif-tab") === tab));
    if (gifCuratedPane) gifCuratedPane.classList.toggle("hidden", tab !== "curated");
    if (gifUploadPane) gifUploadPane.classList.toggle("hidden", tab !== "upload");
    if (tab === "curated") renderCuratedGifs(gifSearch ? gifSearch.value : "");
  }

  if (gifBtn && gifPopover) {
    renderCuratedGifs("");
    gifBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = gifPopover.classList.contains("hidden");
      if (willOpen) openGifPopover("curated");
      else closePopovers();
    });
    gifTabBtns.forEach((btn) => {
      btn.addEventListener("click", () => openGifPopover(btn.getAttribute("data-gif-tab")));
    });
    if (gifSearch) {
      gifSearch.addEventListener("input", () => renderCuratedGifs(gifSearch.value));
    }
    if (gifDropzone && gifFileInput) {
      gifDropzone.addEventListener("click", () => gifFileInput.click());
      gifDropzone.addEventListener("dragover", (e) => { e.preventDefault(); gifDropzone.classList.add("dragover"); });
      gifDropzone.addEventListener("dragleave", () => gifDropzone.classList.remove("dragover"));
      gifDropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        gifDropzone.classList.remove("dragover");
        if (e.dataTransfer && e.dataTransfer.files[0]) setPendingGif(e.dataTransfer.files[0]);
      });
      gifFileInput.addEventListener("change", () => {
        if (gifFileInput.files && gifFileInput.files[0]) setPendingGif(gifFileInput.files[0]);
      });
    }
    if (gifUploadSendBtn) {
      gifUploadSendBtn.addEventListener("click", uploadCustomGif);
    }
  }

  document.addEventListener("click", (e) => {
    if (emojiPopover && !emojiPopover.contains(e.target) && e.target !== emojiBtn) {
      emojiPopover.classList.add("hidden");
    }
    if (gifPopover && !gifPopover.contains(e.target) && e.target !== gifBtn) {
      gifPopover.classList.add("hidden");
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closePopovers();
  });

  // ── PQ Shield Drawer & Re-Key + E2EE Controls ──────────────────────────────
  if (pqToggleBtn && pqDrawer) {
    pqToggleBtn.addEventListener("click", () => pqDrawer.classList.toggle("hidden"));
  }
  if (rekeyBtn) {
    rekeyBtn.addEventListener("click", async () => {
      rekeyBtn.disabled = true;
      try {
        const res = await fetch("/api/chat/" + encodeURIComponent(ROOM) + "/rekey", {
          method: "POST",
          headers: { "X-CSRF-Token": CSRF, "X-Requested-With": "fetch" },
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Re-key failed");
        window.secchatToast("Fresh ML-KEM-1024 + X25519 Epoch #" + data.epoch.epoch_num + " established!", "success");
      } catch (err) {
        window.secchatToast(err.message || "Re-key failed", "error");
      } finally {
        rekeyBtn.disabled = false;
      }
    });
  }
  if (e2eeEnableBtn && e2eeInput) {
    e2eeEnableBtn.addEventListener("click", () => {
      const val = (e2eeInput.value || "").trim();
      if (val.length < 8) {
        window.secchatToast("Use at least 8 characters for the E2EE room passphrase.", "error");
        return;
      }
      roomE2eePassphrase = val;
      try { sessionStorage.setItem(E2EE_STORAGE_KEY, val); } catch (_) {}
      e2eeInput.value = "";
      updateE2eeBadge();
      // Re-decrypt visible E2EE messages immediately
      messageStore.forEach((msg, id) => {
        if (msg.content_type === "e2ee") {
          const row = feedEl.querySelector('[data-msg-id="' + CSS.escape(id) + '"]');
          const host = row && row.querySelector(".msg-content-host");
          if (host) populateMessageContent(host, msg);
        }
      });
      window.secchatToast("Zero-Knowledge E2EE active in this browser tab.", "success");
    });
  }
  if (e2eeClearBtn) {
    e2eeClearBtn.addEventListener("click", () => {
      roomE2eePassphrase = "";
      try { sessionStorage.removeItem(E2EE_STORAGE_KEY); } catch (_) {}
      updateE2eeBadge();
      window.secchatToast("E2EE passphrase cleared from this tab.", "info");
    });
  }

  // ── Real-Time SSE Stream (Zero Page Reloads) ───────────────────────────────
  function connectStream() {
    const es = new EventSource("/api/chat/" + encodeURIComponent(ROOM) + "/stream");

    es.onopen = () => {
      if (liveDotEl) liveDotEl.classList.remove("reconnecting");
      if (liveTextEl) liveTextEl.textContent = "Live";
    };

    es.onerror = () => {
      if (liveDotEl) liveDotEl.classList.add("reconnecting");
      if (liveTextEl) liveTextEl.textContent = "Reconnecting...";
    };

    es.addEventListener("message", (ev) => {
      try {
        appendMessage(JSON.parse(ev.data), true);
      } catch (_) {}
    });

    es.addEventListener("message_deleted", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (d.id) removeMessageDom(d.id);
      } catch (_) {}
    });

    es.addEventListener("user_renamed", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (!d.user_id || !d.nickname) return;
        document.querySelectorAll('[data-nickname-for="' + CSS.escape(d.user_id) + '"]').forEach((el) => {
          el.textContent = d.nickname;
        });
        const initial = (Array.from(d.nickname)[0] || "?").toUpperCase();
        document.querySelectorAll('[data-avatar-for="' + CSS.escape(d.user_id) + '"]').forEach((el) => {
          el.textContent = initial;
        });
        messageStore.forEach((m) => {
          if (m.author_uid === d.user_id) m.author_nickname = d.nickname;
        });
      } catch (_) {}
    });

    es.addEventListener("user_deleted", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (!d.user_id) return;
        feedEl.querySelectorAll('[data-author-uid="' + CSS.escape(d.user_id) + '"]').forEach((row) => {
          const mid = row.dataset.msgId;
          if (mid) {
            renderedIds.delete(mid);
            messageStore.delete(mid);
          }
          row.remove();
        });
      } catch (_) {}
    });

    es.addEventListener("epoch_rotated", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (epochLabelEl && d.epoch_num) epochLabelEl.textContent = "Epoch #" + d.epoch_num;
        if (epochFpEl && d.epoch_fp) epochFpEl.textContent = d.epoch_fp;
      } catch (_) {}
    });

    es.addEventListener("presence", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (onlineEl && typeof d.online === "number") {
          onlineEl.textContent = d.online + " online";
        }
      } catch (_) {}
    });
  }

  connectStream();
})();
