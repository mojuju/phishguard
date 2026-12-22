/*
 * PhishGuard extension - runs inside Gmail, Outlook and Yahoo Mail on the web.
 *   1. Inbox list: puts a risk badge on every email (quick scan of sender, subject and preview).
 *   2. Open email: full scan (text, real link targets, sender, attachment names) shown in a panel.
 * Reads the page only. Nothing in the mailbox is changed, and the email never leaves the browser.
 */
(() => {
  "use strict";
  if (window.__phishguardLoaded) return;
  window.__phishguardLoaded = true;

  const MAX_LINKS = 30;
  const COLORS = { Phishing: "#c8322b", Dangerous: "#c8322b", Suspicious: "#b06a00", Safe: "#18794e" };
  const TITLES = { Phishing: "Likely phishing", Suspicious: "Be careful", Safe: "Looks safe" };
  const ICONS = { Phishing: "\u26D4", Dangerous: "\u26D4", Suspicious: "\u26A0\uFE0F", Safe: "\u2705" };
  const SITE = /outlook\.(live|office|office365)\.com$/.test(location.hostname) ? "outlook"
    : location.hostname === "mail.yahoo.com" ? "yahoo" : "gmail";

  let settings = { autoScan: true, inboxBadges: true, showSafeBadges: false };
  let currentKey = "";
  let current = null;
  let lastResult = null;

  // =====================================================================
  // Helpers
  // =====================================================================
  const visible = (el) => !!el && el.getClientRects().length > 0;
  const lastVisible = (root, sel) => {
    const all = Array.from(root.querySelectorAll(sel)).filter(visible);
    return all[all.length - 1] || null;
  };
  const EMAIL_IN = /[\w.+-]+@[\w-]+(\.[\w-]+)+/;

  function send(msg) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(msg, (res) => {
          if (chrome.runtime.lastError) resolve({ error: "PhishGuard was updated. Reload this page." });
          else resolve(res || { error: "No reply from PhishGuard." });
        });
      } catch (e) {
        resolve({ error: "PhishGuard was updated. Reload this page." });
      }
    });
  }

  function unwrap(href) {
    try {
      const u = new URL(href, location.href);
      if (/(^|\.)google\.[a-z.]+$/.test(u.hostname) && u.pathname === "/url")
        return u.searchParams.get("q") || u.searchParams.get("url") || href;            // Gmail redirect
      if (u.hostname.endsWith("safelinks.protection.outlook.com"))
        return u.searchParams.get("url") || href;                                       // Outlook Safe Links
      return u.href;
    } catch (e) {
      return href;
    }
  }

  function linksIn(body) {
    const seen = new Set();
    const out = [];
    for (const a of body.querySelectorAll("a[href]")) {
      const raw = a.getAttribute("href") || "";
      if (!/^https?:/i.test(raw) && !raw.startsWith("//")) continue;
      const url = unwrap(raw);
      if (!/^https?:\/\//i.test(url) || seen.has(url)) continue;
      seen.add(url);
      out.push(url);
      if (out.length >= MAX_LINKS) break;
    }
    return out;
  }

  function senderFrom(el) {
    if (!el) return { name: "", address: "" };
    const attr = el.getAttribute("email") || el.getAttribute("title") || "";
    const m = attr.match(EMAIL_IN) || (el.innerText || "").match(EMAIL_IN);
    let name = el.getAttribute("name") || (el.innerText || "").trim();
    if (name.includes("@") && m && name === m[0]) name = "";
    return { name: name.replace(/<[^>]*>/g, "").trim(), address: m ? m[0] : "" };
  }

  // =====================================================================
  // Gmail originals: the full email (headers, text, links, attachments) as Gmail's "Show original" shows it.
  // Fetched from mail.google.com itself, with the user's own session. Nothing goes anywhere else.
  // =====================================================================
  const HEX_ID = /^[0-9a-f]{10,20}$/;
  const rawCache = new Map();          // message id -> Promise<raw | null>
  let rawTemplate = null;              // which URL form works on this account
  let rawWorks = false, rawFailures = 0, cachedIk = null;

  function findIk() {
    const fromPage = document.documentElement.getAttribute("data-phishguard-ik");
    if (fromPage) return (cachedIk = fromPage);
    if (cachedIk) return cachedIk;
    let m = null;
    for (const sc of document.scripts) {
      const t = sc.textContent || "";
      if (t.includes("GLOBALS") && (m = /GLOBALS\s*=\s*\[(?:[^,\]]*,){9}\s*"([0-9a-f]{6,16})"/.exec(t))) break;
    }
    if (!m) {
      const el = document.querySelector('[download_url*="ik="], a[href*="ik="]');
      const src = el ? el.getAttribute("download_url") || el.getAttribute("href") : "";
      m = /[?&]ik=([0-9a-f]{6,16})/.exec(src || "");
    }
    cachedIk = m ? m[1] : null;          // not found yet: look again next time
    return cachedIk || "";
  }

  /** Gmail message / thread id as hex, from data-legacy-* (hex) or data-message-id="#msg-f:<decimal>". */
  function hexId(el, attrs) {
    if (!el) return "";
    for (const a of attrs) {
      const v = el.getAttribute(a) || "";
      if (HEX_ID.test(v)) return v;
      const dec = /(?:msg|thread)-f:(\d{10,25})/.exec(v);
      if (dec) { try { return BigInt(dec[1]).toString(16); } catch (e) { /* ignore */ } }
    }
    return "";
  }

  // ---------- diagnostics, shown in the popup's Settings tab ----------
  const diag = { site: SITE, ik: false, ids: 0, rows: 0, tries: [], working: false, at: 0 };
  let diagTimer = null;
  function saveDiag() {
    clearTimeout(diagTimer);
    diagTimer = setTimeout(() => { try { chrome.storage.local.set({ gmailDiag: { ...diag, at: Date.now() } }); } catch (e) {} }, 500);
  }

  function rawUrls(hex) {
    const n = (/\/mail\/u\/(\d+)/.exec(location.pathname) || [, "0"])[1];
    const dec = BigInt("0x" + hex).toString();
    const ik = findIk();
    const urls = [];
    if (ik) urls.push(`/mail/u/${n}/?ik=${ik}&view=om&permmsgid=msg-f:${dec}`, `/mail/u/${n}/?ui=2&ik=${ik}&view=om&th=${hex}`);
    urls.push(`/mail/u/${n}/?view=om&permmsgid=msg-f:${dec}`, `/mail/u/${n}/?ui=2&view=om&th=${hex}`);
    return urls;
  }

  // Where Gmail serves this email's attachments (used when "Show original" leaves a file's content out).
  function attBase(hex) {
    const ik = findIk();
    if (!ik || !HEX_ID.test(hex || "")) return "";
    const n = (/\/mail\/u\/(\d+)/.exec(location.pathname) || [, "0"])[1];
    return `https://mail.google.com/mail/u/${n}/?ui=2&ik=${ik}&permmsgid=msg-f:${BigInt("0x" + hex).toString()}&th=${hex}&view=att&disp=safe`;
  }

  function extractRaw(text) {
    if (/id=["']?raw_message_text/.test(text)) {
      const pre = new DOMParser().parseFromString(text, "text/html").getElementById("raw_message_text");
      return pre ? pre.textContent : null;
    }
    const t = text.trimStart();
    return /^[A-Za-z][A-Za-z0-9-]*:\s/.test(t) && /^(from|subject):/im.test(t.slice(0, 20000)) ? t : null;
  }

  function fetchRaw(hex) {
    if (SITE !== "gmail" || !HEX_ID.test(hex || "") || (!rawWorks && rawFailures >= 3)) return Promise.resolve(null);
    if (!rawCache.has(hex)) {
      rawCache.set(hex, (async () => {
        const urls = rawUrls(hex);
        const order = rawTemplate !== null && urls[rawTemplate] ? [urls[rawTemplate], ...urls.filter((_, i) => i !== rawTemplate)] : urls;
        diag.ik = !!findIk();
        for (const u of order) {
          const form = u.replace(/ik=[0-9a-f]+/, "ik=…").replace(/\d{12,}|[0-9a-f]{12,}/g, "…");
          try {
            const res = await fetch(u, { credentials: "include" });
            if (!res.ok) { diag.tries = [...diag.tries, `${form} → HTTP ${res.status}`].slice(-6); continue; }
            const text = await res.text();
            const raw = extractRaw(text);
            if (raw) {
              rawWorks = true; rawTemplate = urls.indexOf(u); diag.working = true;
              diag.tries = [...diag.tries, `${form} → OK`].slice(-6);
              const head = raw.replace(/\r\n/g, "\n").split("\n\n")[0];
              diag.sample = { length: raw.length, headers: [...new Set((head.match(/^[A-Za-z][A-Za-z0-9-]*(?=:)/gm) || []).map((h) => h.toLowerCase()))].slice(0, 14),
                auth: /^authentication-results:/im.test(head), wrapped: /google\.com\/url\?q=/.test(raw) };
              saveDiag();
              return raw;
            }
            diag.tries = [...diag.tries, `${form} → page without the original (${text.length} chars)`].slice(-6);
          } catch (e) { diag.tries = [...diag.tries, `${form} → ${e.message}`].slice(-6); }
        }
        saveDiag();
        rawFailures++;
        rawCache.delete(hex);
        return null;
      })());
    }
    return rawCache.get(hex);
  }

  // =====================================================================
  // Reading the open email
  // =====================================================================
  const readers = {
    gmail() {
      const subjectEl = lastVisible(document, "h2.hP");
      if (!subjectEl) return null;
      const msg = lastVisible(document, "div.adn") || document;
      const body = lastVisible(msg, "div.a3s");
      if (!body) return null;
      const sender = senderFrom(msg.querySelector("span.gD[email]") || document.querySelector("span.gD[email]"));
      const attachments = new Set();
      const files = new Map();                       // name -> download link, so PhishGuard can check the file itself
      msg.querySelectorAll("span.aV3").forEach((s) => s.innerText.trim() && attachments.add(s.innerText.trim()));
      msg.querySelectorAll("[download_url]").forEach((d) => {
        const parts = (d.getAttribute("download_url") || "").split(":");   // "mime/type:name:https://mail.google.com/..."
        if (parts[1]) {
          attachments.add(parts[1]);
          const url = parts.slice(2).join(":");
          if (/^https:\/\/mail\.google\.com\//.test(url)) files.set(parts[1], url);
        }
      });
      msg.querySelectorAll('a[href*="attid="]').forEach((a) => {
        const name = (a.getAttribute("download") || a.querySelector("span.aV3")?.innerText || "").trim();
        if (name && !files.has(name) && /^https:\/\/mail\.google\.com\//.test(a.href)) { attachments.add(name); files.set(name, a.href); }
      });
      const attachmentFiles = [...attachments].map((name) => ({ name, url: files.get(name) || "" }));
      const idEl = msg.matches && msg.matches("[data-legacy-message-id], [data-message-id]") ? msg
        : msg.querySelector && msg.querySelector("[data-legacy-message-id], [data-message-id]");
      const msgId = hexId(idEl, ["data-legacy-message-id", "data-message-id"]);
      return { subject: subjectEl.innerText.trim(), sender, body, attachments: [...attachments], attachmentFiles, msgId };
    },
    outlook() {
      const pane = document.querySelector('[aria-label="Reading Pane"]') || document.getElementById("ReadingPaneContainerId")
        || document.querySelector('[role="main"]');
      if (!pane) return null;
      const body = lastVisible(pane, '[aria-label="Message body"], [aria-label*="Message body"]');
      if (!body) return null;
      const subjectEl = pane.querySelector('[role="heading"][aria-level="2"]') || pane.querySelector('[role="heading"]')
        || pane.querySelector('[id*="subject" i]');
      const sender = senderFrom(pane.querySelector('[aria-label^="From"] [title*="@"], span[title*="@"], [data-testid*="sender" i]'));
      const attachments = [...pane.querySelectorAll('[role="attachment"] [title], [aria-label*="attachment" i] [title]')]
        .map((e) => e.getAttribute("title")).filter((t) => t && /\.\w{2,5}$/.test(t));
      return { subject: subjectEl ? subjectEl.innerText.trim() : document.title, sender, body, attachments: [...new Set(attachments)] };
    },
    yahoo() {
      const body = lastVisible(document, '[data-test-id="message-view-body-content"], [data-test-id="message-view-body"]');
      if (!body) return null;
      const subjectEl = document.querySelector('[data-test-id="message-group-subject-text"], [data-test-id="message-subject"]');
      const sender = senderFrom(document.querySelector('[data-test-id="message-from"] [title*="@"], [data-test-id="email-pill"][title*="@"]'));
      const attachments = [...document.querySelectorAll('[data-test-id="attachment-name"], [data-test-id*="attachment"] [title]')]
        .map((e) => (e.getAttribute("title") || e.innerText || "").trim()).filter(Boolean);
      return { subject: subjectEl ? subjectEl.innerText.trim() : document.title, sender, body, attachments: [...new Set(attachments)] };
    },
  };

  function readEmail() {
    const found = readers[SITE]();
    if (!found) return null;
    const body = (found.body.innerText || "").trim();
    if (!body && !found.subject) return null;
    const email = { from_name: found.sender.name, from_address: found.sender.address, subject: found.subject, body,
      links: linksIn(found.body), attachments: found.attachments,
      attachmentFiles: found.attachmentFiles || found.attachments.map((name) => ({ name, url: "" })), msgId: found.msgId || "" };
    email.key = [location.pathname, location.hash, email.subject, email.from_address, body.length].join("|");
    return email;
  }

  // =====================================================================
  // Inbox list badges (quick scan)
  // =====================================================================
  const listReaders = {
    gmail: () => [...document.querySelectorAll("tr.zA")].filter(visible).map((row) => {
      const s = row.querySelector("span.yP[email], span.zF[email], span[email]");
      const sender = senderFrom(s);
      const subject = (row.querySelector("span.bog") || {}).innerText || "";
      const snippet = ((row.querySelector("span.y2") || {}).innerText || "").replace(/^\s*-\s*/, "");
      const anchor = row.querySelector(".y6") || (row.querySelector("span.bog") || {}).parentElement;
      const idEl = row.querySelector("[data-legacy-last-message-id], [data-legacy-thread-id], [data-thread-id]");
      const msgId = hexId(idEl, ["data-legacy-last-message-id", "data-legacy-thread-id", "data-thread-id"]);
      return { row, anchor, inline: true, sender, subject, snippet, msgId };
    }),
    outlook: () => [...document.querySelectorAll('[role="listbox"] [role="option"], div[data-convid]')].filter(visible).map((row) => {
      const sender = senderFrom(row.querySelector('span[title*="@"]'));
      const text = row.getAttribute("aria-label") || row.innerText || "";
      return { row, anchor: row, inline: false, sender, subject: text, snippet: "" };
    }),
    yahoo: () => [...document.querySelectorAll('[data-test-id="message-list-item"]')].filter(visible).map((row) => {
      const sender = senderFrom(row.querySelector('[data-test-id="senders"] [title], [data-test-id="senders"]'));
      const subject = (row.querySelector('[data-test-id="message-subject"]') || {}).innerText || "";
      const snippet = (row.querySelector('[data-test-id="snippet"]') || {}).innerText || "";
      return { row, anchor: row, inline: false, sender, subject, snippet };
    }),
  };

  const BADGE_CSS = "all:initial;display:inline-flex;align-items:center;gap:4px;font:600 11px/1 'Segoe UI',system-ui,sans-serif;"
    + "padding:3px 7px;border-radius:999px;margin-right:6px;vertical-align:1px;cursor:help;white-space:nowrap;";
  let listBusy = false;

  const rowResults = new Map();          // message id or row key -> { badge, result }
  const MAX_FULL_PER_PASS = 20;

  async function scanList() {
    if (listBusy) return;
    if (!settings.inboxBadges) {
      document.querySelectorAll("[data-phishguard-badge]").forEach((b) => b.remove());
      document.querySelectorAll("[data-phishguard-key]").forEach((r) => r.removeAttribute("data-phishguard-key"));
      return void send({ type: "inboxCount", risky: 0 });
    }
    const rows = listReaders[SITE]();
    const full = [], preview = [];
    if (SITE === "gmail") { diag.rows = rows.length; diag.ids = rows.filter((r) => HEX_ID.test(r.msgId || "")).length; diag.ik = !!findIk(); saveDiag(); }
    rows.forEach((r, i) => {
      if (!r.subject && !r.snippet) return;
      const key = [r.msgId, r.sender.address, r.subject, r.snippet].join("|").slice(0, 600);
      if (r.row.getAttribute("data-phishguard-key") === key &&
          (r.row.querySelector("[data-phishguard-badge]") || r.row.getAttribute("data-phishguard-label") === "hidden")) return;
      r.key = key;
      r.id = i;
      const known = rowResults.get(r.msgId || key);
      if (known) return badge(r, known);
      if (SITE === "gmail" && HEX_ID.test(r.msgId || "") && (rawWorks || rawFailures < 3)) full.push(r);
      else preview.push(r);
    });
    listBusy = true;
    try {
      // full scans, two at a time, of the emails on screen
      const queue = full.slice(0, MAX_FULL_PER_PASS);
      const worker = async () => {
        while (queue.length) {
          const r = queue.shift();
          const raw = await fetchRaw(r.msgId);
          const res = raw ? await send({ type: "inboxRaw", raw, att: attBase(r.msgId) }) : null;
          if (res && res.badge) { rowResults.set(r.msgId, res); badge(r, res); }
          else preview.push(r);
        }
      };
      await Promise.all([worker(), worker()]);
      if (preview.length) {
        const res = await send({ type: "quickScan", items: preview.slice(0, 100).map((r) => ({
          id: r.id, from_name: r.sender.name, from_address: r.sender.address, subject: r.subject, snippet: r.snippet })) });
        for (const out of res.results || []) {
          const r = preview.find((x) => x.id === out.id);
          if (r) { rowResults.set(r.key, out); badge(r, out); }
        }
      }
    } finally {
      listBusy = false;
    }
    const risky = document.querySelectorAll('[data-phishguard-badge="Phishing"], [data-phishguard-badge="Suspicious"]').length;
    send({ type: "inboxCount", risky });
  }

  function badge(r, out) {
    const bd = out.badge;
    r.row.querySelectorAll("[data-phishguard-badge]").forEach((b) => b.remove());
    r.row.setAttribute("data-phishguard-key", r.key);
    r.row.setAttribute("data-phishguard-label", bd.label === "Safe" && !settings.showSafeBadges ? "hidden" : bd.label);
    if (bd.label === "Safe" && !settings.showSafeBadges) return;
    const b = document.createElement("span");
    b.setAttribute("data-phishguard-badge", bd.label);
    b.setAttribute("role", "button");
    b.setAttribute("tabindex", "0");
    const colors = { Phishing: ["#fdeceb", "#c8322b"], Suspicious: ["#fff4db", "#b06a00"], Safe: ["#e6f4ec", "#18794e"] }[bd.label];
    b.style.cssText = BADGE_CSS + `background:${colors[0]};color:${colors[1]};cursor:pointer;`;
    if (!r.inline) b.style.cssText += "position:absolute;right:10px;top:6px;z-index:2;";
    b.textContent = `${ICONS[bd.label]} ${bd.label}`;
    b.title = `PhishGuard: ${Math.round(bd.score * 100)}% risk${bd.reason ? " \u00B7 " + bd.reason : ""}\nClick to see why.`;
    const open = (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.type !== "click" && e.key !== "Enter" && e.key !== " ") return;
      const note = bd.source === "preview" ? "Based on the sender, subject and preview only. Open the email for a full check."
        : bd.aiOnly ? "The AI finds the wording phishing-like, but there is no hard evidence (fake link, failed authentication, dangerous file), so the inbox shows Suspicious. Open the email for the full check."
        : "Full check of this email from the inbox: headers, text, links and attachments.";
      render({ ...out.result, _note: note });
      panel.hidden = false;
    };
    for (const t of ["mousedown", "mouseup"]) b.addEventListener(t, (e) => e.stopPropagation(), true);
    b.addEventListener("click", open, true);
    b.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") open(e); });
    if (r.inline) r.anchor.prepend(b);
    else {
      if (getComputedStyle(r.row).position === "static") r.row.style.position = "relative";
      r.row.append(b);
    }
  }

  // =====================================================================
  // Panel for the open email (shadow DOM: Gmail's CSS can't leak in, email HTML can't leak out)
  // =====================================================================
  const host = document.createElement("div");
  host.id = "phishguard-host";
  host.style.cssText = "position:fixed;right:20px;bottom:20px;z-index:2147483646;";
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `
  <style>
    :host { all: initial; }
    * { box-sizing: border-box; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; }
    .btn { display:flex; align-items:center; gap:8px; padding:10px 16px; border:0; border-radius:999px; background:#0b1a3a;
      color:#fff; font-size:14px; font-weight:600; cursor:pointer; box-shadow:0 6px 20px rgba(11,26,58,.35); margin-left:auto; }
    .btn:hover { background:#14284f; }
    button:focus-visible, summary:focus-visible { outline:3px solid #8fb0ff; outline-offset:2px; }
    .dot { width:10px; height:10px; border-radius:50%; background:#8fb0ff; flex:none; }
    .panel { width:380px; max-height:74vh; overflow:auto; background:#fff; color:#14213d; border-radius:14px;
      box-shadow:0 12px 40px rgba(11,31,75,.3); margin-bottom:12px; border:1px solid #dfe6f5; }
    .head { background:#0b1a3a; color:#fff; padding:12px 14px; display:flex; align-items:center; gap:10px; position:sticky; top:0; z-index:1; }
    .head b { font-size:15px; flex:1; }
    .mk { width:26px; height:26px; border-radius:7px; background:#2453d6; display:grid; place-items:center; flex:none; }
    .x { background:transparent; border:0; color:#fff; font-size:22px; cursor:pointer; line-height:1; padding:0 4px; }
    .verdict { padding:16px 16px 14px; border-bottom:1px solid #eef1f6; }
    .vtop { display:flex; gap:14px; align-items:flex-start; }
    .score { font-size:40px; font-weight:800; line-height:.95; color:#101828; letter-spacing:-0.04em; white-space:nowrap; font-variant-numeric:tabular-nums; }
    .score small { font-size:12px; font-weight:600; color:#667085; letter-spacing:0; margin-left:2px; }
    .badge { display:inline-flex; align-items:center; gap:5px; padding:2px 9px; border-radius:999px; font-size:11.5px; font-weight:700; }
    .badge::before { content:""; width:6px; height:6px; border-radius:50%; background:currentColor; }
    .b-Phishing { background:#fdeceb; color:#c8322b; } .b-Suspicious { background:#fff4db; color:#b06a00; } .b-Safe { background:#e6f4ec; color:#18794e; }
    .sub { font-size:12px; color:#667085; margin-top:2px; }
    .trusted { margin-top:12px; background:#e6f4ec; color:#18794e; border-radius:9px; padding:8px 10px; font-size:12px; line-height:1.45; }
    .note { margin-top:10px; background:#eef3ff; color:#1b40ad; border-radius:9px; padding:8px 10px; font-size:12px; line-height:1.45; }
    .pills { display:flex; flex-wrap:wrap; gap:6px; }
    .pill { font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px; }
    .pill.pass { background:#e6f4ec; color:#18794e; } .pill.fail { background:#fdeceb; color:#c8322b; } .pill.none { background:#eef1f6; color:#667085; }
    .vtitle { font-size:15px; font-weight:700; color:#101828; margin:4px 0 2px; }
    .meter { position:relative; margin-top:14px; }
    .track { display:grid; grid-template-columns:35fr 25fr 40fr; gap:3px; height:8px; }
    .track span { border-radius:3px; opacity:.32; }
    .z1 { background:#18794e; } .z2 { background:#e0a100; } .z3 { background:#c8322b; }
    .meter[data-zone="Safe"] .z1, .meter[data-zone="Suspicious"] .z2, .meter[data-zone="Phishing"] .z3 { opacity:1; }
    .mark { position:absolute; top:-4px; width:4px; height:16px; background:#101828; border-radius:2px; transform:translateX(-50%); box-shadow:0 0 0 2px #fff; }
    .scale { display:grid; grid-template-columns:35fr 25fr 40fr; font-size:10.5px; color:#667085; margin-top:5px; }
    .scale span:nth-child(2) { text-align:center; } .scale span:nth-child(3) { text-align:right; }
    section { padding:12px 14px; border-bottom:1px solid #eef2fa; }
    h4 { margin:0 0 8px; font-size:13px; color:#101828; }
    ul, ol { margin:0; padding-left:18px; font-size:13px; line-height:1.45; }
    li { margin-bottom:6px; }
    .sev { display:inline-block; font-size:10px; font-weight:700; padding:1px 6px; border-radius:6px; margin-right:6px; color:#fff; vertical-align:1px; }
    .critical { background:#c8322b; } .high { background:#fdeceb; color:#c8322b; } .medium { background:#fff4db; color:#b06a00; } .low { background:#eef1f6; color:#667085; }
    .todo { border-radius:10px; padding:10px 12px; border:1px solid; }
    .t-Phishing { background:#fdeceb; border-color:#f5c2bf; } .t-Suspicious { background:#fff4db; border-color:#f6dc9e; } .t-Safe { background:#e6f4ec; border-color:#b4dfc7; }
    .chips { display:flex; flex-wrap:wrap; gap:6px; }
    .chip { background:#f1f4fa; border-radius:6px; padding:2px 8px; font-size:12px; color:#33415c; }
    .happened details { border-top:1px solid #eef2fa; padding:6px 0; }
    .happened details:first-of-type { border-top:0; }
    .happened summary { cursor:pointer; font-size:13px; font-weight:600; color:#101828; padding:2px 0; }
    .happened ol { margin:6px 0 4px; padding-left:20px; font-size:12.5px; }
    .file { padding:8px 0; border-top:1px dashed #e6ebf5; }
    .file:first-of-type { border-top:0; }
    .frow { display:flex; justify-content:space-between; gap:8px; align-items:center; font-size:12.5px; color:#101828; word-break:break-all; }
    .upload { margin-top:6px; }
    .warn { background:#fff4db; color:#b06a00; border-radius:8px; padding:6px 8px; font-size:11.5px; margin:6px 0; }
    .consent { display:flex; gap:6px; align-items:center; font-size:12px; margin:4px 0 6px; cursor:pointer; }
    .link { display:flex; gap:8px; align-items:center; font-size:12px; padding:6px 0; border-top:1px dashed #e6ebf5; }
    .link:first-of-type { border-top:0; }
    .link code { flex:1; word-break:break-all; color:#33415c; font-family:Consolas, monospace; font-size:11px; }
    .small { border:1px solid #2453d6; color:#2453d6; background:#fff; border-radius:8px; font-size:11px; padding:4px 8px; cursor:pointer; flex:none; font-weight:600; }
    .small:hover { background:#2453d6; color:#fff; }
    .small:disabled { opacity:.5; cursor:not-allowed; background:#fff; color:#2453d6; }
    .res { font-size:11px; font-weight:700; flex:none; }
    .msg { padding:18px 14px; font-size:13px; line-height:1.5; }
    .err { color:#b42318; }
    .foot { padding:10px 14px; display:flex; justify-content:space-between; align-items:center; font-size:11px; color:#5a6785; }
    .spin { width:18px; height:18px; border:3px solid #dfe6f5; border-top-color:#2453d6; border-radius:50%; animation:s .8s linear infinite;
      display:inline-block; vertical-align:middle; margin-right:8px; }
    @keyframes s { to { transform:rotate(360deg); } }
    @media (prefers-reduced-motion: reduce) { .spin { animation:none; } }
    [hidden] { display:none !important; }
  </style>
  <div class="panel" role="dialog" aria-label="PhishGuard result" hidden></div>
  <button class="btn" hidden><span class="dot"></span><span class="txt">Scan with PhishGuard</span></button>`;
  const panel = root.querySelector(".panel");
  const btn = root.querySelector(".btn");
  const btnTxt = root.querySelector(".txt");
  const btnDot = root.querySelector(".dot");

  const el = (tag, props = {}, kids = []) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k === "style") n.style.cssText = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v);
    }
    for (const kid of [].concat(kids)) if (kid !== null && kid !== undefined && kid !== "") n.append(kid);
    return n;
  };

  const shield = () => {
    const m = el("span", { class: "mk" });
    m.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.4" stroke-linejoin="round"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path d="m8.5 12 2.5 2.5 4.5-5" stroke-linecap="round"/></svg>';
    return m;
  };
  const header = () => el("div", { class: "head" }, [
    shield(), el("b", { text: "PhishGuard" }),
    el("button", { class: "x", "aria-label": "Close", text: "\u00D7", onclick: () => (panel.hidden = true) }),
  ]);

  function showMessage(node) {
    panel.replaceChildren(header(), el("div", { class: "msg" }, node));
    panel.hidden = false;
  }

  function setButton(result) {
    if (result && result.label) {
      btnTxt.textContent = `${result.label} \u00B7 ${Math.round(result.score * 100)}% risk`;
      btnDot.style.background = COLORS[result.label];
    } else {
      btnTxt.textContent = "Scan with PhishGuard";
      btnDot.style.background = "#8fb0ff";
    }
  }

  function meter(score, zone) {
    const mark = el("span", { class: "mark", style: `left:${Math.min(Math.max(score * 100, 1), 99)}%` });
    return el("div", {}, [
      el("div", { class: "meter", "data-zone": zone }, [el("div", { class: "track" }, [el("span", { class: "z1" }), el("span", { class: "z2" }), el("span", { class: "z3" })]), mark]),
      el("div", { class: "scale" }, [el("span", { text: "Safe" }), el("span", { text: "Suspicious" }), el("span", { text: "Phishing" })]),
    ]);
  }

  function render(r) {
    const pct = Math.round(r.score * 100);
    const parts = [header(), el("div", { class: "verdict" }, [
      el("div", { class: "vtop" }, [
        el("div", { class: "score" }, [String(pct), el("small", { text: "% risk" })]),
        el("div", {}, [
          el("span", { class: `badge b-${r.label}`, text: r.label }),
          el("div", { class: "vtitle", text: TITLES[r.label] }),
          el("div", { class: "sub", text: (r.trust ? "Sender verified" : r.ai ? `AI score ${Math.round(r.ml_probability * 100)}%` : "Rules only (no AI model installed)")
            + ` \u00B7 ${r.flags.length} red flag(s)` }),
        ]),
      ]),
      meter(r.score, r.label),
      r.trust ? el("div", { class: "trusted" }, [el("b", { text: `\u2713 Verified sender: ${r.trust.provider}. ` }), r.trust.note ||
        `This email really comes from ${r.trust.domain}, and its links go to real, known websites.`]) : null,
      r.subject ? el("div", { class: "sub", style: "margin-top:10px", text: r.subject.slice(0, 90) }) : null,
      r._note ? el("div", { class: "note", text: r._note })
        : r.aiOnly ? el("div", { class: "note", text: "The AI finds the wording phishing-like, but there's no hard evidence such as a fake link, failed authentication or a dangerous file. Treat it with care." }) : null,
    ])];
    if (r.headers) parts.push(el("section", {}, [el("h4", { text: "Who really sent it" }),
      el("div", { class: "sub", style: "margin-bottom:6px;word-break:break-all", text: r.from || "(unknown sender)" }),
      el("div", { class: "pills" }, ["spf", "dkim", "dmarc"].map((k) => {
        const v = r.headers[k];
        const cls = v === "pass" ? "pass" : ["fail", "softfail", "permerror"].includes(v) ? "fail" : "none";
        return el("span", { class: `pill ${cls}`, text: `${k.toUpperCase()}: ${v}` });
      })),
      r.headers.reply_to ? el("div", { class: "sub", style: "margin-top:6px", text: "Replies go to " + r.headers.reply_to }) : null]));
    parts.push(el("section", {}, [el("h4", { text: "What to do" }),
      el("div", { class: `todo t-${r.label}` }, el("ul", {}, r.actions.map((a) => el("li", { text: a }))))]));
    if (r.if_happened.length) {
      parts.push(el("section", { class: "happened" }, [
        el("h4", { text: "Already clicked or opened it? Here's what to do" }),
        ...r.if_happened.map((sc, i) => {
          const d = el("details", {}, [el("summary", { text: sc.title }), el("ol", {}, sc.steps.map((t) => el("li", { text: t })))]);
          if (i === 0) d.open = true;
          return d;
        }),
      ]));
    }
    parts.push(r.flags.length
      ? el("section", {}, [el("h4", { text: "Why" }), el("ul", {}, r.flags.slice(0, 10).map((f) =>
          el("li", {}, [el("span", { class: `sev ${f.severity}`, text: f.severity }), el("b", { text: f.name + ": " }), f.detail])))])
      : el("section", {}, el("div", { class: "sub", text: "No red flags found in this email." })));
    if (r.top_terms.length && r.label !== "Safe")
      parts.push(el("section", {}, [el("h4", { text: "Words the AI found suspicious" }),
        el("div", { class: "chips" }, r.top_terms.map((t) => el("span", { class: "chip", text: t })))]));
    if (r.attachments.length) parts.push(attachmentSection(r));
    if (r.links.length)
      parts.push(el("section", {}, [el("h4", { text: `Links in this email (${r.links.length})` }), ...r.links.map(linkRow)]));
    parts.push(el("div", { class: "foot" }, [
      el("span", { text: "Checked inside your browser" }),
      el("button", { class: "small", text: "Scan again", onclick: () => scan(true) }),
    ]));
    panel.replaceChildren(...parts);
  }

  function attachmentSection(r) {
    const head = el("h4", { text: `Attachments (${r.attachments.length})` });
    if (r.attachmentCheck === "off")
      return el("section", {}, [head, el("div", { class: "chips" }, r.attachments.map((t) => el("span", { class: "chip", text: t }))),
        el("div", { class: "sub", style: "margin-top:8px", text: "Only the names were checked. Turn on \u201cCheck attachments\u201d in PhishGuard's settings to scan the files and ask the sandbox." })]);
    if (!r.files)
      return el("section", {}, [head, el("div", { class: "sub" }, [el("span", { class: "spin" }), "Checking the attachments\u2026"])]);
    const hint = r.needsAttachPermission ? el("div", { class: "sub", style: "margin-top:8px", text:
      "Gmail left some of these files out of the original. Turn on \u201cCheck attachments\u201d in PhishGuard's settings so they can be read (pictures and QR codes too)." }) : null;
    return el("section", {}, [head, ...r.files.map(fileRow), hint]);
  }

  function fileRow(f) {
    const box = el("div", { class: "file" });
    const title = el("div", { class: "frow" }, [el("b", { text: f.filename }),
      f.error ? el("span", { class: "sub", text: "not checked" }) : el("span", { class: `badge b-${f.verdict === "Clean" ? "Safe" : f.verdict === "Malicious" ? "Phishing" : "Suspicious"}`, text: f.verdict })]);
    box.append(title);
    if (f.error) { box.append(el("div", { class: "sub", text: f.error })); return box; }
    const sb = f.sandbox;
    if (!sb) box.append(el("div", { class: "sub", text: "Add a Hybrid Analysis key in settings to also check it in a cloud sandbox." }));
    else if (sb.status === "done")
      box.append(el("div", { class: "sub", text: `Sandbox: ${sb.verdict === "malicious" ? "behaved like malware" : sb.verdict === "suspicious" ? "suspicious behaviour" : "no harmful behaviour"}` +
        (sb.threat_score != null ? ` (threat score ${sb.threat_score}/100)` : "") }));
    else if (sb.status === "error") box.append(el("div", { class: "sub", text: "Sandbox: " + sb.error }));
    else box.append(uploadBox(f));
    return box;
  }

  function uploadBox(f) {
    const wrap = el("div", { class: "upload" });
    const tick = el("input", { type: "checkbox" });
    const go = el("button", { class: "small", text: "Run in cloud sandbox" });
    go.disabled = true;
    tick.addEventListener("change", () => (go.disabled = !tick.checked));
    go.addEventListener("click", async () => {
      wrap.replaceChildren(el("div", { class: "sub" }, [el("span", { class: "spin" }), "Uploading\u2026"]));
      const job = await send({ type: "sandboxSubmit", sha256: f.sha256, consent: true });
      if (job.error) return wrap.replaceChildren(el("div", { class: "sub err", text: job.error }));
      const started = Date.now();
      const email = current;
      const poll = async () => {
        const r = await send({ type: "sandboxReport", job_id: job.job_id, sha256: f.sha256, name: f.filename });
        if (r.status === "running") {
          wrap.replaceChildren(el("div", { class: "sub" }, [el("span", { class: "spin" }), `Running in the sandbox\u2026 ${Math.floor((Date.now() - started) / 60000)} min so far`]));
          if (Date.now() - started < 20 * 60000) setTimeout(poll, 20000);
          return;
        }
        if (r.status !== "done") return wrap.replaceChildren(el("div", { class: "sub err", text: r.error || "The sandbox couldn't finish." }));
        if (email && current === email) checkAttachments(email);       // re-judge the email with the sandbox result
      };
      poll();
    });
    wrap.append(el("div", { class: "sub", text: "No sandbox has seen this file. It can be run in Hybrid Analysis, which watches what it does." }),
      el("div", { class: "warn", text: "The file is uploaded and may become visible to security researchers. Don't upload private documents." }),
      el("label", { class: "consent" }, [tick, "I understand. Upload this file."]), go);
    return wrap;
  }

  function linkRow(url) {
    const res = el("span", { class: "res" });
    const b = el("button", { class: "small", text: "Check link" });
    b.addEventListener("click", async () => {
      b.disabled = true;
      b.textContent = "Checking\u2026";
      const r = await send({ type: "checkUrl", url });
      b.remove();
      if (r.error) {
        res.textContent = "Couldn't check";
        res.title = r.error;
        res.style.color = "#6b7a99";
        return;
      }
      res.textContent = `${ICONS[r.verdict] || ""} ${r.verdict}`;
      res.style.color = COLORS[r.verdict] || "#33415c";
      res.title = r.flags.map((f) => `${f.name}: ${f.detail}`).join("\n") || "No problems found";
    });
    return el("div", { class: "link" }, [el("code", { text: url }), b, res]);
  }

  async function scan(openPanel) {
    const email = readEmail();
    if (!email) {
      if (openPanel) showMessage(el("span", { text: "Open an email first, then press Scan." }));
      return;
    }
    current = email;
    if (openPanel) showMessage([el("span", { class: "spin" }), "Checking this email\u2026"]);
    btnTxt.textContent = "Scanning\u2026";
    const { key, msgId, ...payload } = email;
    // Gmail: check the full original (headers, SPF/DKIM/DMARC, attachments). Otherwise: what's on screen.
    const raw = await fetchRaw(msgId);
    const result = raw ? await send({ type: "analyzeRawEmail", raw, att: attBase(msgId) }) : await send({ type: "analyzeEmail", email: payload });
    if (current !== email) return; // the user opened another email meanwhile
    if (result.error) {
      setButton(null);
      lastResult = null;
      if (openPanel) showMessage(el("span", { class: "err", text: result.error }));
      return;
    }
    lastResult = result;
    setButton(result);
    if (openPanel || !panel.hidden || result.label === "Phishing") {
      render(result);
      panel.hidden = false;                // a phishing email opens the panel by itself
    }
    if (result.attachmentCheck === "pending" && email.attachmentFiles.length) checkAttachments(email);
  }

  // Second pass: read the attachments, run the file checks and the sandbox, and fold them into the verdict.
  async function checkAttachments(email) {
    const { key, msgId, ...payload } = email;
    const result = await send({ type: "analyzeEmail", email: payload, withAttachments: true });
    if (current !== email || result.error) return;
    const wasOpen = !panel.hidden;
    lastResult = result;
    setButton(result);
    if (wasOpen || result.label === "Phishing") {
      render(result);
      panel.hidden = false;
    }
  }

  btn.addEventListener("click", () => {
    if (!panel.hidden) return void (panel.hidden = true);
    if (lastResult && current && current.key === currentKey) {
      render(lastResult);
      panel.hidden = false;
    } else scan(true);
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !panel.hidden) panel.hidden = true; });

  // =====================================================================
  // Watching the page
  // =====================================================================
  function tick() {
    const email = readEmail();
    const key = email ? email.key : "";
    btn.hidden = !email;
    if (!email) panel.hidden = true;
    if (key !== currentKey) {
      currentKey = key;
      lastResult = null;
      current = email;
      setButton(null);
      panel.hidden = true;
      if (email && settings.autoScan) scan(false);
    }
    scanList();
  }

  let timer = null;
  const schedule = () => {
    clearTimeout(timer);
    timer = setTimeout(tick, 400);
  };

  function start() {
    if (!document.body) return void setTimeout(start, 300);
    document.body.appendChild(host);
    new MutationObserver((muts) => {
      if (muts.every((m) => [...m.addedNodes].every((n) => n.nodeType === 1 && n.hasAttribute && n.hasAttribute("data-phishguard-badge")))) return;
      schedule();
    }).observe(document.body, { childList: true, subtree: true });
    window.addEventListener("hashchange", schedule);
    setInterval(tick, 3000);
    tick();
  }

  chrome.storage.local.get({ autoScan: true, inboxBadges: true, showSafeBadges: false }, (s) => {
    settings = s;
    start();
  });
  chrome.storage.onChanged.addListener((changes) => {
    for (const k of ["autoScan", "inboxBadges", "showSafeBadges"]) if (changes[k]) settings[k] = changes[k].newValue;
    if (changes.inboxBadges || changes.showSafeBadges) {
      document.querySelectorAll("[data-phishguard-key]").forEach((r) => r.removeAttribute("data-phishguard-key"));
      document.querySelectorAll("[data-phishguard-badge]").forEach((b) => b.remove());
    }
    if (changes.autoScan && settings.autoScan && current && !lastResult) scan(false);
    schedule();
  });
})();
