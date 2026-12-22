/*
 * PhishGuard extension - background service worker.
 * Runs the whole engine locally: AI model + rules. No server, no Python.
 * Network use (optional, see PRIVACY.md): domain names to rdap.org for domain age,
 * and links to VirusTotal / Google Safe Browsing only if the user adds their own API key.
 */
importScripts(
  "engine/text.js", "engine/rules.js", "engine/guidance.js", "engine/website.js",
  "engine/trust.js", "engine/sandbox.js", "engine/files.js", "engine/mime.js", "engine/model.js", "engine/analyzer.js",
  "lib/jsQR.js"
);
const PG = self.PGEngine;

const DEFAULTS = {
  autoScan: true,        // full scan of every email the user opens
  inboxBadges: true,     // risk badge on each email in the inbox list
  showSafeBadges: false, // also mark safe emails in the list
  domainAge: true,       // look up how old link domains are (rdap.org)
  vtKey: "",             // optional VirusTotal API key
  gsbKey: "",            // optional Google Safe Browsing API key
  haKey: "",             // optional Hybrid Analysis (cloud sandbox) API key
  checkAttachments: false, // read Gmail attachments and scan them (needs permission)
};
const MAX_FILE = 25 * 1024 * 1024;
const ATTACH_ORIGINS = ["https://mail.google.com/*", "https://*.googleusercontent.com/*"];

// ---------- settings ----------
async function getSettings() {
  return { ...DEFAULTS, ...(await chrome.storage.local.get(Object.keys(DEFAULTS))) };
}
const lookupSettings = (s) => ({ domainAge: s.domainAge, keys: { virustotal: s.vtKey.trim(), safeBrowsing: s.gsbKey.trim() } });

// ---------- model ----------
let modelPromise = null;
function loadModel() {
  if (!modelPromise) {
    modelPromise = fetch(chrome.runtime.getURL("model/model.json"))
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => (data ? new PG.NaiveBayes(data) : null))
      .catch(() => null);
  }
  return modelPromise;
}

// ---------- files: scan, sandbox, Gmail attachments ----------
const fileCache = new Map();          // sha256 -> {name, bytes}, so an upload can be confirmed later
function cacheFile(sha, name, bytes) {
  if (fileCache.size >= 6) fileCache.delete(fileCache.keys().next().value);
  fileCache.set(sha, { name, bytes });
}
async function sandboxCache(sha, value) {
  const key = "sb:" + sha;
  if (value !== undefined) return chrome.storage.session.set({ [key]: value });
  return (await chrome.storage.session.get(key))[key];
}
const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

async function scanBytes(name, bytes, s) {
  const rep = await PG.files.scanFile(name, bytes);
  cacheFile(rep.sha256, name, bytes);
  if (s.haKey.trim()) {
    let sb = await sandboxCache(rep.sha256);
    if (!sb || sb.status !== "done") {
      try { sb = (await PG.sandbox.lookup(s.haKey.trim(), rep.sha256)) || { status: "unknown" }; }
      catch (e) { sb = { status: "error", error: e.message }; }
      if (sb.status === "done") await sandboxCache(rep.sha256, sb);
    }
    PG.files.withSandbox(rep, sb);
  }
  return rep;
}

async function fetchAttachment(url) {
  if (!/^https:\/\/mail\.google\.com\//.test(url)) throw new Error("Only Gmail attachments can be read automatically.");
  if (!(await chrome.permissions.contains({ origins: ATTACH_ORIGINS })))
    throw new Error("Turn on \u201cCheck attachments\u201d in PhishGuard's settings first.");
  const res = await fetch(url, { credentials: "include" });
  if (!res.ok) throw new Error(`Gmail returned HTTP ${res.status}`);
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.length > MAX_FILE) throw new Error("Larger than 25 MB, not checked.");
  return buf;
}

async function scanAttachments(list, s) {
  const reports = [];
  for (const a of (list || []).slice(0, 5)) {
    if (!a.url) { reports.push({ filename: a.name, error: "Can't be read automatically here. Download it and use Scan file." }); continue; }
    try { reports.push(await scanBytes(a.name, await fetchAttachment(a.url), s)); }
    catch (e) { reports.push({ filename: a.name, error: e.message }); }
  }
  return reports;
}

// How old a sender's domain is (RDAP, only the domain name is sent). Remembered for 30 days,
// so each company is looked up once, not once per email.
const AGE_TTL = 30 * 86400000;
async function senderAge(domain) {
  const key = "age:" + domain;
  const hit = (await chrome.storage.local.get(key))[key];
  if (hit && Date.now() - hit.t < AGE_TTL) return hit.age;
  const age = await PG.website.domainAgeDays(domain);
  if (age !== null) await chrome.storage.local.set({ [key]: { age, t: Date.now() } });
  return age;
}

// Reads a QR code from a picture in an email (jsQR, runs locally). Returns the text inside, or null.
const MAX_QR_BYTES = 3 * 1024 * 1024;
async function readQr(bytes, type, info = {}) {
  const diag = { t: Date.now(), type, size: bytes ? bytes.length : 0, jsqr: !!self.jsQR, canvas: !!self.OffscreenCanvas, ...info };
  try {
    const out = await decodeQr(bytes, type, diag);
    diag.result = out ? "found: " + String(out).slice(0, 60) : "no QR code found";
    return out;
  } catch (e) {
    diag.result = "error: " + (e && e.message || e);
    throw e;
  } finally {
    chrome.storage.local.set({ qrDiag: diag });
  }
}

async function decodeQr(bytes, type, diag) {
  if (!self.jsQR || !self.OffscreenCanvas || !bytes || bytes.length > MAX_QR_BYTES) return null;
  const bmp = await createImageBitmap(new Blob([bytes], { type: type || "image/png" }));
  const scale = Math.min(1, 1200 / Math.max(bmp.width, bmp.height));
  const w = Math.max(1, Math.round(bmp.width * scale)), h = Math.max(1, Math.round(bmp.height * scale));
  const canvas = new OffscreenCanvas(w, h);
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, w, h);    // transparent PNGs: QR on white
  ctx.drawImage(bmp, 0, 0, w, h);
  bmp.close();
  diag.pixels = `${w}x${h}`;
  const code = self.jsQR(ctx.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: "attemptBoth" });
  return code && code.data ? code.data : null;
}

// Gmail sometimes leaves a file's content out of "Show original". Fetch that attachment directly
// (needs the "Check attachments" permission). att = the email's attachment address from the content script.
function partFiller(att) {
  if (!att || !/^https:\/\/mail\.google\.com\/mail\/u\/\d+\/\?/.test(att)) return null;
  return async (ordinal, index, type) => {
    if (!(await chrome.permissions.contains({ origins: ATTACH_ORIGINS }))) { needAttachPermission = true; return null; }
    const tries = [...new Set([ordinal, index].filter((n) => n >= 0).map((n) => n + 1))];
    for (const k of tries) {
      try {
        const bytes = await fetchAttachment(`${att}&attid=0.${k}`);
        if (!bytes.length || looksLikeHtml(bytes)) continue;
        if (type.startsWith("image/") && !isImage(bytes)) continue;
        return bytes;
      } catch (e) { /* try the next form */ }
    }
    return null;
  };
}
let needAttachPermission = false;
function attachHint(r) {
  if (needAttachPermission) { r.needsAttachPermission = true; chrome.storage.local.set({ attachHint: Date.now() }); }
  needAttachPermission = false;
  return r;
}
const looksLikeHtml = (b) => /^\s*<(!doctype|html)/i.test(new TextDecoder().decode(b.slice(0, 64)));
const isImage = (b) => (b[0] === 0x89 && b[1] === 0x50) || (b[0] === 0xff && b[1] === 0xd8) || (b[0] === 0x47 && b[1] === 0x49) ||
  (b[0] === 0x52 && b[1] === 0x49 && b[8] === 0x57) || (b[0] === 0x42 && b[1] === 0x4d);

// Full check of an original email: headers, text, links (with domain age), attachments (with the sandbox).
async function analyzeRawFull(model, raw, s, att) {
  return PG.analyzer.analyzeRaw(model, raw, {
    fillPart: partFiller(att),
    settings: lookupSettings(s),
    senderAge,
    readQr,
    sandbox: async (rep, bytes) => {
      cacheFile(rep.sha256, rep.filename, bytes);          // kept briefly, in memory, in case you agree to an upload
      if (!s.haKey.trim()) return;
      let sb = await sandboxCache(rep.sha256);
      if (!sb || sb.status !== "done") {
        try { sb = (await PG.sandbox.lookup(s.haKey.trim(), rep.sha256)) || { status: "unknown" }; }
        catch (e) { sb = { status: "error", error: e.message }; }
        if (sb.status === "done") await sandboxCache(rep.sha256, sb);
      }
      PG.files.withSandbox(rep, sb);
    },
  });
}

// ---------- quick scan cache (inbox list) ----------
const quickCache = new Map();
const QUICK_CACHE_MAX = 3000;
function remember(key, value) {
  if (quickCache.size >= QUICK_CACHE_MAX) quickCache.delete(quickCache.keys().next().value);
  quickCache.set(key, value);
}

/**
 * Inbox badge rule: the AI alone can raise "Suspicious", never "Phishing".
 * A Phishing badge needs hard evidence: a high or critical red flag (fake link, failed authentication,
 * spoofed sender, dangerous attachment...). Opening the email still shows the full verdict.
 */
function badgeOf(r, source) {
  let label = r.label, score = r.score, aiOnly = !!r.aiOnly;
  const hard = r.flags.some((f) => f.severity === "critical" || f.severity === "high");
  if (label === "Phishing" && !hard) { label = "Suspicious"; score = Math.min(score, 0.59); aiOnly = true; }
  const reason = r.trust ? `Verified sender: ${r.trust.provider}` : r.flags[0] ? r.flags[0].name
    : r.top_terms.length ? "The wording looks like phishing" : "";
  return { label, score, reason, aiOnly, source };
}

/** Same rule for the full panel: no hard evidence, no "Phishing" verdict. */
function evidenceRule(r) {
  if (!r || r.error || r.label !== "Phishing") return r;
  if (r.flags.some((f) => f.severity === "critical" || f.severity === "high")) return r;
  r.label = "Suspicious";
  r.score = Math.min(r.score, 0.59);
  r.aiOnly = true;
  r.actions = PG.guidance.actions(r.label, r.flags, (r.attachments || []).length > 0);
  return r;
}

async function quickScan(items) {
  const model = await loadModel();
  const out = [];
  for (const it of items.slice(0, 100)) {
    const key = [it.from_name, it.from_address, it.subject, it.snippet].join("\u0001");
    let r = quickCache.get(key);
    if (!r) {
      const v = await PG.analyzer.analyzeEmail(model, {
        from_name: it.from_name, from_address: it.from_address, subject: it.subject, body: it.snippet,
        links: [], attachments: it.attachments || [],
      }, { quick: true, mailboxSender: true });
      evidenceRule(v);
      r = { badge: badgeOf(v, "preview"), result: v };
      remember(key, r);
    }
    out.push({ id: it.id, ...r });
  }
  return out;
}

// ---------- messages ----------
const handlers = {
  async status() {
    const model = await loadModel();
    return { ai: !!model, model: model ? model.info : null, settings: await getSettings() };
  },
  async analyzeEmail({ email, withAttachments }) {
    const [model, s] = await Promise.all([loadModel(), getSettings()]);
    // The AI reads the words; the file checks and the sandbox judge the attachments. One verdict.
    const files = withAttachments && s.checkAttachments ? await scanAttachments(email.attachmentFiles, s) : null;
    const extraFlags = files ? files.flatMap((f) => f.flags || []) : [];
    const { attachmentFiles, ...plain } = email;
    const r = evidenceRule(await PG.analyzer.analyzeEmail(model, plain, { settings: lookupSettings(s), mailboxSender: true, extraFlags }));
    r.files = files;
    r.attachmentCheck = s.checkAttachments ? (files ? "done" : "pending") : "off";
    return r;
  },
  async scanFile({ name, b64 }) {
    const s = await getSettings();
    const bytes = b64ToBytes(b64);
    if (bytes.length > MAX_FILE) return { error: "This file is larger than 25 MB. Choose a smaller file." };
    return scanBytes(String(name || "file").slice(0, 255), bytes, s);
  },
  async rescanCached({ sha256 }) {
    const f = fileCache.get(sha256);
    if (!f) return { error: "Scan the file again to see the sandbox result." };
    return scanBytes(f.name, f.bytes, await getSettings());
  },
  async sandboxSubmit({ sha256, consent }) {
    if (consent !== true) return { error: "Tick the box to agree to upload the file first." };
    const s = await getSettings();
    const f = fileCache.get(sha256);
    if (!f) return { error: "Scan the file again, then upload it." };
    if (!s.haKey.trim()) return { error: "Add your Hybrid Analysis API key in PhishGuard's settings first." };
    try { return await PG.sandbox.submit(s.haKey.trim(), f.name, f.bytes); }
    catch (e) { return { error: e.message }; }
  },
  async sandboxReport({ job_id, sha256, name }) {
    const s = await getSettings();
    try {
      const r = await PG.sandbox.report(s.haKey.trim(), job_id);
      if (r.status === "done" && sha256) await sandboxCache(sha256, r);
      r.flags = PG.sandbox.flagsFor(r, name || "file").map((f) => ({ ...f, name: PG.files.NAMES[f.rule] }));
      return r;
    } catch (e) { return { status: "error", error: e.message }; }
  },
  async analyzeText({ text }) {
    const [model, s] = await Promise.all([loadModel(), getSettings()]);
    text = String(text || "").slice(0, 20000000);
    if (PG.mime.looksLikeRaw(text))                   // a full original email: check headers and attachments too
      return evidenceRule(await analyzeRawFull(model, text, s));
    return evidenceRule(await PG.analyzer.analyzeEmail(model, { text: text.slice(0, 500000) }, { settings: lookupSettings(s) }));
  },
  async analyzeRawEmail({ raw, att }) {
    const [model, s] = await Promise.all([loadModel(), getSettings()]);
    return attachHint(evidenceRule(await analyzeRawFull(model, String(raw || ""), s, att)));
  },
  async inboxRaw({ raw, att }) {
    const model = await loadModel();
    const r = evidenceRule(await PG.analyzer.analyzeRaw(model, String(raw || ""), { quick: true, senderAge, readQr, fillPart: partFiller(att) }));
    attachHint(r);
    return { badge: badgeOf(r, "full"), result: r };
  },
  async checkUrl({ url }) {
    return PG.website.check(String(url || "").slice(0, 4000), lookupSettings(await getSettings()));
  },
  async quickScan({ items }) {
    return { results: await quickScan(items || []) };
  },
  async inboxCount({ risky }, sender) {
    if (!sender.tab) return {};
    const text = risky > 0 ? String(Math.min(risky, 99)) : "";
    await chrome.action.setBadgeBackgroundColor({ tabId: sender.tab.id, color: "#d93636" });
    await chrome.action.setBadgeText({ tabId: sender.tab.id, text });
    await chrome.action.setTitle({ tabId: sender.tab.id,
      title: risky > 0 ? `PhishGuard: ${risky} risky email(s) on this page` : "PhishGuard" });
    return {};
  },
};

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  const handler = handlers[msg && msg.type];
  if (!handler) return false;
  handler(msg, sender).then(reply, (e) => reply({ error: "PhishGuard couldn't check this: " + (e && e.message || e) }));
  return true; // async reply
});

// ---------- right-click menu ----------
chrome.runtime.onInstalled.addListener((details) => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "pg-text", title: "Scan selected text with PhishGuard", contexts: ["selection"] });
    chrome.contextMenus.create({ id: "pg-link", title: "Check this link with PhishGuard", contexts: ["link"] });
    chrome.contextMenus.create({ id: "pg-page", title: "Check this website with PhishGuard", contexts: ["page"] });
  });
  if (details.reason === "install") chrome.tabs.create({ url: chrome.runtime.getURL("ui/welcome.html") });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  let job = null;
  if (info.menuItemId === "pg-text" && info.selectionText) job = { kind: "email", value: info.selectionText };
  else if (info.menuItemId === "pg-link" && info.linkUrl) job = { kind: "url", value: info.linkUrl };
  else if (info.menuItemId === "pg-page" && (info.pageUrl || (tab && tab.url))) job = { kind: "url", value: info.pageUrl || tab.url };
  if (!job) return;
  await chrome.storage.session.set({ pgJob: job });
  chrome.tabs.create({ url: chrome.runtime.getURL("ui/result.html") });
});

loadModel();
