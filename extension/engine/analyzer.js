/*
 * PhishGuard engine - the verdict.
 * Same formula as phishguard/model.py analyze_email:
 *   risk = 0.75 x AI probability + 0.25 x rule score
 *   any "critical" red flag lifts the risk to at least 0.9
 *   Phishing >= 0.6, Suspicious >= 0.35, otherwise Safe
 * Without a model file the extension runs on rules only (risk = rule score).
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});
  const R = PG.rules;

  const ML_WEIGHT = 0.75;
  const PHISHING_THRESHOLD = 0.6;
  const SUSPICIOUS_THRESHOLD = 0.35;
  const IMAGE_ONLY_WORDS = 15;
  // Hard evidence sets a minimum, so calm wording can't talk the AI out of it. Keep in sync with model.py.
  const STRONG_EVIDENCE = new Set(["lookalike_domain", "punycode_domain", "obfuscated_link", "ip_address_link", "display_name_spoof",
    "payment_diversion", "advance_fee", "crypto_scam", "callback_scam", "sensitive_data_request",
    "oauth_consent", "qr_code_link", "html_attachment", "double_extension", "rtlo_filename",
    "disguised_executable", "executable_attachment", "archive_contains_program", "macro", "macro_document",
    "hidden_characters"]);
  const STRONG_FLOOR = 0.65;   // other high flags (e.g. Reply-To on another domain) are not proof on their own
  function evidenceFloor(score, flags) {
    return flags.some((f) => (f.severity === "high" || f.severity === "critical") && STRONG_EVIDENCE.has(f.rule))
      ? Math.max(score, STRONG_FLOOR) : score;
  }
  const MAX_LINK_LOOKUPS = 4;
  const HEADER_RE = /^(from|subject|to|date|reply-to|return-path|received|message-id):/im;

  /** Split "Name <addr@x.com>" / "addr@x.com". */
  function parseAddress(value) {
    value = String(value || "").trim();
    const m = /^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/.exec(value);
    if (m) return { name: m[1].trim(), address: m[2].trim() };
    const a = /[\w.+-]+@[\w-]+(\.[\w-]+)+/.exec(value);
    return { name: a ? value.replace(a[0], "").replace(/[<>"]/g, "").trim() : value, address: a ? a[0] : "" };
  }

  /** Pasted text may start with email headers (From:, Subject:...). Pull out sender and subject. */
  function fromPasted(text) {
    text = String(text || "");
    const blank = text.search(/\r?\n\s*\r?\n/);
    const head = blank > 0 ? text.slice(0, blank) : "";
    const found = (head.match(/^(from|subject|to|date|reply-to|return-path|received|message-id):/gim) || []).length;
    if (found < 2 || !HEADER_RE.test(text.trimStart().split("\n")[0])) return { subject: "", body: text, from_name: "", from_address: "", auth: {} };
    const unfolded = head.replace(/\r?\n[ \t]+/g, " ");
    const get = (h) => ((new RegExp(`^${h}:\\s*(.*)$`, "im").exec(unfolded) || [])[1] || "").trim();
    const sender = parseAddress(get("from"));
    const auth = {};
    for (const m of unfolded.matchAll(/\b(spf|dkim|dmarc)\s*=\s*([a-z]+)/gi)) if (!auth[m[1].toLowerCase()]) auth[m[1].toLowerCase()] = m[2].toLowerCase();
    return { subject: get("subject"), body: text.slice(blank).trim(), from_name: sender.name, from_address: sender.address, auth };
  }

  function dedupe(flags) {
    const seen = new Set();
    return flags.filter((f) => {
      const k = f.rule + "|" + f.detail;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
  }

  /** Domain age (new domains) and optional reputation for up to 4 link domains. */
  async function linkIntel(text, settings) {
    const seen = new Set();
    const jobs = [];
    for (const url of R.extractUrls(text)) {
      const host = R.parseUrl(url).host;
      if (!host || R.IP_HOST_RE.test(host)) continue;
      const dom = R.registrableDomain(host);
      if (seen.has(dom)) continue;
      seen.add(dom);
      jobs.push((async () => {
        const out = [];
        if (settings.domainAge !== false)
          out.push(...PG.website.ageFlags(await PG.website.domainAgeDays(host), `Link goes to ${dom}, which`).filter((f) => f.rule === "new_domain"));
        out.push(...PG.website.reputationFlags(await PG.website.reputation(url, settings.keys || {})));
        return out;
      })());
      if (seen.size >= MAX_LINK_LOOKUPS) break;
    }
    return (await Promise.all(jobs)).flat();
  }

  function labelFor(score) {
    return score >= PHISHING_THRESHOLD ? "Phishing" : score >= SUSPICIOUS_THRESHOLD ? "Suspicious" : "Safe";
  }

  /**
   * email: { from_name, from_address, subject, body, links: [url], attachments: [filename] }  or  { text }
   * options: { quick: bool (no network), settings: { domainAge, keys } }
   */
  async function analyzeEmail(model, email, options = {}) {
    const e = email.text !== undefined ? fromPasted(email.text) : { ...email };
    const links = (e.links || []).filter((u) => !String(e.body || "").includes(u));
    const attachments = e.attachments || [];
    const text = [e.subject || "", e.body || "", ...links].join("\n");

    let flags = R.analyzeText(text);
    flags.push(...R.checkSender(e.from_name, e.from_address));
    for (const name of attachments) flags.push(...R.checkAttachmentName(name));

    if (!options.quick) flags.push(...(await linkIntel(text, options.settings || {})));
    flags.push(...(options.extraFlags || []));        // e.g. red flags from the attachments and the sandbox
    flags = dedupe(flags);
    const ruleScore = R.ruleScore(flags);
    const ml = model ? model.predictProba(text) : null;
    let score = ml === null ? ruleScore : ML_WEIGHT * ml + (1 - ML_WEIGHT) * ruleScore;
    if (flags.some((f) => f.severity === "critical")) score = Math.max(score, 0.9);
    score = evidenceFloor(score, flags);
    // Sender is verified when the mail app shows it (Gmail/Outlook/Yahoo enforce DMARC)
    // or when pasted headers carry a DMARC (or SPF + DKIM) pass.
    const a = e.auth || {};
    const authOk = options.mailboxSender === true || a.dmarc === "pass" || (a.dkim === "pass" && a.spf === "pass");
    const trust = PG.trust.check(e.from_address, text, flags, authOk);
    if (trust) score = PG.trust.cap(score, flags, trust.level);
    const label = labelFor(score);
    return {
      label, score, ml_probability: ml, rule_score: ruleScore, ai: !!model, trust,
      flags: R.sortFlags(flags),
      top_terms: model ? model.topTerms(text) : [],
      subject: e.subject || "", from: e.from_address ? `${e.from_name ? e.from_name + " " : ""}<${e.from_address}>` : e.from_name || "",
      links: e.links || [], attachments,
      actions: PG.guidance.actions(label, flags, attachments.length > 0),
      if_happened: PG.guidance.forEmail(label, flags, text, attachments.length > 0),
    };
  }

  /**
   * Full analysis of a raw email (Gmail "Show original", a .eml file). Same steps as model.analyze_email:
   * headers (SPF/DKIM/DMARC, Reply-To, sender), every attachment, the text, then one verdict.
   * options: { quick, settings, sandbox: async (fileReport, bytes) => void }
   */
  async function analyzeRaw(model, raw, options = {}) {
    const M = PG.mime;
    const msg = M.parse(String(raw));
    const hdr = M.analyzeHeaders(msg);
    const files = [];
    const parts = M.attachments(msg);
    const partBytes = new Map();
    const named = parts.filter((p) => p.filename());
    for (const [i, part] of parts.entries()) {
      let bytes = M.payloadBytes(part);
      // Gmail's "Show original" can leave a file's content out. Ask the caller to fetch that one attachment.
      if (!bytes.length && options.fillPart && part.get("content-transfer-encoding").toLowerCase().trim() === "base64") {
        try { bytes = (await options.fillPart(named.indexOf(part), i, part.type)) || bytes; } catch (e) { /* keep empty */ }
      }
      partBytes.set(part, bytes);
      const rep = await PG.files.scanFile(part.filename() || "", bytes);
      if (options.sandbox) await options.sandbox(rep, bytes);
      files.push(rep);
    }
    let text = M.bodyText(msg);
    let flags = [...R.analyzeText(text), ...hdr.flags, ...files.flatMap((f) => f.flags)];
    const images = parts.filter((p) => p.type.startsWith("image/"));
    const words = (text.toLowerCase().replace(/https?:\/\/[^\s"'<>)\]]+/gi, " ").match(/[a-z0-9]+/g) || []).length;
    const imageOnly = images.length > 0 && words < IMAGE_ONLY_WORDS;
    if (imageOnly) flags.push(R.flag("image_only", "medium", "The message is a picture with almost no text, a trick to hide " +
      "scam words from filters. Treat any button or QR code in it with care."));
    // QR codes (extension only): read the pictures when the email talks about a QR code or is only a picture.
    if (options.readQr && (imageOnly || flags.some((f) => f.rule === "qr_lure"))) {
      for (const part of images.slice(0, 3)) {
        let link = null;
        const info = { subject: hdr.subject, cte: part.get("content-transfer-encoding"), bodyChars: (part.body || "").length,
          start: (part.body || "").trim().slice(0, 24), parts: images.length };
        try { link = await options.readQr(partBytes.get(part) || M.payloadBytes(part), part.type, info); } catch (e) { link = null; }
        if (!link) continue;
        const isUrl = /^https?:\/\//i.test(link);
        const host = isUrl ? R.parseUrl(R.unwrapRedirect(link)).host : "";
        const org = host ? R.orgLabel(host) : "";
        const senderOrg = hdr.from_address.includes("@") ? R.orgLabel(hdr.from_address.split("@").pop()) : "";
        const known = org && (org === senderOrg || R.GENUINE_ORGS.has(org) || Object.values(R.BRANDS).some((b) => b.includes(org)));
        flags.push(R.flag("qr_code_link", !isUrl ? "low" : known ? "medium" : "high",
          `A QR code in this email opens ${isUrl ? (known ? "" : "an unknown website: ") : ""}${String(link).slice(0, 120)}`));
        if (/^https?:\/\//i.test(link)) { flags.push(...R.checkUrl(R.unwrapRedirect(link))); text += `\n${link}`; }
      }
    }
    if (!options.quick) flags.push(...(await linkIntel(text, options.settings || {})));
    flags = dedupe(flags);
    const ruleScore = R.ruleScore(flags);
    const ml = model ? model.predictProba(text) : null;
    let score = ml === null ? ruleScore : ML_WEIGHT * ml + (1 - ML_WEIGHT) * ruleScore;
    if (flags.some((f) => f.severity === "critical")) score = Math.max(score, 0.9);
    score = evidenceFloor(score, flags);
    const authOk = hdr.dmarc === "pass" || (hdr.dkim === "pass" && hdr.spf === "pass");
    const dmarcPass = hdr.dmarc === "pass";
    let age = null;
    if (options.senderAge && score >= SUSPICIOUS_THRESHOLD && PG.trust.needsAge(hdr.from_address, text, flags, dmarcPass)) {
      try { age = await options.senderAge(PG.trust.senderDomain(hdr.from_address)); } catch (e) { age = null; }
    }
    const trust = PG.trust.check(hdr.from_address, text, flags, authOk, dmarcPass, age, hdr.from_name);
    if (trust) score = PG.trust.cap(score, flags, trust.level);
    const label = labelFor(score);
    const links = R.extractUrls(text);
    return {
      label, score, ml_probability: ml, rule_score: ruleScore, ai: !!model, trust, raw: true,
      flags: R.sortFlags(flags), top_terms: model ? model.topTerms(text) : [],
      subject: hdr.subject, from: hdr.from_address ? `${hdr.from_name ? hdr.from_name + " " : ""}<${hdr.from_address}>` : hdr.from_name,
      headers: { from_name: hdr.from_name, from_address: hdr.from_address, reply_to: hdr.reply_to, return_path: hdr.return_path,
        spf: hdr.spf, dkim: hdr.dkim, dmarc: hdr.dmarc },
      links: [...new Set(links)].slice(0, 30), attachments: files.map((f) => f.filename), files, attachmentCheck: "done",
      actions: PG.guidance.actions(label, flags, files.length > 0),
      if_happened: PG.guidance.forEmail(label, flags, text, files.length > 0),
    };
  }

  PG.analyzer = { analyzeRaw, analyzeEmail, fromPasted, parseAddress, labelFor, ML_WEIGHT, PHISHING_THRESHOLD, SUSPICIOUS_THRESHOLD };
})(typeof self !== "undefined" ? self : globalThis);
