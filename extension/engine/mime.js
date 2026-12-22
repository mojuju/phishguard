/*
 * PhishGuard engine - raw email (RFC 5322 / MIME) parser and header checks.
 * Port of what phishguard/headers.py does with Python's email package:
 *   parse(), bodyText()  (same rules as EmailMessage.get_body / body_text),
 *   attachments()        (same rules as EmailMessage.iter_attachments),
 *   analyzeHeaders()     (SPF / DKIM / DMARC, Reply-To and Return-Path mismatch, sender spoofing).
 * Used for Gmail's "Show original" data, so inbox emails get a full scan before they're opened.
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});
  const R = PG.rules;

  const KEY_HEADERS = ["from:", "subject:", "received:", "message-id:", "return-path:", "date:"];
  const AUTH_RE = /\b(spf|dkim|dmarc)\s*=\s*([a-z]+)/gi;
  const HREF_RE = /href\s*=\s*["']?(https?:\/\/[^"'\s>]+)/gi;
  const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", copy: "\u00a9", reg: "\u00ae",
    trade: "\u2122", hellip: "\u2026", mdash: "\u2014", ndash: "\u2013", lsquo: "\u2018", rsquo: "\u2019", ldquo: "\u201c",
    rdquo: "\u201d", bull: "\u2022", middot: "\u00b7", euro: "\u20ac", pound: "\u00a3", yen: "\u00a5", cent: "\u00a2",
    laquo: "\u00ab", raquo: "\u00bb", zwnj: "\u200c", zwj: "\u200d", shy: "\u00ad", times: "\u00d7", deg: "\u00b0" };

  // ---------- low-level decoding ----------
  function bytesToText(bytes, charset) {
    const cs = String(charset || "us-ascii").toLowerCase().replace(/^"|"$/g, "");
    if (cs === "us-ascii" || cs === "ascii") return Array.from(bytes, (b) => (b < 128 ? String.fromCharCode(b) : "\ufffd")).join("");
    if (cs === "latin-1" || cs === "latin1" || cs === "iso-8859-1" || cs === "iso8859-1")
      return Array.from(bytes, (b) => String.fromCharCode(b)).join("");
    try { return new TextDecoder(cs).decode(bytes); }
    catch (e) { return new TextDecoder("utf-8").decode(bytes); }        // unknown charset: like body_text's fallback
  }
  const strToBytes = (s) => {
    try { return new TextEncoder().encode(s); } catch (e) { return new Uint8Array(0); }
  };
  const latin1Bytes = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);
  const isAscii = (s) => /^[\x00-\x7f]*$/.test(s);

  function base64Bytes(s) {
    const clean = s.replace(/[^A-Za-z0-9+/]/g, "");
    const usable = clean.slice(0, clean.length - (clean.length % 4 === 1 ? 1 : 0));
    try { return Uint8Array.from(atob(usable + "===".slice((usable.length + 3) % 4)), (c) => c.charCodeAt(0)); }
    catch (e) { return new Uint8Array(0); }
  }

  function qpBytes(s) {
    const out = [];
    const t = s.replace(/=\r?\n/g, "");
    for (let i = 0; i < t.length; i++) {
      const c = t[i];
      if (c === "=" && /^[0-9A-Fa-f]{2}$/.test(t.substr(i + 1, 2))) { out.push(parseInt(t.substr(i + 1, 2), 16)); i += 2; }
      else { const code = t.charCodeAt(i); if (code < 256) out.push(code); else out.push(...strToBytes(c)); }
    }
    return Uint8Array.from(out);
  }

  function decodeWords(value) {
    // RFC 2047: =?charset?B|Q?text?=   (whitespace between two encoded words is dropped)
    return String(value).replace(/(=\?[^?]+\?[BbQq]\?[^?]*\?=)\s+(?==\?)/g, "$1").replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, cs, enc, txt) => {
      const bytes = enc.toUpperCase() === "B" ? base64Bytes(txt) : qpBytes(txt.replace(/_/g, " "));
      return bytesToText(bytes, cs.split("*")[0]);
    });
  }

  function unescapeHtml(s) {
    return s.replace(/&(#x[0-9a-fA-F]+|#\d+|[A-Za-z]+);/g, (m, e) => {
      if (e[0] === "#") {
        const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
        return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : m;
      }
      return ENTITIES[e] !== undefined ? ENTITIES[e] : m;
    });
  }

  // ---------- structure ----------
  function parseHeaders(block) {
    const headers = [];
    for (const line of block.replace(/\r\n/g, "\n").split("\n")) {
      if (/^[ \t]/.test(line) && headers.length) headers[headers.length - 1][1] += " " + line.trim();
      else {
        const i = line.indexOf(":");
        if (i > 0) headers.push([line.slice(0, i).trim().toLowerCase(), line.slice(i + 1).trim()]);
      }
    }
    return headers;
  }

  function param(value, name) {
    const m = new RegExp(`(?:^|;)\\s*${name}\\s*=\\s*(?:"([^"]*)"|([^;\\s]+))`, "i").exec(value || "");
    return m ? (m[1] !== undefined ? m[1] : m[2]) : "";
  }

  function makePart(raw) {
    const text = raw.replace(/\r\n/g, "\n");
    const m = /\n[ \t]*\n/.exec(text);              // a blank line (even with stray spaces) ends the headers
    const headBlock = m ? text.slice(0, m.index) : text;
    const body = m ? text.slice(m.index + m[0].length) : "";
    const headers = parseHeaders(headBlock);
    const get = (n) => { const h = headers.find(([k]) => k === n); return h ? h[1] : ""; };
    const ctype = get("content-type");
    const type = (ctype.split(";")[0].trim().toLowerCase() || "text/plain").replace(/\s/g, "");
    const part = {
      headers, get, getAll: (n) => headers.filter(([k]) => k === n).map(([, v]) => v),
      type: /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(type) ? type : "text/plain",
      ctype, body, children: [],
      isAttachment: () => (get("content-disposition").split(";")[0].trim().toLowerCase() === "attachment"),
      filename: () => decodeWords(param(get("content-disposition"), "filename") || param(ctype, "name")),
    };
    if (part.type.startsWith("multipart/")) {
      const boundary = param(ctype, "boundary");
      if (boundary) {
        // preamble before the first delimiter and epilogue after the closing one are ignored (like Python)
        let cur = null;
        for (const line of body.split("\n")) {
          const t = line.replace(/[ \t]+$/, "");
          if (t === "--" + boundary) { if (cur) part.children.push(makePart(cur.join("\n"))); cur = []; continue; }
          if (t === "--" + boundary + "--") { if (cur) part.children.push(makePart(cur.join("\n"))); cur = null; break; }
          if (cur) cur.push(line);
        }
        if (cur) part.children.push(makePart(cur.join("\n")));
      }
    }
    return part;
  }

  function payloadBytes(part) {
    const cte = part.get("content-transfer-encoding").toLowerCase().trim();
    if (cte === "base64") return base64Bytes(part.body);
    if (cte === "quoted-printable") return qpBytes(part.body);
    return isAscii(part.body) ? latin1Bytes(part.body) : strToBytes(part.body);
  }

  function content(part) {
    return bytesToText(payloadBytes(part), param(part.ctype, "charset") || "us-ascii");
  }

  // ---------- EmailMessage.get_body(("plain", "html")) ----------
  function* findBody(part, prefs) {
    if (part.isAttachment()) return;
    const [main, sub] = part.type.split("/");
    if (main === "text") { if (prefs.includes(sub)) yield [prefs.indexOf(sub), part]; return; }
    if (main !== "multipart") return;
    if (sub !== "related") { for (const c of part.children) yield* findBody(c, prefs); return; }
    const start = param(part.ctype, "start");
    let candidate = start ? part.children.find((c) => c.get("content-id") === start) : null;
    if (!candidate) candidate = part.children[0];
    if (candidate) yield* findBody(candidate, prefs);
  }

  function getBody(msg, prefs = ["plain", "html"]) {
    let best = prefs.length, body = null;
    for (const [prio, part] of findBody(msg, prefs)) {
      if (prio < best) { best = prio; body = part; if (prio === 0) break; }
    }
    return body;
  }

  // ---------- EmailMessage.iter_attachments() ----------
  function attachments(msg) {
    const [main, sub] = msg.type.split("/");
    if (main !== "multipart" || sub === "alternative") return [];
    const parts = msg.children.slice();
    if (sub === "related") {
      const start = param(msg.ctype, "start");
      if (start && parts.some((p) => p.get("content-id") === start)) return parts.filter((p) => p.get("content-id") !== start);
      return parts.slice(1);
    }
    const bodyTypes = new Set(["text/plain", "text/html", "multipart/related", "multipart/alternative"]);
    const seen = new Set();
    return parts.filter((p) => {
      const subtype = p.type.split("/")[1];
      if (bodyTypes.has(p.type) && !p.isAttachment() && !seen.has(subtype)) { seen.add(subtype); return false; }
      return true;
    });
  }

  // ---------- headers.body_text ----------
  function bodyText(msg) {
    const part = getBody(msg);
    let body = "";
    if (part) {
      body = content(part);
      if (part.type === "text/html") {
        const hrefs = [...new Set([...body.matchAll(HREF_RE)].map((m) => unescapeHtml(m[1])))];
        body = unescapeHtml(body.replace(/<[^>]+>/g, " "));
        const hidden = hrefs.filter((h) => !body.includes(h));
        if (hidden.length) body += "\n\n" + hidden.slice(0, 30).join("\n");
      }
    }
    return `${decodeWords(msg.get("subject"))}\n\n${body}`.trim();
  }

  // ---------- headers.looks_like_raw_email / parse ----------
  function looksLikeRaw(text) {
    const head = text.trimStart().slice(0, 5000).toLowerCase();
    const first = head.split("\n\n")[0];
    const found = KEY_HEADERS.filter((h) => new RegExp(`^${h}`, "m").test(first)).length;
    return found >= 2 && /^[A-Za-z][A-Za-z0-9-]*:\s/.test(text.trimStart());
  }

  const parse = (raw) => makePart(raw.trimStart());

  function parseAddr(value) {
    const v = decodeWords(value || "").trim();
    const m = /^(.*?)\s*<([^>]*)>\s*$/.exec(v);
    if (m) return [m[1].trim().replace(/^"(.*)"$/, "$1").replace(/\\(.)/g, "$1"), m[2].trim()];
    return ["", v.replace(/\s*\(.*\)\s*/, "").trim()];
  }
  const getAddresses = (values) => values.flatMap((v) => v.split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/)).map(parseAddr).map(([, a]) => a).filter(Boolean);
  const domainOf = (a) => (a.includes("@") ? a.split("@").pop().toLowerCase().replace(/>+$/, "").trim() : "");
  const sameOrg = (d1, d2) => !d1 || !d2 || R.orgLabel(d1) === R.orgLabel(d2);

  function isMailingList(msg) {
    const precedence = msg.get("precedence").trim().toLowerCase();
    return !!(msg.get("list-id") || msg.get("list-unsubscribe") || msg.get("list-post") || precedence === "list" || precedence === "bulk");
  }

  // ---------- headers.analyze ----------
  function analyzeHeaders(msg) {
    const [name, address] = parseAddr(msg.get("from"));
    const replyTo = getAddresses(msg.getAll("reply-to")).join(", ");
    const returnPath = parseAddr(msg.get("return-path"))[1];
    const rep = { from_name: name, from_address: address, reply_to: replyTo, return_path: returnPath,
      subject: decodeWords(msg.get("subject")), flags: [] };
    const fromDom = domainOf(address);
    const auth = {};
    for (const h of [...msg.getAll("authentication-results"), ...msg.getAll("arc-authentication-results")])
      for (const m of h.matchAll(AUTH_RE)) if (!(m[1].toLowerCase() in auth)) auth[m[1].toLowerCase()] = m[2].toLowerCase();
    if (!("spf" in auth) && msg.get("received-spf")) auth.spf = msg.get("received-spf").split(/\s+/)[0].toLowerCase();
    rep.spf = auth.spf || "not found"; rep.dkim = auth.dkim || "not found"; rep.dmarc = auth.dmarc || "not found";
    for (const mech of ["spf", "dkim", "dmarc"]) {
      const v = auth[mech];
      if (v === "fail" || v === "permerror")
        rep.flags.push(R.flag(`${mech}_fail`, "high", `${mech.toUpperCase()} check failed: the sending server is not authorised for ${fromDom || "this domain"}`));
      else if (v === "softfail" || v === "temperror")
        rep.flags.push(R.flag(`${mech}_fail`, "medium", `${mech.toUpperCase()} result is '${v}' (weak authentication)`));
    }
    if (Object.keys(auth).length && ["spf", "dkim", "dmarc"].every((m) => [undefined, "none", "neutral"].includes(auth[m])))
      rep.flags.push(R.flag("no_authentication", "low", "No SPF, DKIM or DMARC pass found for the sender"));
    const isList = isMailingList(msg);     // mailing lists / newsletters set their own Reply-To and bounce address
    for (const addr of replyTo.split(",").map((a) => a.trim()).filter(Boolean))
      if (!sameOrg(fromDom, domainOf(addr)) && !isList) {
        const freeReply = R.FREE_MAIL.has(domainOf(addr)) && !R.FREE_MAIL.has(fromDom);
        rep.flags.push(R.flag("reply_to_mismatch", freeReply ? "high" : "medium", `Replies go to ${addr}, not to the sender ${address}`));
      }
    if (returnPath && !sameOrg(fromDom, domainOf(returnPath)) && !isList)
      rep.flags.push(R.flag("return_path_mismatch", "medium", `Bounce address ${returnPath} is on a different domain than ${address}`));
    rep.flags.push(...R.checkSender(name, address, { strict: true }));
    if (/^\s*re\s*:/i.test(rep.subject) && !msg.get("in-reply-to") && !msg.get("references") && !isList)
      rep.flags.push(R.flag("fake_reply", "medium", "Subject starts with 'Re:' but this is not a reply to any of your emails"));
    return rep;
  }

  PG.mime = { parse, looksLikeRaw, bodyText, attachments, payloadBytes, analyzeHeaders, decodeWords, unescapeHtml, parseAddr };
})(typeof self !== "undefined" ? self : globalThis);
