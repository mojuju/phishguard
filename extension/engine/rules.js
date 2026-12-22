/*
 * PhishGuard engine - rule-based checks.
 * JavaScript port of phishguard/rules.py, the sender checks from headers.py
 * and the file-name checks from malware.py. Keep the three in sync.
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});
  const { wordRegex } = PG.text;

  const URGENCY_TERMS = ["urgent", "immediately", "act now", "within 24 hours", "account suspended",
    "account locked", "verify your account", "confirm your", "unusual activity", "final notice", "limited time", 
    // Portuguese, Spanish, German, French, Dutch, Arabic
    "urgente", "imediatamente", "verifique sua", "sua conta foi", "bloqueada", "suspensa", "verifique su",
    "su cuenta ha sido", "suspendida", "dringend", "sofort", "bestätigen sie", "ihr konto wurde", "gesperrt",
    "aktualisieren sie", "immédiatement", "votre compte a été", "suspendu", "vérifiez votre", "onmiddellijk",
    "uw account is", "geblokkeerd", "bevestig uw", "عاجل", "فورا", "فوراً", "تم تعليق حسابك",
    "تحقق من حسابك", "تأكيد حسابك"];
  const CREDENTIAL_TERMS = ["password", "login", "log in", "sign in", "ssn", "social security",
    "bank account", "credit card", "pin", 
    "senha", "acesse sua conta", "contraseña", "inicie sesión", "passwort", "kennwort", "zugangsdaten",
    "mot de passe", "connectez-vous", "identifiants", "wachtwoord", "inloggen", "كلمة المرور", "كلمة السر",
    "تسجيل الدخول"];
  const REWARD_TERMS = ["winner", "you have won", "prize", "lottery", "free gift", "claim your"];
  const PAYMENT_TERMS = ["gift card", "gift cards", "itunes card", "google play card", "steam card", "send me the codes",
    "scratch the back", "wire transfer", "bank transfer", "transfer the funds", "transfer funds",
    "make a payment", "urgent payment", "change of bank details", "new bank details", "update the bank details"];
  const SECRECY_TERMS = ["keep this between us", "between us", "keep it confidential", "keep this confidential",
    "don't tell", "do not tell", "keep this quiet", "don't mention", "do not mention", "discreet"];
  const UNAVAILABLE_TERMS = ["in a meeting", "can't talk", "cannot talk", "can't take calls", "can't call", "unable to call",
    "travelling", "traveling", "on a flight", "don't call", "do not call", "reply by email only"];

  const BRANDS = {
    paypal: ["paypal"], microsoft: ["microsoft", "live", "office"], office365: ["microsoft", "office"],
    outlook: ["outlook", "microsoft", "live"], apple: ["apple", "icloud"], icloud: ["icloud", "apple"],
    amazon: ["amazon"], google: ["google"], gmail: ["google", "gmail"], netflix: ["netflix"],
    linkedin: ["linkedin"], facebook: ["facebook"], instagram: ["instagram"], whatsapp: ["whatsapp"],
    dhl: ["dhl"], fedex: ["fedex"], aramex: ["aramex"],
    qnb: ["qnb"], ooredoo: ["ooredoo"], vodafone: ["vodafone"], mannai: ["mannai"],
  };
  const GENUINE_ORGS = new Set(["microsoftonline", "office365", "sharepoint", "onedrive", "windows", "azure", "msn", "bing",
    "skype", "googleusercontent", "googleapis", "gstatic", "googlemail", "youtube", "doubleclick",
    "licdn", "fbcdn", "amazonaws", "cloudfront", "awstrack", "paypalobjects", "icloud-content",
    "facebookmail", "amazonses", "microsoftstoreemail", "paypal-communication", "linkedinmail", "applemusic"]);
  const BRAND_NAMES = { paypal: "PayPal", qnb: "QNB", dhl: "DHL", linkedin: "LinkedIn", whatsapp: "WhatsApp",
    icloud: "iCloud", office365: "Office 365", fedex: "FedEx" };
  const LEET = { 0: "o", 1: "l", 3: "e", 4: "a", 5: "s", 7: "t", "@": "a" };
  const SECOND_LEVEL = new Set(["com", "co", "net", "org", "gov", "edu", "ac"]);
  const URL_SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy"];
  const RISKY_EXTENSIONS = ["exe", "scr", "js", "vbs", "bat", "cmd", "jar", "iso", "zip", "rar", "docm", "xlsm"];

  const URL_RE = /https?:\/\/[^\s"'<>)\]]+/gi;
  const IP_HOST_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
  const FILE_RE = new RegExp(`${PG.text.B_START}[\\p{L}\\p{N}_\\-]+\\.(${RISKY_EXTENSIONS.join("|")})${PG.text.B_END}`, "giu");

  // Sender (display-name) checks from headers.py
  const SENDER_BRANDS = {
    paypal: ["paypal"], microsoft: ["microsoft", "office", "outlook", "live"], "office 365": ["microsoft", "office"],
    apple: ["apple", "icloud"], amazon: ["amazon"], google: ["google", "gmail"], netflix: ["netflix"], dhl: ["dhl"],
    fedex: ["fedex"], linkedin: ["linkedin"], facebook: ["facebook", "meta"], instagram: ["instagram", "meta"],
    qnb: ["qnb"], ooredoo: ["ooredoo"], vodafone: ["vodafone"], mannai: ["mannai"],
  };
  const FREE_MAIL = new Set(["gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com"]);
  const ROLE_WORDS = ["support", "security", "helpdesk", "help desk", "it team", "it department",
    "administrator", "admin", "billing", "accounts", "service desk", "bank"];

  // File-name checks from malware.py
  const EXECUTABLE_EXT = new Set(["exe", "scr", "com", "pif", "msi", "dll", "cpl", "bat", "cmd", "ps1", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "jar", "lnk", "reg", "apk", "app", "sh"]);
  const DISK_IMAGE_EXT = new Set(["iso", "img", "vhd", "vhdx"]);
  const MACRO_EXT = new Set(["docm", "xlsm", "pptm", "dotm", "xltm", "xlam"]);
  const HTML_EXT = new Set(["html", "htm", "shtml", "xhtml", "svg"]);
  const ARCHIVE_EXT = new Set(["zip", "rar", "7z", "gz", "tar", "cab", "ace", "arj"]);
  const SAFE_LOOKING_EXT = new Set(["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "csv"]);
  const RTLO = "\u202E";

  const SEVERITY_POINTS = { low: 1, medium: 2, high: 3, critical: 8 };
  const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

  const RULE_NAMES = {
    ip_address_link: "IP address link", obfuscated_link: "Obfuscated link", url_shortener: "URL shortener",
    no_https: "No HTTPS", suspicious_domain: "Suspicious domain", punycode_domain: "Look-alike domain",
    urgency: "Urgency", credential_request: "Credential request", reward_bait: "Reward bait",
    payment_diversion: "Bank-detail change", advance_fee: "Pay-first prize", crypto_scam: "Crypto scam",
    sensitive_data_request: "Asks for private details", callback_scam: "Call-this-number scam", extortion: "Extortion threat",
    fake_share: "Fake file share", qr_lure: "QR code", oauth_consent: "App permission request", fake_reply: "Fake reply",
    image_only: "Picture-only email", hidden_characters: "Hidden characters", sender_lookalike: "Look-alike sender", qr_code_link: "Link hidden in QR code",
    risky_attachment: "Risky attachment", display_name_spoof: "Display-name spoofing",
    freemail_impersonation: "Free-mail impersonation", ceo_fraud: "CEO fraud", payment_request: "Payment request",
    lookalike_domain: "Look-alike link", rtlo_filename: "Disguised file name", double_extension: "Double extension",
    executable_attachment: "Program attached", disk_image: "Disk image", macro_document: "Macros",
    html_attachment: "Web page attachment", archive_attachment: "Archive attached",
    script_url: "Link runs code", invalid_url: "Invalid address", suspicious_tld: "Suspicious domain ending",
    unusual_port: "Unusual port", long_url: "Very long address", encoded_url: "Hidden address",
    brand_in_path: "Brand name in address", login_bait_url: "Login bait", new_domain: "Brand-new website",
    young_domain: "Young website", vt_url_malicious: "Dangerous (VirusTotal)", vt_url_suspicious: "Suspicious (VirusTotal)",
    safe_browsing_hit: "Google Safe Browsing", spf_fail: "SPF failed", dkim_fail: "DKIM failed", dmarc_fail: "DMARC failed",
    no_authentication: "No authentication", reply_to_mismatch: "Reply-To mismatch", return_path_mismatch: "Return-Path mismatch",
  };

  const flag = (rule, severity, detail) => ({ rule, severity, detail, name: RULE_NAMES[rule] || rule });
  const brandName = (b) => BRAND_NAMES[b] || b.charAt(0).toUpperCase() + b.slice(1);
  const leet = (s) => s.replace(/[013457@]/g, (c) => LEET[c]);

  /** Minimal urllib.parse.urlparse: scheme, netloc, hostname (lowercase), port, path, query. */
  function parseUrl(url) {
    const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?/i.exec(url);
    if (!m) {
      const s = /^([a-z][a-z0-9+.-]*):/i.exec(url);
      return { scheme: s ? s[1].toLowerCase() : "", netloc: "", host: "", port: null, path: "", query: "" };
    }
    const netloc = m[2];
    const hostport = netloc.slice(netloc.lastIndexOf("@") + 1);
    let host = hostport, port = null;
    if (hostport.startsWith("[")) {
      const end = hostport.indexOf("]");
      host = hostport.slice(1, end);
      const p = hostport.slice(end + 1).replace(/^:/, "");
      if (/^\d+$/.test(p)) port = Number(p);
    } else {
      const i = hostport.lastIndexOf(":");
      if (i >= 0) {
        const p = hostport.slice(i + 1);
        host = hostport.slice(0, i);
        if (/^\d+$/.test(p)) port = Number(p);
      }
    }
    return { scheme: m[1].toLowerCase(), netloc, host: host.toLowerCase(), port, path: m[3] || "", query: m[4] || "" };
  }

  function orgLabel(domain) {
    const labels = domain.toLowerCase().replace(/^\.+|\.+$/g, "").split(".");
    if (labels.length >= 3 && SECOND_LEVEL.has(labels[labels.length - 2]) && labels[labels.length - 1].length === 2)
      return labels[labels.length - 3];
    return labels.length >= 2 ? labels[labels.length - 2] : domain.toLowerCase();
  }

  function registrableDomain(host) {
    const labels = host.toLowerCase().replace(/^\.+|\.+$/g, "").split(".");
    if (labels.length >= 3 && SECOND_LEVEL.has(labels[labels.length - 2]) && labels[labels.length - 1].length === 2)
      return labels.slice(-3).join(".");
    return labels.slice(-2).join(".");
  }

  function editDistance(a, b) {
    let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      for (let j = 1; j <= b.length; j++)
        cur.push(Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0)));
      prev = cur;
    }
    return prev[b.length];
  }

  /** The brand a domain pretends to be, or null if it looks genuine. */
  function lookalikeBrand(host) {
    if (!host || IP_HOST_RE.test(host)) return null;
    const org = orgLabel(host);
    if (GENUINE_ORGS.has(org) || Object.values(BRANDS).some((real) => real.includes(org))) return null;
    const plain = leet(org);
    const tokens = new Set(host.toLowerCase().split(/[.-]/).filter(Boolean).map(leet));
    const orgTokens = org.split("-").filter(Boolean).map(leet);
    for (const brand of Object.keys(BRANDS)) {
      if (tokens.has(brand)) return brand;
      if (brand.length >= 5 && orgTokens.some((t) => t.startsWith(brand))) return brand;   // a longer word only counts in the domain itself
      if (brand.length >= 5 && editDistance(plain, brand) <= 1) return brand;
    }
    return null;
  }

  const extractUrls = (text) => String(text).match(URL_RE) || [];
  const findTerms = (text, terms) => {
    const low = String(text).toLowerCase();
    return terms.filter((t) => wordRegex(t).test(low));
  };

  /** Gmail and Outlook wrap links: check the real destination, not the wrapper (rules.unwrap_redirect). */
  function unwrapRedirect(url) {
    const p = parseUrl(url);
    const q = new URLSearchParams(p.query);
    let target = null;
    if (/(^|\.)google\.[a-z.]+$/.test(p.host) && p.path === "/url") target = q.get("q") || q.get("url");
    else if (p.host.endsWith("safelinks.protection.outlook.com")) target = q.get("url");
    return target && /^https?:\/\//i.test(target) ? target : url;
  }

  function checkUrl(url) {
    const flags = [];
    const p = parseUrl(url);
    const host = p.host;
    if (IP_HOST_RE.test(host)) flags.push(flag("ip_address_link", "high", `Link points to a raw IP address: ${url}`));
    if (p.netloc.includes("@")) flags.push(flag("obfuscated_link", "high", `'@' in link hides the real destination: ${url}`));
    if (URL_SHORTENERS.some((s) => host === s || host.endsWith("." + s)))
      flags.push(flag("url_shortener", "medium", `Shortened link hides the destination: ${url}`));
    if (p.scheme === "http") flags.push(flag("no_https", "low", `Link is not encrypted (HTTP): ${url}`));
    if (((host.match(/-/g) || []).length >= 3 || (host.match(/\./g) || []).length >= 4) && !GENUINE_ORGS.has(orgLabel(host)))
      flags.push(flag("suspicious_domain", "medium", `Unusually complex domain name: ${host}`));
    if (host.includes("xn--")) flags.push(flag("punycode_domain", "high", `Look-alike (punycode) domain: ${host}`));
    else {
      const brand = lookalikeBrand(host);
      if (brand) flags.push(flag("lookalike_domain", "high", `Link pretends to be ${brandName(brand)} but goes to ${host}`));
    }
    return flags;
  }

  function checkCeoFraud(text) {
    const payment = findTerms(text, PAYMENT_TERMS);
    if (!payment.length) return [];
    const secrecy = findTerms(text, SECRECY_TERMS);
    const away = findTerms(text, UNAVAILABLE_TERMS);
    const signs = [`money request (${payment.join(", ")})`];
    if (secrecy.length) signs.push(`secrecy (${secrecy.join(", ")})`);
    if (away.length) signs.push(`sender can't be reached (${away.join(", ")})`);
    if (secrecy.length && away.length)
      return [flag("ceo_fraud", "critical", "Classic CEO-fraud pattern: " + signs.join("; ") + ". Confirm by phone before doing anything.")];
    if (secrecy.length || away.length) return [flag("ceo_fraud", "high", "Possible CEO fraud: " + signs.join("; "))];
    return [flag("payment_request", "medium", "Asks for a payment or gift cards: " + payment.join(", "))];
  }

  /** Every text rule (rules.analyze in Python). */
  // Money scams that need no fake link: payment diversion, advance fee, crypto "doubling". Keep in sync with rules.py.
  const BANK_CHANGE_TERMS = ["bank account has changed", "bank details have changed", "account details have changed", "bank account changed",
    "changed our bank", "new bank account", "new account details", "new bank details", "change of bank details",
    "updated bank details", "new iban"];
  const MONEY_MOVE_TERMS = ["invoice", "payment", "wire transfer", "bank transfer", "transfer", "iban", "outstanding"];
  const FEE_TERMS = ["processing fee", "release fee", "clearance fee", "transfer fee", "handling fee", "delivery fee for your prize",
    "send the fee", "pay the fee", "small fee", "administration fee"];
  const CRYPTO_TERMS = ["bitcoin", "btc", "crypto", "cryptocurrency", "usdt", "ethereum", "eth wallet", "wallet"];
  const DOUBLING_TERMS = ["double your", "receive double", "doubled within", "get double", "guaranteed returns", "guaranteed profit", "2x your",
    "multiply your", "risk-free profit"];
  const SENSITIVE_TERMS = ["passport number", "passport copy", "cvv", "card number", "full card details", "bank account number",
    "pin code", "national id number"];
  const SEND_TERMS = ["send", "reply with", "provide", "email us"];
  const WARNING_TERMS = ["never share", "never send", "do not share", "don't share", "do not send", "don't send",
    "will never ask", "never ask"];

  // Callback scams, sextortion, fake file shares, QR-code lures, app-permission links. Keep in sync with rules.py.
  const PHONE_RE = /(?<![\w/])\+?\(?\d{1,4}\)?(?:[ .-]?\(?\d{2,4}\)?){2,4}(?![\w/])/;
  const CHARGE_TERMS = ["renewed", "renewal", "has been charged", "will be charged", "been debited", "subscription",
    "auto-renew", "your order", "purchase of", "invoice"];
  const DISPUTE_TERMS = ["to cancel", "cancel this", "cancel the", "dispute", "did not authorize", "didn't authorize",
    "not authorized", "unauthorized", "did not make", "didn't make", "for a refund", "request a refund"];
  const CALL_TERMS = ["call us", "call our", "call this number", "call the number", "call now", "call immediately",
    "call our billing", "call our support", "contact us at", "helpline", "toll free", "toll-free"];
  const EXTORTION_TERMS = ["i hacked", "hacked your", "access to your device", "access to your computer", "recorded you",
    "your webcam", "through your camera", "compromising video", "intimate video", "i have a video",
    "send it to your contacts", "send to all your contacts", "share the video", "your contacts will"];
  const EXTORTION_PAY = ["bitcoin", "btc", "wallet", "pay", "payment", "usdt"];
  const SHARE_RE = /\b(shared (a |an )?(document|file|folder|spreadsheet|presentation|link)|has shared|shared with you|invited you to (edit|view|comment)|wants to share)\b/i;
  const SHARE_ORGS = new Set(["google", "microsoft", "sharepoint", "onedrive", "live", "office", "dropbox", "box", "wetransfer",
    "docusign", "adobe", "figma", "canva", "notion", "slack", "atlassian", "zoho", "icloud", "apple",
    "googleusercontent", "1drv", "github", "miro"]);
  const QR_TERMS = ["scan the qr", "scan this qr", "scan the code", "scan this code", "qr code below", "qr code above",
    "attached qr", "scan the attached", "scan with your phone", "scan it with your phone"];
  const OAUTH_SCOPE_RE = /scope=[^&#]*(mail\.|files\.|contacts\.|offline_access|mail\.google\.com|auth\/gmail|auth\/drive|user\.readwrite)/i;
  const OAUTH_RE = /\/oauth2?\/(v2\.0\/)?authori[sz]e|\/o\/oauth2\//i;

  const HIDDEN_CHARS_RE = /\p{L}[\u200B-\u200D\u2060\uFEFF\u034F\u{E0000}-\u{E01EF}]+\p{L}/gu;

  function checkOtherScams(text) {
    const flags = [];
    let a;
    if (PHONE_RE.test(text) && findTerms(text, CHARGE_TERMS).length && findTerms(text, DISPUTE_TERMS).length && findTerms(text, CALL_TERMS).length)
      flags.push(flag("callback_scam", "high", "Says you were charged and asks you to call a phone number to cancel. " +
        "Scammers answer that number. Check the charge in your real account instead."));
    if ((a = findTerms(text, EXTORTION_TERMS)).length && findTerms(text, EXTORTION_PAY).length)
      flags.push(flag("extortion", "critical", "Threatens you and asks for money: " + a.join(", ") +
        ". This is a mass scam: they have no video. Do not pay or reply."));
    if (SHARE_RE.test(text)) {
      const odd = [...new Set(extractUrls(text).map((u) => parseUrl(unwrapRedirect(u)).host).filter((h) => h && !SHARE_ORGS.has(orgLabel(h))))].sort();
      if (odd.length) flags.push(flag("fake_share", "medium", "Says a file was shared with you, but the link goes to " +
        odd.slice(0, 3).join(", ") + ", not a file-sharing service"));
    }
    if ((a = findTerms(text, QR_TERMS)).length)
      flags.push(flag("qr_lure", "medium", "Asks you to scan a QR code (" + a.join(", ") + "). QR codes hide where a link really goes."));
    const oauth = extractUrls(text).filter((u) => OAUTH_RE.test(u));
    if (oauth.length) {
      const broad = oauth.some((u) => { let d = u; try { d = decodeURIComponent(u); } catch (e) { /* keep as is */ } return OAUTH_SCOPE_RE.test(d); });
      flags.push(flag("oauth_consent", broad ? "high" : "medium", (broad ? "A link asks you to let an unknown app read your email or files. " :
        "A link asks you to give an app access to your account. ") + "Only approve apps you installed yourself."));
    }
    return flags;
  }

  // Terms that appear within `win` characters of one of `others` (e.g. "send" near "card number"). Same as rules._near.
  function near(text, terms, others, win = 80) {
    const low = String(text).toLowerCase();
    const out = [];
    for (const t of terms) {
      const re = new RegExp(wordRegex(t).source, "gu");
      let m;
      while ((m = re.exec(low))) {
        const ctx = low.slice(Math.max(0, m.index - win), m.index + m[0].length + win);
        if (others.some((o) => wordRegex(o).test(ctx))) { out.push(t); break; }
      }
    }
    return out;
  }

  function checkMoneyScams(text) {
    const flags = [];
    let a, b;
    if ((a = findTerms(text, BANK_CHANGE_TERMS)).length && findTerms(text, MONEY_MOVE_TERMS).length)
      flags.push(flag("payment_diversion", "high", "Says the bank details changed and asks for a payment: " + a.join(", ") +
        ". Call the company on a number you already know before paying."));
    if ((a = findTerms(text, REWARD_TERMS)).length && (b = findTerms(text, FEE_TERMS)).length)
      flags.push(flag("advance_fee", "high", "Promises a prize but asks you to pay first: " + [...a, ...b].join(", ")));
    if ((a = findTerms(text, CRYPTO_TERMS)).length && (b = findTerms(text, DOUBLING_TERMS)).length)
      flags.push(flag("crypto_scam", "high", "Crypto 'doubling' or guaranteed-profit offer: " + [...a, ...b].join(", ")));
    if ((a = near(text, SENSITIVE_TERMS, SEND_TERMS)).length && !findTerms(text, WARNING_TERMS).length)
      flags.push(flag("sensitive_data_request", "high", "Asks you to send private details: " + a.join(", ")));
    return flags;
  }

  function analyzeText(text) {
    const flags = [];
    let found;
    if ((found = findTerms(text, URGENCY_TERMS)).length) flags.push(flag("urgency", "medium", "Pressure language: " + found.join(", ")));
    if ((found = findTerms(text, CREDENTIAL_TERMS)).length) flags.push(flag("credential_request", "medium", "Asks about credentials: " + found.join(", ")));
    if ((found = findTerms(text, REWARD_TERMS)).length) flags.push(flag("reward_bait", "medium", "Too-good-to-be-true offer: " + found.join(", ")));
    for (const url of extractUrls(text)) flags.push(...checkUrl(unwrapRedirect(url)));
    flags.push(...checkCeoFraud(text));
    flags.push(...checkMoneyScams(text));
    flags.push(...checkOtherScams(text));
    if ((String(text).match(HIDDEN_CHARS_RE) || []).length >= 3)
      flags.push(flag("hidden_characters", "high", "Invisible characters are hidden inside words, a trick to slip scam words past spam filters"));
    const files = [...new Set([...String(text).matchAll(FILE_RE)].map((m) => m[0]))].sort();
    if (files.length) flags.push(flag("risky_attachment", "medium", "Risky file type mentioned: " + files.join(", ")));
    return flags;
  }

  /** Display-name checks from headers.py, for the sender shown in the mail app. */
  /** strict: behave exactly like headers.py for a raw email (also when the address is missing). */
  function checkSender(name, address, { strict = false } = {}) {
    const flags = [];
    name = String(name || "").trim();
    address = String(address || "").trim();
    if (!address && !strict) return flags;               // mail app didn't show an address: don't guess
    const fromDom = address.includes("@") ? address.split("@").pop().toLowerCase().replace(/>+$/, "").trim() : "";
    const lowName = name.toLowerCase();
    const org = fromDom ? orgLabel(fromDom) : "";
    for (const [brand, words] of Object.entries(SENDER_BRANDS)) {
      if (wordRegex(brand).test(lowName) && !words.includes(org)) {
        const lookalike = words.some((w) => fromDom.includes(w));
        flags.push(flag("display_name_spoof", "high", `Sender name says '${name}' but the email comes from ` +
          `${lookalike ? "the look-alike domain " : ""}${fromDom || "an unknown domain"}`));
        break;
      }
    }
    const imitated = fromDom ? lookalikeBrand(fromDom) : null;     // the sender's own domain imitates a brand
    if (imitated) flags.push(flag("sender_lookalike", "high", `The sender's domain ${fromDom} imitates ${imitated.charAt(0).toUpperCase() + imitated.slice(1)}`));
    const hidden = name.match(/[\w.+-]+@[\w-]+\.[\w.]+/g) || [];
    const hiddenDom = (h) => h.split("@").pop().toLowerCase();
    if (hidden.some((h) => h.toLowerCase() !== address.toLowerCase() && !(!fromDom || orgLabel(fromDom) === orgLabel(hiddenDom(h)))))
      flags.push(flag("display_name_spoof", "high", `Sender name shows ${hidden[0]} but the real address is ${address}`));
    if (FREE_MAIL.has(fromDom) && ROLE_WORDS.some((w) => lowName.includes(w)))
      flags.push(flag("freemail_impersonation", "medium", `'${name}' sounds official but uses a free ${fromDom} account`));
    return flags;
  }

  /** File-name checks (malware.py) for attachments listed in the mail app. */
  function checkAttachmentName(filename) {
    const flags = [];
    const add = (rule, sev, detail) => flags.push(flag(rule, sev, `${filename}: ${detail}`));
    if (filename.includes(RTLO)) add("rtlo_filename", "critical", "the name uses a hidden right-to-left character to disguise its real extension");
    const parts = filename.toLowerCase().split(".");
    const ext = parts.length > 1 ? parts[parts.length - 1] : "";
    if (parts.length >= 3 && SAFE_LOOKING_EXT.has(parts[parts.length - 2]) && (EXECUTABLE_EXT.has(ext) || DISK_IMAGE_EXT.has(ext)))
      add("double_extension", "critical", `pretends to be a .${parts[parts.length - 2]} file but is really a .${ext} program`);
    else if (EXECUTABLE_EXT.has(ext)) add("executable_attachment", "high", `.${ext} files can run code on your computer`);
    else if (DISK_IMAGE_EXT.has(ext)) add("disk_image", "high", `.${ext} disk images are used to slip programs past email filters`);
    else if (MACRO_EXT.has(ext)) add("macro_document", "high", `.${ext} documents can contain macros (hidden code)`);
    else if (HTML_EXT.has(ext)) add("html_attachment", "medium", "web page attachments are often fake sign-in pages");
    else if (ARCHIVE_EXT.has(ext)) add("archive_attachment", "low", "archives can hide programs; only open it if you expected it");
    return flags;
  }

  function ruleScore(flags) {
    const points = flags.reduce((s, f) => s + (SEVERITY_POINTS[f.severity] || 0), 0);
    return Math.min(points / 8, 1);
  }

  const sortFlags = (flags) => flags.slice().sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));

  PG.rules = {
    BRANDS, GENUINE_ORGS, FREE_MAIL, IP_HOST_RE, SECOND_LEVEL, RULE_NAMES, flag, brandName, parseUrl, orgLabel, registrableDomain,
    lookalikeBrand, extractUrls, findTerms, checkUrl, unwrapRedirect, checkCeoFraud, analyzeText, checkSender,
    checkAttachmentName, ruleScore, sortFlags,
  };
})(typeof self !== "undefined" ? self : globalThis);
