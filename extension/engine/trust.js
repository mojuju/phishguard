/*
 * PhishGuard engine - trusted-sender check. Port of phishguard/trust.py (keep in sync).
 * Lowers the risk of genuine notifications from big providers that the AI model can
 * mistake for phishing. See trust.py for the full rules.
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});
  const R = PG.rules;

  const TRUSTED_SENDER_DOMAINS = {
    "google.com": "Google", "youtube.com": "YouTube", "microsoft.com": "Microsoft", "linkedin.com": "LinkedIn",
    "paypal.com": "PayPal", "apple.com": "Apple", "amazon.com": "Amazon", "github.com": "GitHub",
    "dropbox.com": "Dropbox", "facebookmail.com": "Facebook", "instagram.com": "Instagram",
    "netflix.com": "Netflix", "x.com": "X", "twitter.com": "X", "slack.com": "Slack", "zoom.us": "Zoom",
    "anthropic.com": "Anthropic", "claude.com": "Claude", "openai.com": "OpenAI",
  };
  const GENUINE_ORGS = ["microsoftonline", "office365", "sharepoint", "onedrive", "windows", "azure", "msn", "bing",
    "skype", "googleusercontent", "googleapis", "gstatic", "googlemail", "youtube", "doubleclick",
    "licdn", "fbcdn", "amazonaws", "cloudfront", "awstrack", "paypalobjects", "icloud-content"];
  const TRUSTED_LINK_ORGS = new Set([...Object.keys(TRUSTED_SENDER_DOMAINS).map(R.orgLabel), ...GENUINE_ORGS,
    "googleblog", "withgoogle", "appleid", "facebook", "whatsapp", "claude", "chatgpt"]);
  // Short or secondary domains the providers themselves use in their emails (matched exactly).
  const TRUSTED_LINK_DOMAINS = new Set(["live.com", "outlook.com", "office.com", "microsoft365.com", "aka.ms", "c.gle", "g.co",
    "goo.gle", "youtu.be", "lnkd.in", "fb.com", "fb.me", "t.co", "apple.co", "amzn.to"]);
  // Mailing and recruiting services that send email on behalf of companies.
  const SERVICE_ORGS = new Set(["sendgrid", "mailchimp", "list-manage", "mcusercontent", "hubspot", "hubspotlinks", "hs-sites",
    "exacttarget", "salesforce", "marketo", "mktoweb", "successfactors", "jobs2web", "sparkpost",
    "mailgun", "mandrillapp", "useplunk", "resend", "postmarkapp", "customeriomail", "intercom", "loops", "constantcontact", "zendesk", "freshdesk", "workday", "myworkdayjobs",
    "greenhouse", "lever", "smartrecruiters", "taleo", "oracle", "unsubscribe"]);
  const FREE_MAIL = new Set(["gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com",
    "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com"]);
  const SHARE_NOTICE_RE = /\b(shared (a |an )?(document|file|folder|spreadsheet|presentation|link)|has shared|shared with you|invited you to (edit|view|comment)|wants to share)\b/i;
  const BLOCKING_RULES = new Set(["lookalike_domain", "punycode_domain", "obfuscated_link", "ip_address_link", "display_name_spoof",
    "double_extension", "rtlo_filename", "executable_attachment", "disk_image", "risky_attachment"]);
  const SAFE_CAP = 0.10;
  const SUSPICIOUS_CAP = 0.55;
  const VERIFIED_CAP = 0.30;
  const MIN_SENDER_AGE_DAYS = 365;

  /** Hosts of every link (redirect wrappers removed), or null if a link is an IP address or unreadable. */
  function linkHosts(text) {
    const hosts = [];
    for (const url of R.extractUrls(text || "")) {
      const host = R.parseUrl(R.unwrapRedirect(url)).host;
      if (!host || R.IP_HOST_RE.test(host)) return null;
      hosts.push(host);
    }
    return hosts;
  }

  function knownLink(host, senderOrg) {
    return TRUSTED_LINK_ORGS.has(R.orgLabel(host)) || TRUSTED_LINK_DOMAINS.has(R.registrableDomain(host)) || R.orgLabel(host) === senderOrg;
  }

  function senderDomain(fromAddress) {
    const address = String(fromAddress || "").trim().toLowerCase();
    return address.includes("@") ? R.registrableDomain(address.split("@").pop()) : "";
  }

  function verifiedLinks(fromAddress, fromName, text, flags) {
    if (flags.some((f) => f.severity === "critical" || f.severity === "high" || BLOCKING_RULES.has(f.rule))) return null;
    if (SHARE_NOTICE_RE.test(text || "")) return null;
    const hosts = linkHosts(text);
    if (hosts === null) return null;
    const senderOrg = R.orgLabel(senderDomain(fromAddress));
    const named = (String(fromAddress || "").split("@")[0] + " " + (fromName || "")).toLowerCase().replace(/[^a-z0-9]/g, "");
    for (const host of hosts) {
      const org = R.orgLabel(host);
      if (knownLink(host, senderOrg) || SERVICE_ORGS.has(org) || (org.length >= 3 && named.includes(org))) continue;
      return null;
    }
    return hosts;
  }

  /** True if a verified-sender check is possible and only the domain age is missing (saves a lookup). */
  function needsAge(fromAddress, text, flags, dmarcPass) {
    const domain = senderDomain(fromAddress);
    if (!domain || !dmarcPass || TRUSTED_SENDER_DOMAINS[domain] || FREE_MAIL.has(domain)) return false;
    return verifiedLinks(fromAddress, "", text, flags) !== null;
  }

  function check(fromAddress, text, flags, authOk, dmarcPass = false, senderAgeDays = null, fromName = "") {
    const domain = senderDomain(fromAddress);
    if (!domain) return null;
    const provider = TRUSTED_SENDER_DOMAINS[domain];
    if (provider) {
      if (!authOk || SHARE_NOTICE_RE.test(text || "")) return null;
      if (flags.some((f) => f.severity === "critical" || BLOCKING_RULES.has(f.rule))) return null;
      const hosts = linkHosts(text);
      if (hosts === null || !hosts.every((h) => knownLink(h, R.orgLabel(domain)))) return null;
      return { level: "provider", domain, provider,
        note: `Sent from ${domain}, which blocks forged email, and every link goes to a known provider.` };
    }
    if (!dmarcPass || FREE_MAIL.has(domain) || senderAgeDays === null || senderAgeDays === undefined || senderAgeDays < MIN_SENDER_AGE_DAYS)
      return null;
    if (verifiedLinks(fromAddress, fromName, text, flags) === null) return null;
    const years = Math.floor(senderAgeDays / 365);
    return { level: "verified", domain, provider: fromName ? `${fromName} (${domain})` : domain, age_days: senderAgeDays,
      note: `This email passed DMARC, so it really comes from ${domain} (registered ${years} year${years !== 1 ? "s" : ""} ago), and every link goes to that company or a known service.` };
  }

  function cap(score, flags, level = "provider") {
    if (level === "verified") return Math.min(score, VERIFIED_CAP);
    return Math.min(score, flags.some((f) => f.severity === "high") ? SUSPICIOUS_CAP : SAFE_CAP);
  }

  PG.trust = { check, cap, needsAge, senderDomain, TRUSTED_SENDER_DOMAINS };
})(typeof self !== "undefined" ? self : globalThis);
