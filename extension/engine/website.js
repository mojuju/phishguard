/*
 * PhishGuard engine - website / link checks.
 * Port of phishguard/website.py: static URL analysis, domain age (RDAP) and
 * optional reputation lookups (VirusTotal, Google Safe Browsing) with the
 * user's own API keys. The page itself is never downloaded or run.
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});
  const R = PG.rules;

  const SUSPICIOUS_TLDS = new Set(["zip", "mov", "top", "xyz", "click", "link", "gq", "tk", "ml", "cf", "ga", "work", "rest",
    "support", "cam", "icu", "buzz", "monster", "cyou", "sbs", "quest", "country", "loan"]);
  const LOGIN_WORDS = ["login", "log-in", "signin", "sign-in", "verify", "verification", "account", "secure",
    "update", "password", "wallet", "banking", "confirm", "unlock", "suspended"];
  const TIMEOUT_MS = 8000;

  function normalize(url) {
    url = String(url).trim().replace(/^[<>"']+|[<>"']+$/g, "");
    if (!/^[a-z][a-z0-9+.-]*:/i.test(url)) url = "https://" + url;
    return url;
  }

  function staticChecks(url) {
    const flags = [];
    const p = R.parseUrl(url);
    if (["javascript", "data", "vbscript"].includes(p.scheme))
      return [R.flag("script_url", "critical", `The link runs code instead of opening a website (${p.scheme}:)`)];
    const host = p.host;
    if (!host) return [R.flag("invalid_url", "medium", "This doesn't look like a valid web address")];
    flags.push(...R.checkUrl(url));
    const tld = host.split(".").pop();
    if (SUSPICIOUS_TLDS.has(tld)) flags.push(R.flag("suspicious_tld", "medium", `Ends in .${tld}, a domain ending often used for scams`));
    if (p.port && p.port !== 80 && p.port !== 443) flags.push(R.flag("unusual_port", "medium", `Uses an unusual port (${p.port})`));
    if (url.length > 150) flags.push(R.flag("long_url", "low", `Very long address (${url.length} characters) can hide where it goes`));
    if ((url.match(/%/g) || []).length >= 6) flags.push(R.flag("encoded_url", "medium", "The address is heavily encoded to hide its real text"));
    const path = (p.path + "?" + p.query).toLowerCase();
    const org = R.IP_HOST_RE.test(host) ? "" : R.orgLabel(host);
    for (const [brand, real] of Object.entries(R.BRANDS)) {
      if (org && !real.includes(org) && PG.text.wordRegex(brand).test(path)) {
        flags.push(R.flag("brand_in_path", "medium", `Mentions ${R.brandName(brand)} in the address but the site is ${host}`));
        break;
      }
    }
    if (flags.some((f) => ["lookalike_domain", "ip_address_link", "suspicious_tld"].includes(f.rule)) &&
        LOGIN_WORDS.some((w) => path.includes(w) || host.includes(w)))
      flags.push(R.flag("login_bait_url", "high", "Asks you to log in or verify on a suspicious address"));
    return flags;
  }

  async function fetchJson(url, init = {}) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
    try {
      const res = await fetch(url, { ...init, signal: ctrl.signal, credentials: "omit" });
      if (!res.ok) return { status: res.status };
      return { status: res.status, data: await res.json() };
    } catch (e) {
      return { status: 0, error: String(e && e.message || e) };
    } finally {
      clearTimeout(timer);
    }
  }

  const ageCache = new Map();
  /** Days since the domain was registered (RDAP), or null if unknown. Only the domain name is sent. */
  async function domainAgeDays(host) {
    if (!host || R.IP_HOST_RE.test(host)) return null;
    const dom = R.registrableDomain(host);
    if (ageCache.has(dom)) return ageCache.get(dom);
    const { data } = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(dom)}`, { headers: { Accept: "application/rdap+json" } });
    let age = null;
    const ev = data && (data.events || []).find((e) => e.eventAction === "registration");
    if (ev && ev.eventDate) {
      const t = Date.parse(ev.eventDate);
      if (!Number.isNaN(t)) age = Math.max(Math.floor((Date.now() - t) / 86400000), 0);
    }
    ageCache.set(dom, age);
    return age;
  }

  function ageFlags(age, label) {
    if (age === null || age === undefined) return [];
    if (age < 30) return [R.flag("new_domain", "high", `${label} was registered only ${age} day(s) ago`)];
    if (age < 180) return [R.flag("young_domain", "low", `${label} is less than 6 months old (${age} days)`)];
    return [];
  }

  async function reputation(url, keys = {}) {
    const out = {};
    if (keys.virustotal) {
      const id = btoa(unescape(encodeURIComponent(url))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const r = await fetchJson(`https://www.virustotal.com/api/v3/urls/${id}`, { headers: { "x-apikey": keys.virustotal } });
      if (r.data) {
        const s = r.data.data.attributes.last_analysis_stats || {};
        out.virustotal = { status: "found", malicious: s.malicious || 0, suspicious: s.suspicious || 0,
          engines: Object.values(s).reduce((a, b) => a + b, 0) };
      } else out.virustotal = { status: r.status === 404 ? "unknown" : "error" };
    }
    if (keys.safeBrowsing) {
      const body = { client: { clientId: "phishguard-extension", clientVersion: "2.0" },
        threatInfo: { threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
          platformTypes: ["ANY_PLATFORM"], threatEntryTypes: ["URL"], threatEntries: [{ url }] } };
      const r = await fetchJson(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(keys.safeBrowsing)}`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      if (r.data) {
        const m = r.data.matches || [];
        out.safe_browsing = { status: m.length ? "found" : "clean", threats: [...new Set(m.map((x) => x.threatType))].sort() };
      } else out.safe_browsing = { status: "error" };
    }
    return out;
  }

  function reputationFlags(rep) {
    const flags = [];
    const vt = rep.virustotal || {};
    if ((vt.malicious || 0) >= 2)
      flags.push(R.flag("vt_url_malicious", "critical", `${vt.malicious} of ${vt.engines} security vendors flag this site as dangerous (VirusTotal)`));
    else if (vt.malicious || vt.suspicious) flags.push(R.flag("vt_url_suspicious", "high", "Some security vendors flag this site (VirusTotal)"));
    const gsb = rep.safe_browsing || {};
    if (gsb.status === "found")
      flags.push(R.flag("safe_browsing_hit", "critical", "Google Safe Browsing lists this site as " + gsb.threats.join(", ").replace(/_/g, " ").toLowerCase()));
    return flags;
  }

  function verdictFor(flags) {
    const sev = new Set(flags.map((f) => f.severity));
    const score = R.ruleScore(flags);
    const verdict = sev.has("critical") || score >= 0.75 ? "Dangerous" : sev.has("high") || score >= 0.35 ? "Suspicious" : "Safe";
    return { verdict, score };
  }

  function actionsFor(verdict, flags) {
    const names = new Set(flags.map((f) => f.rule));
    if (verdict === "Dangerous") {
      const acts = ["Don't open this website, and don't enter any passwords or card details on it."];
      if (["login_bait_url", "lookalike_domain"].some((r) => names.has(r)))
        acts.push("If you already typed a password there, change it now on the real website and turn on two-step verification.");
      acts.push("If you entered card or bank details, call your bank straight away.");
      acts.push("Report the link to your IT or security team.");
      return acts;
    }
    if (verdict === "Suspicious")
      return ["Don't log in through this link. Type the company's real address yourself instead.",
        "Only continue if you trust where the link came from."];
    return ["No warning signs found. Still check the address bar before entering a password."];
  }

  /** Full link check. settings: { domainAge: bool, keys: {virustotal, safeBrowsing} } */
  async function check(rawUrl, settings = {}) {
    const url = normalize(rawUrl);
    const host = R.parseUrl(url).host;
    const flags = staticChecks(url);
    const report = { url, domain: host && !R.IP_HOST_RE.test(host) ? R.registrableDomain(host) : host,
      domain_age_days: null, reputation: {} };
    if (!flags.some((f) => f.rule === "script_url") && host) {
      const [age, rep] = await Promise.all([
        settings.domainAge === false ? null : domainAgeDays(host),
        reputation(url, settings.keys || {}),
      ]);
      report.domain_age_days = age;
      report.reputation = rep;
      flags.push(...ageFlags(age, "The website"), ...reputationFlags(rep));
    }
    const { verdict, score } = verdictFor(flags);
    return { ...report, verdict, score, flags: R.sortFlags(flags), actions: actionsFor(verdict, flags),
      if_happened: PG.guidance.forWebsite(verdict, flags) };
  }

  PG.website = { normalize, staticChecks, domainAgeDays, ageFlags, reputation, reputationFlags, verdictFor, actionsFor, check };
})(typeof self !== "undefined" ? self : globalThis);
