"""
Website / link reputation check.

Layers (each one optional beyond the first):
  1. Static URL analysis   - look-alike brands, raw IPs, odd endings, tricks in the address.
  2. Domain age (RDAP)     - brand-new domains are a classic phishing sign. No key needed.
  3. Live inspection       - follows redirects, checks the TLS certificate and reads the page
                             (HTML only, scripts are never run): fake login forms, brand
                             impersonation, hidden/obfuscated code, automatic downloads.
  4. Reputation lists      - VirusTotal (PHISHGUARD_VT_API_KEY), Google Safe Browsing
                             (PHISHGUARD_GSB_API_KEY), URLhaus (PHISHGUARD_URLHAUS_KEY).

Standard library only.
"""
from __future__ import annotations

import base64
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser

from . import rules
from .rules import BRANDS, Flag, IP_HOST_RE, SECOND_LEVEL, brand_name, org_label

SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "link", "gq", "tk", "ml", "cf", "ga", "work", "rest",
                   "support", "cam", "icu", "buzz", "monster", "cyou", "sbs", "quest", "country", "loan"}
LOGIN_WORDS = ("login", "log-in", "signin", "sign-in", "verify", "verification", "account", "secure",
               "update", "password", "wallet", "banking", "confirm", "unlock", "suspended")
DOWNLOAD_TYPES = ("application/x-msdownload", "application/x-msdos-program", "application/x-dosexec",
                  "application/vnd.microsoft.portable-executable", "application/x-ms-installer",
                  "application/java-archive", "application/x-iso9660-image")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PhishGuard/1.0 (security check)"
MAX_PAGE = 1_000_000
TIMEOUT = 8


@dataclass
class WebsiteReport:
    url: str
    final_url: str = ""
    redirects: list[str] = field(default_factory=list)
    verdict: str = "Safe"                 # "Dangerous" | "Suspicious" | "Safe"
    score: float = 0.0
    flags: list[Flag] = field(default_factory=list)
    domain: str = ""
    domain_age_days: int | None = None
    certificate: dict | None = None
    page: dict | None = None
    reputation: dict = field(default_factory=dict)
    live_checked: bool = False
    actions: list[str] = field(default_factory=list)


# ---------- helpers ----------
def normalize(url: str) -> str:
    url = url.strip().strip("<>\"'")
    if not re.match(r"^[a-z][a-z0-9+.-]*:", url, re.I):
        url = "https://" + url
    return url


def registrable_domain(host: str) -> str:
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _get_json(req: urllib.request.Request) -> dict:
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read())


# ---------- 1. static ----------
def static_checks(url: str) -> list[Flag]:
    flags: list[Flag] = []
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme in ("javascript", "data", "vbscript"):
        return [Flag("script_url", "critical", f"The link runs code instead of opening a website ({scheme}:)")]
    host = (parsed.hostname or "").lower()
    if not host:
        return [Flag("invalid_url", "medium", "This doesn't look like a valid web address")]
    flags += rules.check_url(url)
    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        flags.append(Flag("suspicious_tld", "medium", f"Ends in .{tld}, a domain ending often used for scams"))
    if parsed.port and parsed.port not in (80, 443):
        flags.append(Flag("unusual_port", "medium", f"Uses an unusual port ({parsed.port})"))
    if len(url) > 150:
        flags.append(Flag("long_url", "low", f"Very long address ({len(url)} characters) can hide where it goes"))
    if url.count("%") >= 6:
        flags.append(Flag("encoded_url", "medium", "The address is heavily encoded to hide its real text"))
    path = (parsed.path + "?" + parsed.query).lower()
    org = org_label(host) if not IP_HOST_RE.match(host) else ""
    for brand, real in BRANDS.items():
        if org and org not in real and re.search(rf"\b{re.escape(brand)}\b", path):
            flags.append(Flag("brand_in_path", "medium", f"Mentions {brand_name(brand)} in the address but the site is {host}"))
            break
    if any(f.rule in ("lookalike_domain", "ip_address_link", "suspicious_tld") for f in flags) and \
            any(w in path or w in host for w in LOGIN_WORDS):
        flags.append(Flag("login_bait_url", "high", "Asks you to log in or verify on a suspicious address"))
    return flags


# ---------- 2. domain age ----------
def domain_age_days(host: str) -> int | None:
    if not host or IP_HOST_RE.match(host):
        return None
    req = urllib.request.Request(f"https://rdap.org/domain/{registrable_domain(host)}",
                                 headers={"User-Agent": UA, "Accept": "application/rdap+json"})
    try:
        data = _get_json(req)
    except (OSError, ValueError):
        return None
    return parse_rdap_age(data)


def parse_rdap_age(data: dict, now: datetime | None = None) -> int | None:
    for event in data.get("events", []):
        if event.get("eventAction") == "registration":
            try:
                created = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
            except (KeyError, ValueError):
                return None
            return max(((now or datetime.now(timezone.utc)) - created).days, 0)
    return None


# ---------- 3. live inspection ----------
class _Redirects(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append(newurl)
        if len(self.chain) > 6:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self._in_title = "", False
        self.password_fields = 0
        self.form_actions: list[str] = []
        self.iframes_hidden = 0
        self.meta_refresh = ""
        self.scripts: list[str] = []
        self._in_script = False
        self.text: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password_fields += 1
        elif tag == "form":
            self.form_actions.append(a.get("action", ""))
        elif tag == "iframe":
            style = a.get("style", "").replace(" ", "").lower()
            if a.get("width") in ("0", "1") or a.get("height") in ("0", "1") or "display:none" in style:
                self.iframes_hidden += 1
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = a.get("content", "")
        elif tag == "script":
            self._in_script = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif self._in_script:
            self.scripts.append(data)
        elif len(self.text) < 400:
            self.text.append(data)


def certificate_info(host: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": e.verify_message or str(e)}
    except (OSError, ssl.SSLError) as e:
        return {"valid": None, "error": str(e)}
    issuer = dict(x[0] for x in cert.get("issuer", []))
    not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    return {"valid": True, "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
            "age_days": (now - not_before).days, "expires_in_days": (not_after - now).days}


def analyze_page(html: str, host: str) -> tuple[dict, list[Flag]]:
    """Read a page's HTML (scripts are never executed) and flag phishing signs."""
    p = _PageParser()
    try:
        p.feed(html[:MAX_PAGE])
    except Exception:          # malformed HTML is common on phishing pages; keep what was parsed
        pass
    flags: list[Flag] = []
    org = org_label(host) if host and not IP_HOST_RE.match(host) else ""
    visible = (p.title + " " + " ".join(p.text)).lower()
    impersonated = [b for b, real in BRANDS.items()
                    if re.search(rf"\b{re.escape(b)}\b", visible) and org not in real and b not in ("office365",)]
    if p.password_fields:
        if impersonated:
            flags.append(Flag("brand_login_page", "critical",
                              f"Login page that looks like {brand_name(impersonated[0])} but is hosted on {host}"))
        else:
            flags.append(Flag("login_form", "medium", "The page asks for a password"))
    elif impersonated and any(w in visible for w in ("sign in", "log in", "verify", "password", "account")):
        flags.append(Flag("brand_impersonation", "high", f"Uses the {brand_name(impersonated[0])} name on {host}"))
    for action in p.form_actions:
        target = (urllib.parse.urlparse(action).hostname or "").lower()
        if target and org and org_label(target) != org and p.password_fields:
            flags.append(Flag("form_posts_elsewhere", "high", f"The login form sends what you type to {target}"))
            break
    if p.iframes_hidden:
        flags.append(Flag("hidden_iframe", "high", f"Contains {p.iframes_hidden} hidden frame(s) that load other content"))
    js = " ".join(p.scripts)
    if len(re.findall(r"\b(eval|atob|unescape|fromCharCode|document\.write)\s*\(", js)) >= 3 or \
            re.search(r"[A-Za-z0-9+/=]{800,}", js):
        flags.append(Flag("obfuscated_script", "high", "Contains scrambled code, often used to hide malicious scripts"))
    if p.meta_refresh and "url=" in p.meta_refresh.lower():
        flags.append(Flag("auto_redirect", "medium", "Automatically sends you to another page"))
    info = {"title": p.title.strip()[:200], "login_form": bool(p.password_fields),
            "brands_mentioned": impersonated[:3]}
    return info, flags


def live_check(rep: WebsiteReport) -> None:
    handler = _Redirects()
    opener = urllib.request.build_opener(handler)
    req = urllib.request.Request(rep.url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            rep.final_url = resp.geturl()
            ctype = resp.headers.get("Content-Type", "").lower()
            disp = resp.headers.get("Content-Disposition", "").lower()
            body = resp.read(MAX_PAGE)
    except urllib.error.HTTPError as e:
        rep.final_url = e.geturl() or rep.url
        rep.redirects = handler.chain
        rep.page = {"status": e.code}
        if e.code in (404, 410):
            rep.flags.append(Flag("page_missing", "low", f"The page no longer exists (HTTP {e.code}); phishing pages are often taken down"))
        return
    except (OSError, ValueError) as e:
        rep.page = {"error": f"Could not open the site: {getattr(e, 'reason', e)}"}
        return
    rep.live_checked = True
    rep.redirects = handler.chain
    final_host = (urllib.parse.urlparse(rep.final_url).hostname or "").lower()
    start_host = (urllib.parse.urlparse(rep.url).hostname or "").lower()
    if rep.redirects and final_host and org_label(final_host) != org_label(start_host or final_host):
        rep.flags.append(Flag("redirects_elsewhere", "medium", f"The link redirects to a different site: {final_host}"))
        rep.flags += [f for f in static_checks(rep.final_url) if f.rule not in ("no_https",)]
    if any(t in ctype for t in DOWNLOAD_TYPES) or re.search(r"\.(exe|scr|msi|bat|js|vbs|iso|apk)\b", disp):
        rep.flags.append(Flag("drive_by_download", "critical", "Opening the link immediately downloads a program"))
    if "html" in ctype or body[:200].lstrip().lower().startswith((b"<!doctype", b"<html")):
        charset = re.search(r"charset=([\w-]+)", ctype)
        html = body.decode(charset.group(1) if charset else "utf-8", "replace")
        rep.page, page_flags = analyze_page(html, final_host)
        rep.flags += page_flags
    if final_host and urllib.parse.urlparse(rep.final_url).scheme == "https" and not IP_HOST_RE.match(final_host):
        rep.certificate = certificate_info(final_host)
        if rep.certificate.get("valid") is False:
            rep.flags.append(Flag("invalid_certificate", "high", f"The security certificate is not valid: {rep.certificate.get('error', '')}"))
        elif rep.certificate.get("valid") and rep.certificate.get("age_days", 99) < 3:
            rep.flags.append(Flag("new_certificate", "low", "The security certificate was issued in the last few days"))


# ---------- 4. reputation lists ----------
def reputation(url: str) -> dict:
    """Ask the configured threat-intelligence services about a URL."""
    out: dict = {}
    vt_key = os.environ.get("PHISHGUARD_VT_API_KEY", "").strip()
    if vt_key:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        req = urllib.request.Request(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                                     headers={"x-apikey": vt_key, "accept": "application/json"})
        try:
            stats = _get_json(req)["data"]["attributes"]["last_analysis_stats"]
            out["virustotal"] = {"status": "found", "malicious": int(stats.get("malicious", 0)),
                                 "suspicious": int(stats.get("suspicious", 0)),
                                 "engines": sum(int(v) for v in stats.values())}
        except urllib.error.HTTPError as e:
            out["virustotal"] = {"status": "unknown"} if e.code == 404 else {"status": "error", "error": f"HTTP {e.code}"}
        except (OSError, ValueError, KeyError) as e:
            out["virustotal"] = {"status": "error", "error": str(e)}
    gsb_key = os.environ.get("PHISHGUARD_GSB_API_KEY", "").strip()
    if gsb_key:
        payload = {"client": {"clientId": "phishguard", "clientVersion": "1.0"},
                   "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                                  "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                                  "threatEntries": [{"url": url}]}}
        req = urllib.request.Request(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={gsb_key}",
                                     data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
        try:
            matches = _get_json(req).get("matches", [])
            out["safe_browsing"] = {"status": "found" if matches else "clean",
                                    "threats": sorted({m.get("threatType", "") for m in matches})}
        except (OSError, ValueError) as e:
            out["safe_browsing"] = {"status": "error", "error": str(e)}
    uh_key = os.environ.get("PHISHGUARD_URLHAUS_KEY", "").strip()
    if uh_key:
        req = urllib.request.Request("https://urlhaus-api.abuse.ch/v1/url/", data=urllib.parse.urlencode({"url": url}).encode(),
                                     headers={"Auth-Key": uh_key})
        try:
            data = _get_json(req)
            out["urlhaus"] = {"status": "found" if data.get("query_status") == "ok" else "clean",
                              "threat": data.get("threat", ""), "online": data.get("url_status") == "online"}
        except (OSError, ValueError) as e:
            out["urlhaus"] = {"status": "error", "error": str(e)}
    return out


def reputation_flags(rep_data: dict) -> list[Flag]:
    flags = []
    vt = rep_data.get("virustotal", {})
    if vt.get("malicious", 0) >= 2:
        flags.append(Flag("vt_url_malicious", "critical", f"{vt['malicious']} of {vt['engines']} security vendors flag this site as dangerous (VirusTotal)"))
    elif vt.get("malicious", 0) or vt.get("suspicious", 0):
        flags.append(Flag("vt_url_suspicious", "high", "Some security vendors flag this site (VirusTotal)"))
    gsb = rep_data.get("safe_browsing", {})
    if gsb.get("status") == "found":
        flags.append(Flag("safe_browsing_hit", "critical", "Google Safe Browsing lists this site as " + ", ".join(gsb["threats"]).replace("_", " ").lower()))
    uh = rep_data.get("urlhaus", {})
    if uh.get("status") == "found":
        flags.append(Flag("urlhaus_hit", "critical", f"Listed on URLhaus as a malware site ({uh.get('threat') or 'malware'})"))
    return flags


def reputation_enabled() -> dict:
    return {k: bool(os.environ.get(v, "").strip()) for k, v in
            (("virustotal", "PHISHGUARD_VT_API_KEY"), ("safe_browsing", "PHISHGUARD_GSB_API_KEY"), ("urlhaus", "PHISHGUARD_URLHAUS_KEY"))}


# ---------- public API ----------
def check(url: str, live: bool = True, lookups: bool = True) -> WebsiteReport:
    url = normalize(url)
    rep = WebsiteReport(url=url, final_url=url)
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    rep.domain = registrable_domain(host) if host and not IP_HOST_RE.match(host) else host
    rep.flags = static_checks(url)
    if any(f.rule == "script_url" for f in rep.flags):
        live = lookups = False
    if lookups:
        rep.domain_age_days = domain_age_days(host)
        if rep.domain_age_days is not None:
            if rep.domain_age_days < 30:
                rep.flags.append(Flag("new_domain", "high", f"The website was registered only {rep.domain_age_days} day(s) ago"))
            elif rep.domain_age_days < 180:
                rep.flags.append(Flag("young_domain", "low", f"The website is less than 6 months old ({rep.domain_age_days} days)"))
        rep.reputation = reputation(url)
        rep.flags += reputation_flags(rep.reputation)
    if live:
        live_check(rep)
    sev = {f.severity for f in rep.flags}
    rep.score = rules.rule_score(rep.flags)
    rep.verdict = "Dangerous" if "critical" in sev or rep.score >= 0.75 else \
        "Suspicious" if "high" in sev or rep.score >= 0.35 else "Safe"
    rep.actions = actions_for(rep)
    return rep


def actions_for(rep: WebsiteReport) -> list[str]:
    names = {f.rule for f in rep.flags}
    if rep.verdict == "Dangerous":
        acts = ["Don't open this website, and don't enter any passwords or card details on it."]
        if "drive_by_download" in names:
            acts.append("If a file downloaded, delete it without opening it and run an antivirus scan.")
        if names & {"brand_login_page", "login_bait_url", "form_posts_elsewhere", "lookalike_domain"}:
            acts.append("If you already typed a password there, change it now on the real website and turn on two-step verification.")
        acts.append("If you entered card or bank details, call your bank straight away.")
        acts.append("Report the link to your IT or security team.")
        return acts
    if rep.verdict == "Suspicious":
        return ["Don't log in through this link. Type the company's real address yourself instead.",
                "Only continue if you trust where the link came from."]
    return ["No warning signs found. Still check the address bar before entering a password."]
