"""
Trusted-sender check: lowers the risk of genuine notifications from big
providers (a Google security alert, a PayPal receipt) that the AI model
can mistake for phishing because they use the same words ("sign in",
"your account", "security").

An email counts as a trusted notification only when ALL of these hold:
  1. The sender address is on a domain that publishes a strict DMARC policy,
     so mail servers reject forged mail from it (Gmail, Outlook and Yahoo
     enforce this). In a raw .eml file the DMARC/DKIM result must also pass.
  2. Every link goes to that provider or another provider on the same list.
  3. It is not a "someone shared a file with you" notice: those come from
     the provider's real address but the shared file itself can be a scam.
  4. No critical red flag and no look-alike / disguised-file red flag.

A trusted email is capped at 10% risk (Safe), or at 55% (Suspicious) if it
still has a high-severity red flag. The verdict says why.

Any other company (a job site, a bank, a shop) can count as a *verified sender*
when ALL of these hold:
  1. DMARC passed: the email really comes from the domain in the From address.
  2. That domain is not a free-mail service (anyone can open a Gmail account).
  3. The domain was registered at least a year ago (scam domains are new).
  4. Every link goes to that company, a brand named in the sender address, or
     a known provider / mailing service.
  5. No share notice, and no high, critical or look-alike red flag.
A verified sender is capped at 30% risk (Safe).
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from .rules import GENUINE_ORGS, IP_HOST_RE, extract_urls, org_label, unwrap_redirect

# Provider domains with strict DMARC (reject / quarantine): forged mail from them is blocked.
TRUSTED_SENDER_DOMAINS = {
    "google.com": "Google", "youtube.com": "YouTube", "microsoft.com": "Microsoft", "linkedin.com": "LinkedIn",
    "paypal.com": "PayPal", "apple.com": "Apple", "amazon.com": "Amazon", "github.com": "GitHub",
    "dropbox.com": "Dropbox", "facebookmail.com": "Facebook", "instagram.com": "Instagram",
    "netflix.com": "Netflix", "x.com": "X", "twitter.com": "X", "slack.com": "Slack", "zoom.us": "Zoom",
    "anthropic.com": "Anthropic", "claude.com": "Claude", "openai.com": "OpenAI",
}
TRUSTED_LINK_ORGS = ({org_label(d) for d in TRUSTED_SENDER_DOMAINS} | GENUINE_ORGS |
                     {"googleblog", "withgoogle", "appleid", "facebook", "whatsapp", "claude", "chatgpt"})
# Short or secondary domains the providers themselves use in their emails (matched exactly).
TRUSTED_LINK_DOMAINS = {"live.com", "outlook.com", "office.com", "microsoft365.com", "aka.ms", "c.gle", "g.co",
                        "goo.gle", "youtu.be", "lnkd.in", "fb.com", "fb.me", "t.co", "apple.co", "amzn.to"}
# Mailing and recruiting services that send email on behalf of companies.
SERVICE_ORGS = {"sendgrid", "mailchimp", "list-manage", "mcusercontent", "hubspot", "hubspotlinks", "hs-sites",
                "exacttarget", "salesforce", "marketo", "mktoweb", "successfactors", "jobs2web", "sparkpost",
                "mailgun", "mandrillapp", "useplunk", "resend", "postmarkapp", "customeriomail", "intercom", "loops", "constantcontact", "zendesk", "freshdesk", "workday", "myworkdayjobs",
                "greenhouse", "lever", "smartrecruiters", "taleo", "oracle", "unsubscribe"}
FREE_MAIL = {"gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com",
             "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com"}
SHARE_NOTICE_RE = re.compile(
    r"\b(shared (a |an )?(document|file|folder|spreadsheet|presentation|link)|has shared|shared with you|"
    r"invited you to (edit|view|comment)|wants to share)\b", re.IGNORECASE)
BLOCKING_RULES = {"lookalike_domain", "punycode_domain", "obfuscated_link", "ip_address_link", "display_name_spoof",
                  "double_extension", "rtlo_filename", "executable_attachment", "disk_image", "risky_attachment"}
SECOND_LEVEL = {"com", "co", "net", "org", "gov", "edu", "ac"}

SAFE_CAP = 0.10
SUSPICIOUS_CAP = 0.55
VERIFIED_CAP = 0.30
MIN_SENDER_AGE_DAYS = 365


def registrable(host: str) -> str:
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _flag(f, key):
    return f[key] if isinstance(f, dict) else getattr(f, key)


def link_hosts(text: str) -> list[str] | None:
    """Hosts of every link (redirect wrappers removed), or None if a link is an IP address or unreadable."""
    hosts = []
    for url in extract_urls(text or ""):
        host = (urlparse(unwrap_redirect(url)).hostname or "").lower()
        if not host or IP_HOST_RE.match(host):
            return None
        hosts.append(host)
    return hosts


def _known_link(host: str, sender_org: str) -> bool:
    return (org_label(host) in TRUSTED_LINK_ORGS or registrable(host) in TRUSTED_LINK_DOMAINS
            or org_label(host) == sender_org)


def sender_domain(from_address: str) -> str:
    address = (from_address or "").strip().lower()
    return registrable(address.rsplit("@", 1)[1]) if "@" in address else ""


def needs_age(from_address: str, text: str, flags, dmarc_pass: bool) -> bool:
    """True if a verified-sender check is possible and only the domain age is missing (saves a lookup)."""
    domain = sender_domain(from_address)
    if not domain or not dmarc_pass or domain in TRUSTED_SENDER_DOMAINS or domain in FREE_MAIL:
        return False
    return _verified_links(from_address, "", text, flags) is not None


def _verified_links(from_address: str, from_name: str, text: str, flags):
    rules = {_flag(f, "rule") for f in flags}
    severities = {_flag(f, "severity") for f in flags}
    if severities & {"critical", "high"} or rules & BLOCKING_RULES or SHARE_NOTICE_RE.search(text or ""):
        return None
    hosts = link_hosts(text)
    if hosts is None:
        return None
    domain = sender_domain(from_address)
    sender_org = org_label(domain)
    named = re.sub(r"[^a-z0-9]", "", ((from_address or "").split("@")[0] + " " + (from_name or "")).lower())
    for host in hosts:
        org = org_label(host)
        if _known_link(host, sender_org) or org in SERVICE_ORGS or (len(org) >= 3 and org in named):
            continue
        return None
    return hosts


def check(from_address: str, text: str, flags, auth_ok: bool, dmarc_pass: bool = False,
          sender_age_days: int | None = None, from_name: str = "") -> dict | None:
    """Return {"level", "domain", "provider", "note"} for a trusted or verified sender, else None."""
    domain = sender_domain(from_address)
    if not domain:
        return None
    provider = TRUSTED_SENDER_DOMAINS.get(domain)
    if provider:
        if not auth_ok or SHARE_NOTICE_RE.search(text or ""):
            return None
        if any(_flag(f, "severity") == "critical" for f in flags) or {_flag(f, "rule") for f in flags} & BLOCKING_RULES:
            return None
        hosts = link_hosts(text)
        if hosts is None or not all(_known_link(h, org_label(domain)) for h in hosts):
            return None
        return {"level": "provider", "domain": domain, "provider": provider,
                "note": f"Sent from {domain}, which blocks forged email, and every link goes to a known provider."}
    if (not dmarc_pass or domain in FREE_MAIL or sender_age_days is None
            or sender_age_days < MIN_SENDER_AGE_DAYS):
        return None
    if _verified_links(from_address, from_name, text, flags) is None:
        return None
    years = sender_age_days // 365
    return {"level": "verified", "domain": domain, "provider": f"{from_name} ({domain})" if from_name else domain, "age_days": sender_age_days,
            "note": f"This email passed DMARC, so it really comes from {domain} (registered {years} year"
                    f"{'s' if years != 1 else ''} ago), and every link goes to that company or a known service."}


def cap(score: float, flags, level: str = "provider") -> float:
    if level == "verified":
        return min(score, VERIFIED_CAP)
    high = any(_flag(f, "severity") == "high" for f in flags)
    return min(score, SUSPICIOUS_CAP if high else SAFE_CAP)
