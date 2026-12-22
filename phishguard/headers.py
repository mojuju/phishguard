"""
Email header analysis: checks who really sent the email.

Phishing emails often look fine in the body but give themselves away in the
headers. This module reads a raw email (.eml file or "Show original" text)
and checks:

  * SPF / DKIM / DMARC results  - did the sender's domain authorise this email?
  * From vs Reply-To            - replies secretly going to another address?
  * From vs Return-Path         - bounce address on a different domain?
  * Display-name impersonation  - "PayPal Security" sent from a random domain?
  * Free-mail impersonation     - "IT Support Team" sent from a Gmail account?

Standard library only (`email` package).
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from email import message_from_string, policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr

from .rules import Flag, org_label as _org_label

HEADER_LINE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*:\s", re.MULTILINE)
KEY_HEADERS = ("from:", "subject:", "received:", "message-id:", "return-path:", "date:")
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
HREF_RE = re.compile(r"""href\s*=\s*["']?(https?://[^"'\s>]+)""", re.IGNORECASE)

FREE_MAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com",
}

# Brands commonly impersonated. Each maps to the domain words a real email would contain.
BRANDS = {
    "paypal": ("paypal",), "microsoft": ("microsoft", "office", "outlook", "live"),
    "office 365": ("microsoft", "office"), "apple": ("apple", "icloud"), "amazon": ("amazon",),
    "google": ("google", "gmail"), "netflix": ("netflix",), "dhl": ("dhl",), "fedex": ("fedex",),
    "linkedin": ("linkedin",), "facebook": ("facebook", "meta"), "instagram": ("instagram", "meta"),
    "qnb": ("qnb",), "ooredoo": ("ooredoo",), "vodafone": ("vodafone",), "mannai": ("mannai",),
}
ROLE_WORDS = ("support", "security", "helpdesk", "help desk", "it team", "it department",
              "administrator", "admin", "billing", "accounts", "service desk", "bank")


@dataclass
class HeaderReport:
    """What the headers say, shown in the app next to the red flags."""
    from_name: str = ""
    from_address: str = ""
    reply_to: str = ""
    return_path: str = ""
    subject: str = ""
    spf: str = "not found"
    dkim: str = "not found"
    dmarc: str = "not found"
    flags: list[Flag] = field(default_factory=list)


def looks_like_raw_email(text: str) -> bool:
    """True if the text starts with email headers (From:, Subject:, Received: ...)."""
    head = text.lstrip()[:5000].lower()
    first_block = head.split("\n\n", 1)[0]
    found = sum(1 for h in KEY_HEADERS if re.search(rf"^{h}", first_block, re.MULTILINE))
    return found >= 2 and bool(HEADER_LINE_RE.match(text.lstrip()))


def parse(raw: str) -> EmailMessage:
    return message_from_string(raw.lstrip(), policy=policy.default)


def body_text(msg: EmailMessage) -> str:
    """Subject + readable body (plain text preferred, HTML stripped otherwise)."""
    part = msg.get_body(preferencelist=("plain", "html"))
    body = ""
    if part is not None:
        try:
            body = part.get_content()
        except (LookupError, ValueError):
            body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if part.get_content_type() == "text/html":
            # "Click here" buttons hide the real address in href; keep those addresses so they get checked.
            hrefs = list(dict.fromkeys(html.unescape(h) for h in HREF_RE.findall(body)))
            body = html.unescape(TAG_RE.sub(" ", body))
            hidden = [h for h in hrefs if h not in body]
            if hidden:
                body += "\n\n" + "\n".join(hidden[:30])
    return f"{msg.get('Subject', '')}\n\n{body}".strip()


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(">").strip() if "@" in address else ""


def _same_org(d1: str, d2: str) -> bool:
    """mail.paypal.com and paypal.com count as the same organisation."""
    if not d1 or not d2:
        return True
    return _org_label(d1) == _org_label(d2)


def _auth_results(msg: EmailMessage) -> dict[str, str]:
    results = {}
    for header in msg.get_all("Authentication-Results", []) + msg.get_all("ARC-Authentication-Results", []):
        for mech, value in AUTH_RE.findall(str(header)):
            results.setdefault(mech.lower(), value.lower())
    if "spf" not in results and msg.get("Received-SPF"):
        results["spf"] = str(msg["Received-SPF"]).split()[0].lower()
    return results


def is_mailing_list(msg) -> bool:
    """A mailing list or newsletter (it says so in its headers)."""
    precedence = str(msg.get("Precedence", "")).strip().lower()
    return bool(msg.get("List-Id") or msg.get("List-Unsubscribe") or msg.get("List-Post") or precedence in ("list", "bulk"))


def analyze(msg: EmailMessage) -> HeaderReport:
    """Run every header check and return a report with red flags."""
    name, address = parseaddr(str(msg.get("From", "")))
    reply_to = ", ".join(a for _, a in getaddresses(msg.get_all("Reply-To", [])) if a)
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
    rep = HeaderReport(from_name=name, from_address=address, reply_to=reply_to,
                       return_path=return_path, subject=str(msg.get("Subject", "")))
    from_dom = _domain(address)

    # 1. SPF / DKIM / DMARC
    auth = _auth_results(msg)
    rep.spf, rep.dkim, rep.dmarc = (auth.get(k, "not found") for k in ("spf", "dkim", "dmarc"))
    for mech in ("spf", "dkim", "dmarc"):
        value = auth.get(mech)
        if value in ("fail", "permerror"):
            rep.flags.append(Flag(f"{mech}_fail", "high",
                                  f"{mech.upper()} check failed: the sending server is not authorised for {from_dom or 'this domain'}"))
        elif value in ("softfail", "temperror"):
            rep.flags.append(Flag(f"{mech}_fail", "medium", f"{mech.upper()} result is '{value}' (weak authentication)"))
    if auth and all(auth.get(m) in (None, "none", "neutral") for m in ("spf", "dkim", "dmarc")):
        rep.flags.append(Flag("no_authentication", "low", "No SPF, DKIM or DMARC pass found for the sender"))

    # Mailing lists and newsletters set their own Reply-To / bounce address: not a warning sign there.
    is_list = is_mailing_list(msg)

    # 2. Reply-To on a different domain (strong sign only when replies go to a free personal account)
    for addr in (a.strip() for a in reply_to.split(",") if a.strip()):
        if not _same_org(from_dom, _domain(addr)) and not is_list:
            free_reply = _domain(addr) in FREE_MAIL and from_dom not in FREE_MAIL
            rep.flags.append(Flag("reply_to_mismatch", "high" if free_reply else "medium",
                                  f"Replies go to {addr}, not to the sender {address}"))

    # 3. Return-Path on a different domain
    if return_path and not _same_org(from_dom, _domain(return_path)) and not is_list:
        rep.flags.append(Flag("return_path_mismatch", "medium",
                              f"Bounce address {return_path} is on a different domain than {address}"))

    # 4. Display name claims a brand the domain doesn't match
    low_name = name.lower()
    org = _org_label(from_dom) if from_dom else ""
    for brand, words in BRANDS.items():
        if re.search(rf"\b{re.escape(brand)}\b", low_name) and org not in words:
            lookalike = any(w in from_dom for w in words)
            rep.flags.append(Flag("display_name_spoof", "high",
                                  f"Sender name says '{name}' but the email comes from "
                                  f"{'the look-alike domain ' if lookalike else ''}{from_dom or 'an unknown domain'}"))
            break

    # 4b. The sender's own domain imitates a brand (paypal-secure-mail.com)
    from .rules import lookalike_brand
    if from_dom and (brand := lookalike_brand(from_dom)):
        rep.flags.append(Flag("sender_lookalike", "high", f"The sender's domain {from_dom} imitates {brand.title()}"))

    # 5. Display name contains a different email address
    hidden = re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", name)
    if any(h.lower() != address.lower() and not _same_org(from_dom, _domain(h)) for h in hidden):
        rep.flags.append(Flag("display_name_spoof", "high",
                              f"Sender name shows {hidden[0]} but the real address is {address}"))

    # 6. Official-sounding name from a free email account
    if from_dom in FREE_MAIL and any(w in low_name for w in ROLE_WORDS):
        rep.flags.append(Flag("freemail_impersonation", "medium",
                              f"'{name}' sounds official but uses a free {from_dom} account"))

    # 7. "Re:" subject that isn't really a reply (makes a first contact look like an ongoing conversation)
    if (re.match(r"\s*re\s*:", rep.subject, re.IGNORECASE) and not msg.get("In-Reply-To") and not msg.get("References")
            and not is_list):
        rep.flags.append(Flag("fake_reply", "medium", "Subject starts with 'Re:' but this is not a reply to any of your emails"))

    return rep
