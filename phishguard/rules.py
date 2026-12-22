"""
Rule-based phishing indicators.

These are the checks a SOC analyst runs by hand when triaging a suspicious
email. They complement the ML model: the model learns word patterns, the
rules catch technical tricks (raw-IP links, URL shorteners, risky files).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlparse

URGENCY_TERMS = (
    "urgent", "immediately", "act now", "within 24 hours", "account suspended",
    "account locked", "verify your account", "confirm your", "unusual activity",
    "final notice", "limited time",
    # the same warning signs in Portuguese, Spanish, German, French, Dutch and Arabic
    "urgente", "imediatamente", "verifique sua", "sua conta foi", "bloqueada", "suspensa", "verifique su",
    "su cuenta ha sido", "suspendida", "dringend", "sofort", "bestätigen sie", "ihr konto wurde", "gesperrt",
    "aktualisieren sie", "immédiatement", "votre compte a été", "suspendu", "vérifiez votre", "onmiddellijk",
    "uw account is", "geblokkeerd", "bevestig uw", "عاجل", "فورا", "فوراً", "تم تعليق حسابك",
    "تحقق من حسابك", "تأكيد حسابك",
)
CREDENTIAL_TERMS = (
    "password", "login", "log in", "sign in", "ssn", "social security",
    "bank account", "credit card", "pin",
    "senha", "acesse sua conta", "contraseña", "inicie sesión", "passwort", "kennwort", "zugangsdaten",
    "mot de passe", "connectez-vous", "identifiants", "wachtwoord", "inloggen", "كلمة المرور", "كلمة السر",
    "تسجيل الدخول",
)
REWARD_TERMS = ("winner", "you have won", "prize", "lottery", "free gift", "claim your")

# Business Email Compromise (CEO fraud): a fake manager asks for money and secrecy.
PAYMENT_TERMS = (
    "gift card", "gift cards", "itunes card", "google play card", "steam card", "send me the codes",
    "scratch the back", "wire transfer", "bank transfer", "transfer the funds", "transfer funds",
    "make a payment", "urgent payment", "change of bank details", "new bank details", "update the bank details",
)
SECRECY_TERMS = (
    "keep this between us", "between us", "keep it confidential", "keep this confidential",
    "don't tell", "do not tell", "keep this quiet", "don't mention", "do not mention", "discreet",
)
UNAVAILABLE_TERMS = (
    "in a meeting", "can't talk", "cannot talk", "can't take calls", "can't call", "unable to call",
    "travelling", "traveling", "on a flight", "don't call", "do not call", "reply by email only",
)

# Money scams that need no fake link: payment diversion, advance fee, crypto "doubling".
BANK_CHANGE_TERMS = (
    "bank account has changed", "bank details have changed", "account details have changed", "bank account changed",
    "changed our bank", "new bank account", "new account details", "new bank details", "change of bank details",
    "updated bank details", "new iban",
)
MONEY_MOVE_TERMS = ("invoice", "payment", "wire transfer", "bank transfer", "transfer", "iban", "outstanding")
FEE_TERMS = (
    "processing fee", "release fee", "clearance fee", "transfer fee", "handling fee", "delivery fee for your prize",
    "send the fee", "pay the fee", "small fee", "administration fee",
)
CRYPTO_TERMS = ("bitcoin", "btc", "crypto", "cryptocurrency", "usdt", "ethereum", "eth wallet", "wallet")
DOUBLING_TERMS = ("double your", "receive double", "doubled within", "get double", "guaranteed returns", "guaranteed profit", "2x your",
                  "multiply your", "risk-free profit")
SENSITIVE_TERMS = ("passport number", "passport copy", "cvv", "card number", "full card details", "bank account number",
                   "pin code", "national id number")
SEND_TERMS = ("send", "reply with", "provide", "email us")
WARNING_TERMS = ("never share", "never send", "do not share", "don't share", "do not send", "don't send",
                 "will never ask", "never ask")

# Invisible characters inside words (U\u200bpgra\u200bded) hide scam words from filters.
HIDDEN_CHARS_RE = re.compile(r"[^\W\d_][\u200b-\u200d\u2060\ufeff\u034f\U000e0000-\U000e01ef]+[^\W\d_]")

# Callback scams: no link, just "call this number to cancel the charge".
PHONE_RE = re.compile(r"(?<![\w/])\+?\(?\d{1,4}\)?(?:[ .-]?\(?\d{2,4}\)?){2,4}(?![\w/])")
CHARGE_TERMS = ("renewed", "renewal", "has been charged", "will be charged", "been debited", "subscription",
                "auto-renew", "your order", "purchase of", "invoice")
DISPUTE_TERMS = ("to cancel", "cancel this", "cancel the", "dispute", "did not authorize", "didn't authorize",
                 "not authorized", "unauthorized", "did not make", "didn't make", "for a refund", "request a refund")
CALL_TERMS = ("call us", "call our", "call this number", "call the number", "call now", "call immediately",
              "call our billing", "call our support", "contact us at", "helpline", "toll free", "toll-free")
# Sextortion: "I hacked your device, pay in Bitcoin or I share the video".
EXTORTION_TERMS = ("i hacked", "hacked your", "access to your device", "access to your computer", "recorded you",
                   "your webcam", "through your camera", "compromising video", "intimate video", "i have a video",
                   "send it to your contacts", "send to all your contacts", "share the video", "your contacts will")
EXTORTION_PAY = ("bitcoin", "btc", "wallet", "pay", "payment", "usdt")
# Fake file-share notices and QR-code lures.
SHARE_RE = re.compile(r"\b(shared (a |an )?(document|file|folder|spreadsheet|presentation|link)|has shared|shared with you|"
                      r"invited you to (edit|view|comment)|wants to share)\b", re.IGNORECASE)
SHARE_ORGS = {"google", "microsoft", "sharepoint", "onedrive", "live", "office", "dropbox", "box", "wetransfer",
              "docusign", "adobe", "figma", "canva", "notion", "slack", "atlassian", "zoho", "icloud", "apple",
              "googleusercontent", "1drv", "github", "miro"}
QR_TERMS = ("scan the qr", "scan this qr", "scan the code", "scan this code", "qr code below", "qr code above",
            "attached qr", "scan the attached", "scan with your phone", "scan it with your phone")
OAUTH_SCOPE_RE = re.compile(r"scope=[^&#]*(mail\.|files\.|contacts\.|offline_access|mail\.google\.com|"
                            r"auth/gmail|auth/drive|user\.readwrite)", re.IGNORECASE)
OAUTH_RE = re.compile(r"/oauth2?/(v2\.0/)?authori[sz]e|/o/oauth2/", re.IGNORECASE)

# Brands often impersonated in links, with their real organisation names.
BRANDS = {
    "paypal": ("paypal",), "microsoft": ("microsoft", "live", "office"), "office365": ("microsoft", "office"),
    "outlook": ("outlook", "microsoft", "live"), "apple": ("apple", "icloud"), "icloud": ("icloud", "apple"),
    "amazon": ("amazon",), "google": ("google",), "gmail": ("google", "gmail"), "netflix": ("netflix",),
    "linkedin": ("linkedin",), "facebook": ("facebook",), "instagram": ("instagram",), "whatsapp": ("whatsapp",),
    "dhl": ("dhl",), "fedex": ("fedex",), "aramex": ("aramex",),
    "qnb": ("qnb",), "ooredoo": ("ooredoo",), "vodafone": ("vodafone",), "mannai": ("mannai",),
}
# Genuine domains owned by those brands that don't match the brand name exactly.
GENUINE_ORGS = {
    "microsoftonline", "office365", "sharepoint", "onedrive", "windows", "azure", "msn", "bing", "skype",
    "googleusercontent", "googleapis", "gstatic", "googlemail", "youtube", "doubleclick",
    "licdn", "fbcdn", "amazonaws", "cloudfront", "awstrack", "paypalobjects", "icloud-content",
    "facebookmail", "amazonses", "microsoftstoreemail", "paypal-communication", "linkedinmail", "applemusic",
}
BRAND_NAMES = {"paypal": "PayPal", "qnb": "QNB", "dhl": "DHL", "linkedin": "LinkedIn", "whatsapp": "WhatsApp",
               "icloud": "iCloud", "office365": "Office 365", "fedex": "FedEx"}


def brand_name(brand: str) -> str:
    return BRAND_NAMES.get(brand, brand.title())


LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
SECOND_LEVEL = {"com", "co", "net", "org", "gov", "edu", "ac"}

URL_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy")
RISKY_EXTENSIONS = ("exe", "scr", "js", "vbs", "bat", "cmd", "jar", "iso", "zip", "rar", "docm", "xlsm")

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
FILE_RE = re.compile(r"\b[\w\-]+\.(" + "|".join(RISKY_EXTENSIONS) + r")\b", re.IGNORECASE)


@dataclass(frozen=True)
class Flag:
    """One red flag found in an email."""
    rule: str
    severity: str          # "low" | "medium" | "high"
    detail: str


# "critical" is reserved for combinations that are almost never legitimate.
SEVERITY_POINTS = {"low": 1, "medium": 2, "high": 3, "critical": 8}


def org_label(domain: str) -> str:
    """The organisation part of a domain: mail.paypal.com -> paypal, qnb.com.qa -> qnb."""
    labels = domain.lower().strip(".").split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return labels[-3]
    return labels[-2] if len(labels) >= 2 else domain.lower()


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_brand(host: str) -> str | None:
    """Return the brand a domain is pretending to be, or None if it looks genuine.

    Catches brand words inside a different domain (paypal-secure-login.com),
    typos (paypai.com) and digit swaps (micros0ft.com).
    """
    if not host or IP_HOST_RE.match(host):
        return None
    org = org_label(host)
    if org in GENUINE_ORGS or any(org in real for real in BRANDS.values()):
        return None                                       # a genuine domain
    plain = org.translate(LEET)
    tokens = {t.translate(LEET) for t in re.split(r"[.-]", host.lower()) if t}
    org_tokens = {t.translate(LEET) for t in org.split("-") if t}
    for brand in BRANDS:
        if brand in tokens:
            return brand                                  # paypal-secure.com, paypal.evil.com, qnb-verify.com
        if len(brand) >= 5 and any(t.startswith(brand) for t in org_tokens):
            return brand                                  # paypalsecure.com (a longer word only counts in the domain
                                                          # itself: applecore.lockergnome.com is not Apple)
        if len(brand) >= 5 and _edit_distance(plain, brand) <= 1:
            return brand                                  # one letter off: paypai.com, micros0ft.com
    return None


def extract_urls(text: str) -> list[str]:
    return URL_RE.findall(text)


def _find_terms(text: str, terms: tuple[str, ...]) -> list[str]:
    low = text.lower()
    return [t for t in terms if re.search(r"\b" + re.escape(t) + r"\b", low)]


def unwrap_redirect(url: str) -> str:
    """Gmail and Outlook wrap links (google.com/url?q=REAL, ...safelinks.protection.outlook.com/?url=REAL).
    Check the real destination, not the wrapper."""
    try:
        p = urlparse(url)
    except ValueError:
        return url
    host = (p.hostname or "").lower()
    query = parse_qs(p.query)
    target = None
    if re.search(r"(^|\.)google\.[a-z.]+$", host) and p.path == "/url":
        target = (query.get("q") or query.get("url") or [None])[0]
    elif host.endswith("safelinks.protection.outlook.com"):
        target = (query.get("url") or [None])[0]
    return target if target and target.lower().startswith(("http://", "https://")) else url


def check_url(url: str) -> list[Flag]:
    flags: list[Flag] = []
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    if IP_HOST_RE.match(host):
        flags.append(Flag("ip_address_link", "high", f"Link points to a raw IP address: {url}"))
    if "@" in parsed.netloc:
        flags.append(Flag("obfuscated_link", "high", f"'@' in link hides the real destination: {url}"))
    if any(host == s or host.endswith("." + s) for s in URL_SHORTENERS):
        flags.append(Flag("url_shortener", "medium", f"Shortened link hides the destination: {url}"))
    if parsed.scheme == "http":
        flags.append(Flag("no_https", "low", f"Link is not encrypted (HTTP): {url}"))
    if (host.count("-") >= 3 or host.count(".") >= 4) and org_label(host) not in GENUINE_ORGS:
        flags.append(Flag("suspicious_domain", "medium", f"Unusually complex domain name: {host}"))
    if "xn--" in host:
        flags.append(Flag("punycode_domain", "high", f"Look-alike (punycode) domain: {host}"))
    elif brand := lookalike_brand(host):
        flags.append(Flag("lookalike_domain", "high", f"Link pretends to be {brand_name(brand)} but goes to {host}"))
    return flags


def analyze(text: str) -> list[Flag]:
    """Run every rule against an email and return the red flags found."""
    flags: list[Flag] = []

    if found := _find_terms(text, URGENCY_TERMS):
        flags.append(Flag("urgency", "medium", "Pressure language: " + ", ".join(found)))
    if found := _find_terms(text, CREDENTIAL_TERMS):
        flags.append(Flag("credential_request", "medium", "Asks about credentials: " + ", ".join(found)))
    if found := _find_terms(text, REWARD_TERMS):
        flags.append(Flag("reward_bait", "medium", "Too-good-to-be-true offer: " + ", ".join(found)))

    for url in extract_urls(text):
        flags.extend(check_url(unwrap_redirect(url)))

    flags.extend(check_ceo_fraud(text))
    flags.extend(check_money_scams(text))
    flags.extend(check_other_scams(text))
    if len(HIDDEN_CHARS_RE.findall(text)) >= 3:
        flags.append(Flag("hidden_characters", "high", "Invisible characters are hidden inside words, a trick to slip "
                          "scam words past spam filters"))

    files = sorted({m.group(0) for m in FILE_RE.finditer(text)})
    if files:
        flags.append(Flag("risky_attachment", "medium", "Risky file type mentioned: " + ", ".join(files)))

    return flags


def check_ceo_fraud(text: str) -> list[Flag]:
    """Business Email Compromise: money request + secrecy and/or 'I can't talk right now'."""
    payment = _find_terms(text, PAYMENT_TERMS)
    if not payment:
        return []
    secrecy = _find_terms(text, SECRECY_TERMS)
    away = _find_terms(text, UNAVAILABLE_TERMS)
    signs = [f"money request ({', '.join(payment)})"]
    if secrecy:
        signs.append(f"secrecy ({', '.join(secrecy)})")
    if away:
        signs.append(f"sender can't be reached ({', '.join(away)})")
    if secrecy and away:
        return [Flag("ceo_fraud", "critical", "Classic CEO-fraud pattern: " + "; ".join(signs) +
                     ". Confirm by phone before doing anything.")]
    if secrecy or away:
        return [Flag("ceo_fraud", "high", "Possible CEO fraud: " + "; ".join(signs))]
    return [Flag("payment_request", "medium", "Asks for a payment or gift cards: " + ", ".join(payment))]


def _near(text: str, terms, others, window: int = 80) -> list[str]:
    """Terms that appear within `window` characters of one of `others` (e.g. "send" near "card number")."""
    low = text.lower()
    near = []
    for t in terms:
        for m in re.finditer(r"\b" + re.escape(t) + r"\b", low):
            ctx = low[max(0, m.start() - window): m.end() + window]
            if any(re.search(r"\b" + re.escape(o) + r"\b", ctx) for o in others):
                near.append(t)
                break
    return near


def check_money_scams(text: str) -> list[Flag]:
    """Scams that ask for money or data directly, with no fake link to catch."""
    flags = []
    if (change := _find_terms(text, BANK_CHANGE_TERMS)) and _find_terms(text, MONEY_MOVE_TERMS):
        flags.append(Flag("payment_diversion", "high", "Says the bank details changed and asks for a payment: "
                          + ", ".join(change) + ". Call the company on a number you already know before paying."))
    if (reward := _find_terms(text, REWARD_TERMS)) and (fee := _find_terms(text, FEE_TERMS)):
        flags.append(Flag("advance_fee", "high", "Promises a prize but asks you to pay first: "
                          + ", ".join(reward + fee)))
    if (coin := _find_terms(text, CRYPTO_TERMS)) and (double := _find_terms(text, DOUBLING_TERMS)):
        flags.append(Flag("crypto_scam", "high", "Crypto 'doubling' or guaranteed-profit offer: "
                          + ", ".join(coin + double)))
    if (data := _near(text, SENSITIVE_TERMS, SEND_TERMS)) and not _find_terms(text, WARNING_TERMS):
        flags.append(Flag("sensitive_data_request", "high", "Asks you to send private details: " + ", ".join(data)))
    return flags


def check_other_scams(text: str) -> list[Flag]:
    """Callback scams, sextortion, fake file shares, QR-code lures and app-permission (OAuth) links."""
    flags = []
    if (PHONE_RE.search(text) and _find_terms(text, CHARGE_TERMS) and _find_terms(text, DISPUTE_TERMS)
            and _find_terms(text, CALL_TERMS)):
        flags.append(Flag("callback_scam", "high", "Says you were charged and asks you to call a phone number to cancel. "
                          "Scammers answer that number. Check the charge in your real account instead."))
    if (threat := _find_terms(text, EXTORTION_TERMS)) and _find_terms(text, EXTORTION_PAY):
        flags.append(Flag("extortion", "critical", "Threatens you and asks for money: " + ", ".join(threat) +
                          ". This is a mass scam: they have no video. Do not pay or reply."))
    if SHARE_RE.search(text):
        odd = sorted({h for h in (urlparse(unwrap_redirect(u)).hostname or "" for u in extract_urls(text))
                      if h and org_label(h) not in SHARE_ORGS})
        if odd:
            flags.append(Flag("fake_share", "medium", "Says a file was shared with you, but the link goes to " +
                              ", ".join(odd[:3]) + ", not a file-sharing service"))
    if found := _find_terms(text, QR_TERMS):
        flags.append(Flag("qr_lure", "medium", "Asks you to scan a QR code (" + ", ".join(found) +
                          "). QR codes hide where a link really goes."))
    oauth = [u for u in extract_urls(text) if OAUTH_RE.search(u)]
    if oauth:
        broad = any(OAUTH_SCOPE_RE.search(unquote(u)) for u in oauth)
        flags.append(Flag("oauth_consent", "high" if broad else "medium",
                          ("A link asks you to let an unknown app read your email or files. " if broad else
                           "A link asks you to give an app access to your account. ") +
                          "Only approve apps you installed yourself."))
    return flags


def rule_score(flags: list[Flag]) -> float:
    """Turn flags into a 0..1 risk score (8+ points = maximum)."""
    points = sum(SEVERITY_POINTS[f.severity] for f in flags)
    return min(points / 8.0, 1.0)
