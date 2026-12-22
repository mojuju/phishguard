"""
"If it already happened" guide: what to do after clicking, typing a password,
opening a file or sending money because of a phishing email, file or website.

Each scenario is {"title": str, "steps": [str, ...]}. Only shown for risky results.
"""
from __future__ import annotations

import re

CLICKED = {
    "id": "clicked",
    "title": "I clicked the link",
    "steps": [
        "Close the page straight away. Don't type anything into it.",
        "If a file downloaded, delete it without opening it.",
        "Run a full antivirus scan (Windows Security > Virus & threat protection > Scan options > Full scan).",
        "If you typed anything into the page, follow the steps for passwords or card details below.",
    ],
}
PASSWORD = {
    "id": "password",
    "title": "I entered my password",
    "steps": [
        "Change that password now. Type the real website address yourself; don't use any link in the email.",
        "Change it on every other account where you used the same password.",
        "Turn on two-step verification for that account.",
        "Sign out all other devices (Google: Security > Your devices. Microsoft: Security > Sign out everywhere).",
        "Check your mail settings for forwarding rules or filters you didn't create, and delete them.",
        "Check your recovery email and phone number haven't been changed.",
    ],
}
CARD = {
    "id": "card",
    "title": "I gave my card or bank details",
    "steps": [
        "Call your bank now on the number printed on the back of your card, and ask them to block the card.",
        "Tell them which payments you don't recognise. The sooner you report it, the better your chance of getting money back.",
        "Watch your statements for the next few weeks.",
        "Be careful with calls or messages that claim to be your bank. Scammers often follow up this way.",
    ],
}
ATTACHMENT = {
    "id": "attachment",
    "title": "I opened the attachment",
    "steps": [
        "Disconnect from the internet (turn off Wi-Fi or unplug the cable).",
        "Run a full antivirus scan and remove anything it finds.",
        "Don't sign in to any account on this device until the scan is clean.",
        "Change your important passwords from a different, clean device.",
        "If it's a work device, tell your IT or security team straight away. Don't wait.",
    ],
}
MONEY = {
    "id": "money",
    "title": "I sent money or gift cards",
    "steps": [
        "Call your bank immediately and ask them to stop or recall the transfer.",
        "For gift cards, contact the gift card company with the card numbers and your receipt. Keep them, don't throw them away.",
        "Report it to the police cybercrime unit. Keep the email, the account numbers and any receipts as evidence.",
        "If the request came \"from your manager\", tell your manager and finance team using a phone number you already know.",
    ],
}
REPLIED = {
    "id": "replied",
    "title": "I replied to the email",
    "steps": [
        "Stop replying. Don't send any more information.",
        "Expect follow-up messages or calls from the scammer, and ignore them.",
        "If you shared personal details (ID number, address), watch for scams that use them.",
    ],
}
REPORT = {
    "id": "report",
    "title": "Report it",
    "steps": [
        "Gmail: open the email, click ⋮ (More) > Report phishing.",
        "Outlook: open the email, click Report > Report phishing.",
        "Work email: forward it to your IT or security team, then delete it.",
        "Warn colleagues or family if they may have got the same email.",
    ],
}

MALWARE_RULES = {"eicar_test", "disguised_executable", "double_extension", "rtlo_filename", "risky_attachment",
                 "archive_contains_program", "virustotal_malicious", "pdf_launch", "disguised_shortcut", "macro",
                 "follina_protocol", "remote_template", "external_ole", "equation_editor", "dde_field",
                 "sandbox_malicious", "shellcode_pattern", "html_smuggling"}
PASSWORD_RULES = {"credential_request", "lookalike_domain", "display_name_spoof", "html_credential_form",
                  "punycode_domain", "freemail_impersonation"}
MONEY_RULES = {"ceo_fraud", "payment_request", "reward_bait", "payment_diversion", "advance_fee", "crypto_scam", "callback_scam", "extortion"}
CARD_WORDS = re.compile(r"\b(card|cvv|credit|debit|bank|iban|account number|payment details|billing)\b", re.I)
LINK_RE = re.compile(r"https?://|www\.", re.I)


def _rules(flags) -> set[str]:
    return {f["rule"] if isinstance(f, dict) else f.rule for f in flags}


def for_email(label: str, flags, text: str = "", has_attachments: bool = False) -> list[dict]:
    """Scenarios that fit this email, most likely first. Empty for safe emails."""
    if label == "Safe":
        return []
    rules = _rules(flags)
    out = []
    if has_attachments or rules & MALWARE_RULES:
        out.append(ATTACHMENT)
    if rules & {"ceo_fraud", "payment_request"}:
        out.append(MONEY)
    if LINK_RE.search(text) or rules & {"lookalike_domain", "url_shortener", "ip_address_link", "obfuscated_link"}:
        out.append(CLICKED)
    if label == "Phishing" or rules & PASSWORD_RULES:
        out.append(PASSWORD)
    if CARD_WORDS.search(text) or rules & {"reward_bait"}:
        out.append(CARD)
    if MONEY not in out and rules & MONEY_RULES:
        out.append(MONEY)
    out.append(REPLIED)
    out.append(REPORT)
    return out


def for_file(verdict: str) -> list[dict]:
    """After scanning a file: only risky files get the guide."""
    if verdict not in ("Malicious", "Suspicious"):
        return []
    return [ATTACHMENT, REPORT]


def for_website(verdict: str, flags) -> list[dict]:
    """After checking a website: what to do if you already used it."""
    if verdict == "Safe":
        return []
    visited = {"id": "visited", "title": "I opened this website", "steps": CLICKED["steps"]}
    out = [visited, PASSWORD, CARD]
    if "drive_by_download" in _rules(flags):
        out.insert(1, ATTACHMENT)
    return out
