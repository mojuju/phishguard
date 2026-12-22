"""
Connect to a mailbox over IMAP, scan recent emails and (optionally) quarantine them.

Security design
---------------
* Read-only by default: folders are opened with EXAMINE and messages are fetched
  with BODY.PEEK[], so scanning never marks emails as read or changes anything.
* Nothing is moved unless the user explicitly asks for it (quarantine()).
* Passwords / tokens live only in memory for the session and are never written to disk.
* Gmail and Yahoo use an *app password*; Outlook uses Microsoft sign-in (OAuth2),
  because Microsoft no longer accepts plain passwords for IMAP.

Standard library only (`imaplib`).
"""
from __future__ import annotations

import imaplib
import re
import threading
from email.header import decode_header, make_header
from email.utils import parsedate_to_datetime

from . import headers, rules
from .model import NaiveBayes, analyze_email

QUARANTINE_FOLDER = "PhishGuard-Quarantine"

PROVIDERS = {
    "gmail":   {"host": "imap.gmail.com",          "spam": "[Gmail]/Spam"},
    "outlook": {"host": "outlook.office365.com",   "spam": "Junk"},
    "yahoo":   {"host": "imap.mail.yahoo.com",     "spam": "Bulk"},
    "custom":  {"host": "",                        "spam": "Junk"},
}
MAX_SCAN = 200
UID_RE = re.compile(rb"UID (\d+)")


class MailboxError(Exception):
    """A problem the user can fix (wrong password, folder not found ...)."""


def _decode(value) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(str(value))))
    except (UnicodeDecodeError, LookupError, ValueError):
        return str(value)


def _quote(folder: str) -> str:
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


class MailSession:
    def __init__(self, provider: str, email: str, host: str = "", port: int = 993):
        if provider not in PROVIDERS:
            raise MailboxError(f"Unknown provider: {provider}")
        self.provider = provider
        self.email = email
        self.host = host or PROVIDERS[provider]["host"]
        if not self.host:
            raise MailboxError("Enter the IMAP server address for your email provider.")
        self.port = port
        self.imap: imaplib.IMAP4_SSL | None = None
        self.lock = threading.RLock()        # the real-time watcher and the web page share one connection

    # ---------- connecting ----------
    def _open(self) -> imaplib.IMAP4_SSL:
        try:
            return imaplib.IMAP4_SSL(self.host, self.port, timeout=30)
        except OSError as e:
            raise MailboxError(f"Could not reach {self.host}: {e}") from e

    def login_password(self, password: str) -> None:
        self.imap = self._open()
        try:
            self.imap.login(self.email, password)
        except imaplib.IMAP4.error as e:
            self.imap = None
            hint = (" For Gmail, use a 16-character app password, not your normal password."
                    if self.provider == "gmail" else "")
            raise MailboxError(f"Sign-in failed: {e}.{hint}") from e

    def login_oauth(self, access_token: str) -> None:
        self.imap = self._open()
        auth = f"user={self.email}\x01auth=Bearer {access_token}\x01\x01".encode()
        try:
            self.imap.authenticate("XOAUTH2", lambda _: auth)
        except imaplib.IMAP4.error as e:
            self.imap = None
            raise MailboxError(f"Microsoft sign-in was accepted, but the mailbox refused it: {e}") from e

    def close(self) -> None:
        if self.imap is not None:
            try:
                self.imap.logout()
            except (imaplib.IMAP4.error, OSError):
                pass
            self.imap = None

    def _require(self) -> imaplib.IMAP4_SSL:
        if self.imap is None:
            raise MailboxError("Not connected. Connect your mailbox again.")
        return self.imap

    def folder_name(self, which: str) -> str:
        return "INBOX" if which == "inbox" else PROVIDERS[self.provider]["spam"]

    # ---------- scanning (read-only) ----------
    def scan(self, *args, **kwargs):
        with self.lock:
            return self._scan(*args, **kwargs)

    def _scan(self, model: NaiveBayes, which: str = "inbox", limit: int = 50, sort: str = "risk") -> list[dict]:
        imap = self._require()
        folder = self.folder_name(which)
        status, _ = imap.select(_quote(folder), readonly=True)          # EXAMINE: read-only
        if status != "OK":
            raise MailboxError(f"Folder '{folder}' was not found in this mailbox.")
        status, data = imap.uid("SEARCH", None, "ALL")
        uids = data[0].split() if status == "OK" and data and data[0] else []
        uids = uids[-min(max(limit, 1), MAX_SCAN):]
        results = []
        for i in range(0, len(uids), 25):                                 # fetch in batches
            batch = b",".join(uids[i:i + 25]).decode()
            status, data = imap.uid("FETCH", batch, "(BODY.PEEK[])")     # PEEK: stays unread
            if status != "OK":
                continue
            for part in data:
                if not isinstance(part, tuple):
                    continue
                m = UID_RE.search(part[0])
                raw = part[1].decode("utf-8", "replace")
                results.append(self._summarise(model, m.group(1).decode() if m else "", raw))
        if sort == "date":
            results.sort(key=lambda r: int(r["uid"]) if r["uid"].isdigit() else 0, reverse=True)   # newest first
        else:
            results.sort(key=lambda r: r["score"], reverse=True)                                   # most dangerous first
        return results

    def fetch_message(self, *args, **kwargs):
        with self.lock:
            return self._fetch_message(*args, **kwargs)

    def _fetch_message(self, model: NaiveBayes, uid: str, which: str = "inbox") -> dict:
        """Open one email for reading (still read-only) with its full analysis."""
        if not uid.isdigit():
            raise MailboxError("Unknown email.")
        imap = self._require()
        status, _ = imap.select(_quote(self.folder_name(which)), readonly=True)
        if status != "OK":
            raise MailboxError("Could not open the folder.")
        status, data = imap.uid("FETCH", uid, "(BODY.PEEK[])")
        raw = next((p[1] for p in (data or []) if isinstance(p, tuple)), None) if status == "OK" else None
        if raw is None:
            raise MailboxError("This email no longer exists. Refresh the list.")
        raw = raw.decode("utf-8", "replace")
        summary = self._summarise(model, uid, raw, use_sandbox=True)
        msg = headers.parse(raw)
        body = headers.body_text(msg)
        subject = summary["subject"]
        if body.startswith(str(msg.get("Subject", ""))):
            body = body[len(str(msg.get("Subject", ""))):].lstrip()
        rep = headers.analyze(msg)
        summary.update({
            "to": _decode(msg.get("To")),
            "reply_to": rep.reply_to,
            "body": body[:100_000],
            "links": list(dict.fromkeys(rules.extract_urls(body)))[:30],
            "subject": subject,
        })
        return summary

    # ---------- real-time: new emails since the last check (read-only) ----------
    def latest_uid(self, which: str = "inbox") -> int:
        with self.lock:
            imap = self._require()
            status, _ = imap.select(_quote(self.folder_name(which)), readonly=True)
            if status != "OK":
                raise MailboxError("Could not open the folder.")
            status, data = imap.uid("SEARCH", None, "ALL")
            uids = [int(u) for u in (data[0].split() if status == "OK" and data and data[0] else []) if u.isdigit()]
            return max(uids, default=0)

    def new_messages(self, model: NaiveBayes, after_uid: int, which: str = "inbox", limit: int = 20) -> tuple[list[dict], int]:
        """Emails that arrived after `after_uid`, analysed. Returns (summaries newest first, new highest UID)."""
        with self.lock:
            imap = self._require()
            status, _ = imap.select(_quote(self.folder_name(which)), readonly=True)   # re-select = refresh
            if status != "OK":
                raise MailboxError("Could not open the folder.")
            status, data = imap.uid("SEARCH", None, f"UID {after_uid + 1}:*")
            uids = sorted(int(u) for u in (data[0].split() if status == "OK" and data and data[0] else [])
                          if u.isdigit() and int(u) > after_uid)
            if not uids:
                return [], after_uid
            uids = uids[-limit:]
            status, data = imap.uid("FETCH", ",".join(map(str, uids)), "(BODY.PEEK[])")
            out = []
            for part in data or []:
                if isinstance(part, tuple):
                    m = UID_RE.search(part[0])
                    out.append(self._summarise(model, m.group(1).decode() if m else "", part[1].decode("utf-8", "replace"),
                                               use_sandbox=True))
            out.sort(key=lambda r: int(r["uid"]) if r["uid"].isdigit() else 0, reverse=True)
            return out, max(uids)

    @staticmethod
    def _summarise(model: NaiveBayes, uid: str, raw: str, use_sandbox: bool = False) -> dict:
        msg = headers.parse(raw)
        v = analyze_email(model, raw, use_sandbox=use_sandbox)
        try:
            date = parsedate_to_datetime(str(msg.get("Date"))).strftime("%d %b %Y, %H:%M")
        except (TypeError, ValueError, IndexError):
            date = ""
        rep = v.header_report
        return {
            "uid": uid,
            "from": _decode(msg.get("From")),
            "subject": _decode(msg.get("Subject")) or "(no subject)",
            "date": date,
            "label": v.label,
            "score": round(v.score, 4),
            "ml_probability": round(v.ml_probability, 4),
            "flags": [{"rule": f.rule, "severity": f.severity, "detail": f.detail} for f in v.flags],
            "auth": {"spf": rep.spf, "dkim": rep.dkim, "dmarc": rep.dmarc} if rep else None,
            "attachments": [{"filename": a.filename, "verdict": a.verdict, "real_type": a.real_type,
                             "sandbox": a.sandbox} for a in v.attachments],
            "actions": v.actions,
            "if_happened": v.if_happened,
            "trust": v.trust,
        }

    # ---------- quarantine (only when the user confirms) ----------
    def quarantine(self, *args, **kwargs):
        with self.lock:
            return self._quarantine(*args, **kwargs)

    def _quarantine(self, uids: list[str], which: str = "inbox") -> int:
        imap = self._require()
        uids = [u for u in uids if u.isdigit()]
        if not uids:
            return 0
        status, _ = imap.select(_quote(self.folder_name(which)), readonly=False)
        if status != "OK":
            raise MailboxError("Could not open the folder to move emails.")
        imap.create(_quote(QUARANTINE_FOLDER))                            # fine if it already exists
        uid_set = ",".join(uids)
        capabilities = [c.decode().upper() for c in imap.capabilities] if imap.capabilities else []
        if "MOVE" in capabilities:
            status, _ = imap.uid("MOVE", uid_set, _quote(QUARANTINE_FOLDER))
        else:
            status, _ = imap.uid("COPY", uid_set, _quote(QUARANTINE_FOLDER))
            if status == "OK":
                imap.uid("STORE", uid_set, "+FLAGS", r"(\Deleted)")
                imap.expunge()
        if status != "OK":
            raise MailboxError("The mail server refused to move the emails.")
        return len(uids)
