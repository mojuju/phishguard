"""
PhishGuard web app (standard library only, no installs needed).

Run:  python app.py      then open http://localhost:8501

Features
  * Check one email: paste text or upload a .eml file.
  * Scan my inbox: connect Gmail, Outlook or any IMAP mailbox (read-only),
    see a risk score for every recent email, and optionally move the
    dangerous ones to a "PhishGuard-Quarantine" folder.

Security
  * Listens on 127.0.0.1 only: nobody else on the network can reach it.
  * Requests from other websites are rejected (Origin check). The browser extension
    may use only /api/analyze and /api/check-url.
  * Mailbox passwords/tokens are kept in memory only and forgotten on disconnect.
"""
from __future__ import annotations

import base64
import io
import binascii
import json
import secrets
import threading
import time
import urllib.parse
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from phishguard import malware, oauth_google as google, oauth_microsoft as ms, response, sandbox, website
from phishguard.watcher import InboxWatcher, interval_seconds
from phishguard.mailbox import MailboxError, MailSession, PROVIDERS
from phishguard.model import NaiveBayes, analyze_email

MODEL_PATH = Path("models/phishguard.json.gz")
METRICS_PATH = Path("reports/metrics.json")
EXTENSION_DIR = Path("extension")


def model_metrics() -> dict | None:
    """Accuracy figures from the last training run, shown on the overview page."""
    try:
        m = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    keys = ("accuracy", "precision", "recall", "f1", "roc_auc", "emails_total", "emails_test", "phishing_missed", "false_alarms")
    return {k: m[k] for k in keys if k in m}


def extension_zip() -> bytes | None:
    """The browser extension folder as a zip, built on request (includes the exported model if present)."""
    if not (EXTENSION_DIR / "manifest.json").exists():
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(EXTENSION_DIR.rglob("*")):
            if f.is_file():
                z.write(f, Path("phishguard-extension") / f.relative_to(EXTENSION_DIR))
    return buf.getvalue()
HOST, PORT = "127.0.0.1", 8501
MAX_BODY = 36_000_000           # ~25 MB file once base64-encoded
SESSION_TTL = 30 * 60           # mailbox sessions expire after 30 minutes idle
ALLOWED_ORIGINS = {f"http://localhost:{PORT}", f"http://127.0.0.1:{PORT}"}
# The PhishGuard browser extension may only use the stateless check routes,
# never the mailbox routes (those hold signed-in sessions).
EXTENSION_ROUTES = {"/api/analyze", "/api/check-url"}
EXTENSION_SCHEMES = ("chrome-extension://", "moz-extension://")


def origin_allowed(origin: str | None, path: str) -> bool:
    if not origin or origin in ALLOWED_ORIGINS:
        return True
    return path in EXTENSION_ROUTES and origin.startswith(EXTENSION_SCHEMES)

RULE_NAMES = {
    "ip_address_link": "IP address link", "obfuscated_link": "Obfuscated link",
    "url_shortener": "URL shortener", "no_https": "No HTTPS",
    "suspicious_domain": "Suspicious domain", "punycode_domain": "Look-alike domain",
    "urgency": "Urgency", "credential_request": "Credential request",
    "reward_bait": "Reward bait", "payment_diversion": "Bank-detail change", "advance_fee": "Pay-first prize",
    "crypto_scam": "Crypto scam", "sensitive_data_request": "Asks for private details",
    "callback_scam": "Call-this-number scam", "extortion": "Extortion threat", "fake_share": "Fake file share",
    "qr_lure": "QR code", "oauth_consent": "App permission request", "fake_reply": "Fake reply",
    "image_only": "Picture-only email", "html_smuggling": "Hidden download (HTML smuggling)", "risky_attachment": "Risky attachment",
    "spf_fail": "SPF failed", "dkim_fail": "DKIM failed", "dmarc_fail": "DMARC failed",
    "no_authentication": "No authentication", "reply_to_mismatch": "Reply-To mismatch",
    "return_path_mismatch": "Return-Path mismatch", "display_name_spoof": "Display-name spoofing",
    "freemail_impersonation": "Free-mail impersonation",
    "ceo_fraud": "CEO fraud", "payment_request": "Payment request", "lookalike_domain": "Look-alike link",
    "rtlo_filename": "Disguised file name", "double_extension": "Double extension",
    "executable_attachment": "Program attached", "disk_image": "Disk image", "macro_document": "Macros",
    "eicar_test": "Antivirus test file", "disguised_executable": "Disguised program",
    "disguised_shortcut": "Disguised shortcut", "corrupt_archive": "Damaged archive",
    "encrypted_archive": "Password-protected archive", "office_embedded_object": "Embedded object",
    "archive_contains_program": "Program inside archive", "pdf_javascript": "PDF with JavaScript",
    "pdf_launch": "PDF launches a program", "pdf_embedded_file": "PDF with hidden file",
    "pdf_auto_action": "PDF auto-action", "html_credential_form": "Fake sign-in page",
    "html_attachment": "Web page attachment", "virustotal_malicious": "Known malware (VirusTotal)",
    "virustotal_suspicious": "Flagged by VirusTotal",
    "script_url": "Link runs code", "invalid_url": "Invalid address", "suspicious_tld": "Suspicious domain ending",
    "unusual_port": "Unusual port", "long_url": "Very long address", "encoded_url": "Hidden address",
    "brand_in_path": "Brand name in address", "login_bait_url": "Login bait", "new_domain": "Brand-new website",
    "young_domain": "Young website", "page_missing": "Page taken down", "redirects_elsewhere": "Redirects elsewhere",
    "drive_by_download": "Automatic download", "invalid_certificate": "Invalid certificate",
    "new_certificate": "New certificate", "brand_login_page": "Fake login page", "login_form": "Password form",
    "brand_impersonation": "Brand impersonation", "form_posts_elsewhere": "Form sends data elsewhere",
    "hidden_iframe": "Hidden frame", "obfuscated_script": "Scrambled code", "auto_redirect": "Auto-redirect",
    "vt_url_malicious": "Dangerous (VirusTotal)", "vt_url_suspicious": "Suspicious (VirusTotal)",
    "safe_browsing_hit": "Google Safe Browsing", "urlhaus_hit": "URLhaus malware list",
    "follina_protocol": "Follina-style exploit", "remote_template": "Remote template injection",
    "external_ole": "External object", "external_frame": "External web frame", "equation_editor": "Equation Editor exploit",
    "dde_field": "DDE command", "activex_control": "ActiveX control", "rtf_malformed": "Damaged RTF header",
    "rtf_auto_object": "Auto-loading object", "rtf_package": "Packed file inside", "rtf_embedded_object": "Embedded object",
    "pdf_obfuscated": "Hidden PDF keywords", "pdf_richmedia": "Flash in PDF", "pdf_jbig2": "JBIG2 stream",
    "pdf_xfa": "XFA form", "pdf_submit_form": "Form sends data", "shellcode_pattern": "Shellcode pattern",
    "heap_spray": "Heap spray", "high_entropy": "Encrypted content", "packed_program": "Packed program",
    "sandbox_malicious": "Malware in sandbox", "sandbox_suspicious": "Suspicious in sandbox",
}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]
STATIC = Path(__file__).parent / "phishguard" / "static"
PAGE = (STATIC / "index.html").read_text(encoding="utf-8")
MAILBOX_PAGE = (STATIC / "mailbox.html").read_text(encoding="utf-8")
GOOGLE_REDIRECT = f"http://127.0.0.1:{PORT}/auth/google/callback"


def message_page(title: str, text: str) -> bytes:
    """A small, self-contained page for sign-in errors."""
    import html as _h
    return (f"<!doctype html><meta charset='utf-8'><title>PhishGuard</title>"
            f"<body style='font-family:system-ui,sans-serif;max-width:560px;margin:80px auto;padding:0 20px;color:#101828'>"
            f"<h2>{_h.escape(title)}</h2><p style='color:#475467;line-height:1.6'>{_h.escape(text)}</p>"
            f"<p><a href='http://localhost:{PORT}/#/inbox' style='color:#2453d6'>Back to PhishGuard</a></p></body>").encode()


class Store:
    """In-memory mailbox sessions and pending Microsoft sign-ins."""
    def __init__(self):
        self.lock = threading.Lock()
        self.sessions: dict[str, tuple[MailSession, float]] = {}
        self.flows: dict[str, dict] = {}
        self.watchers: dict[str, InboxWatcher] = {}

    def add(self, session: MailSession) -> str:
        token = secrets.token_urlsafe(24)
        with self.lock:
            self.sessions[token] = (session, time.time())
        return token

    def get(self, token: str) -> MailSession:
        with self.lock:
            self._expire()
            item = self.sessions.get(token or "")
            if not item:
                raise MailboxError("Your mailbox session has ended. Connect again.")
            self.sessions[token] = (item[0], time.time())
            return item[0]

    def remove(self, token: str) -> None:
        with self.lock:
            item = self.sessions.pop(token or "", None)
            watcher = self.watchers.pop(token or "", None)
        if watcher:
            watcher.stop()
        if item:
            item[0].close()

    def _expire(self) -> None:
        now = time.time()
        for token, (session, seen) in list(self.sessions.items()):
            if now - seen > SESSION_TTL:
                watcher = self.watchers.pop(token, None)
                if watcher:
                    watcher.stop()
                session.close()
                del self.sessions[token]


def file_json(rep) -> dict:
    return {"filename": rep.filename, "size": rep.size, "sha256": rep.sha256, "real_type": rep.real_type,
            "verdict": rep.verdict, "flags": flag_json(rep.flags), "virustotal": rep.virustotal, "sandbox": rep.sandbox}


def flag_json(flags) -> list[dict]:
    ordered = sorted(flags, key=lambda f: SEVERITY_ORDER.index(f["severity"] if isinstance(f, dict) else f.severity))
    out = []
    for f in ordered:
        rule, sev, detail = (f["rule"], f["severity"], f["detail"]) if isinstance(f, dict) else (f.rule, f.severity, f.detail)
        out.append({"name": RULE_NAMES.get(rule, rule), "severity": sev, "detail": detail})
    return out


def make_handler(model: NaiveBayes, store: Store):
    class Handler(BaseHTTPRequestHandler):
        # ---------- helpers ----------
        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict) -> None:
            self._send(status, json.dumps(payload).encode("utf-8"), "application/json")

        def _read_json(self) -> dict | None:
            if not origin_allowed(self.headers.get("Origin"), self.path):
                self._json(403, {"error": "Requests from other websites are not allowed."})
                return None
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self._json(413, {"error": "This is too large (limit 25 MB)."})
                return None
            try:
                return json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "Bad request."})
                return None

        # ---------- routes ----------
        def _redirect(self, location: str) -> None:
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            path, _, query = self.path.partition("?")
            params = dict(urllib.parse.parse_qsl(query))
            if path in ("/", "/index.html"):
                self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/mailbox":
                self._send(200, MAILBOX_PAGE.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/api/config":
                self._json(200, {"providers": list(PROVIDERS), "ms_client_id": bool(ms.default_client_id()),
                                 "google": google.configured(),
                                 "virustotal": bool(malware.virustotal_key()), "reputation": website.reputation_enabled(),
                                 "metrics": model_metrics(), "model_terms": len(model.log_likelihood),
                                 "extension": (EXTENSION_DIR / "manifest.json").exists(),
                                 "sandbox": sandbox.configured(), "watch_interval": interval_seconds(),
                                 "extension_model": (EXTENSION_DIR / "model" / "model.json").exists()})
            elif path == "/download/extension":
                data = extension_zip()
                if data is None:
                    return self._send(404, b"Extension folder not found", "text/plain")
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", 'attachment; filename="phishguard-extension.zip"')
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
            elif path == "/auth/google/start":
                try:
                    url, state, verifier = google.start(GOOGLE_REDIRECT)
                except google.GoogleAuthError as e:
                    return self._send(400, message_page("Google sign-in isn't set up yet", str(e)), "text/html; charset=utf-8")
                with store.lock:
                    store.flows[state] = {"kind": "google", "verifier": verifier, "expires": time.time() + 600}
                self._redirect(url)
            elif path == "/auth/google/callback":
                self.google_callback(params)
            else:
                self._send(404, b"Not found", "text/plain")

        def google_callback(self, params: dict) -> None:
            html = "text/html; charset=utf-8"
            if params.get("error"):
                return self._send(400, message_page("Sign-in cancelled", "Google sign-in was cancelled. You can try again from PhishGuard."), html)
            with store.lock:
                flow = store.flows.pop(params.get("state", ""), None)
            if not flow or flow.get("kind") != "google" or time.time() > flow["expires"]:
                return self._send(400, message_page("Sign-in expired", "This sign-in link has expired or was already used. Start again from PhishGuard."), html)
            try:
                email, token = google.finish(params.get("code", ""), flow["verifier"], GOOGLE_REDIRECT)
                session = MailSession("gmail", email)
                session.login_oauth(token)
            except (google.GoogleAuthError, MailboxError) as e:
                return self._send(400, message_page("Couldn't connect to Gmail", str(e)), html)
            token_id = store.add(session)
            self._redirect(f"/mailbox#session={token_id}&email={urllib.parse.quote(email)}")

        def do_POST(self):
            body = self._read_json()
            if body is None:
                return
            routes = {
                "/api/analyze": self.analyze,
                "/api/scan-file": self.scan_file,
                "/api/check-url": self.check_url,
                "/api/mail/connect": self.mail_connect,
                "/api/mail/ms/start": self.ms_start,
                "/api/mail/ms/poll": self.ms_poll,
                "/api/mail/scan": self.mail_scan,
                "/api/mail/message": self.mail_message,
                "/api/mail/quarantine": self.mail_quarantine,
                "/api/mail/disconnect": self.mail_disconnect,
                "/api/mail/watch": self.mail_watch,
                "/api/mail/events": self.mail_events,
                "/api/sandbox/submit": self.sandbox_submit,
                "/api/sandbox/report": self.sandbox_report,
            }
            route = routes.get(self.path)
            if route is None:
                return self._send(404, b"Not found", "text/plain")
            try:
                route(body)
            except (MailboxError, ms.OAuthError, sandbox.SandboxError) as e:
                self._json(400, {"error": str(e)})

        def analyze(self, body: dict) -> None:
            v = analyze_email(model, str(body.get("email", "")), use_virustotal=True)
            rep = v.header_report
            self._json(200, {
                "label": v.label,
                "score": round(v.score, 4),
                "ml_probability": round(v.ml_probability, 4),
                "rule_score": round(v.rule_score, 4),
                "flags": flag_json(v.flags),
                "top_terms": [t for t, _ in v.top_terms],
                "attachments": [file_json(a) for a in v.attachments],
                "actions": v.actions,
                "if_happened": v.if_happened,
                "trust": v.trust,
                "headers": None if rep is None else {
                    k: getattr(rep, k) for k in
                    ("from_name", "from_address", "reply_to", "return_path", "subject", "spf", "dkim", "dmarc")},
            })

        def scan_file(self, body: dict) -> None:
            try:
                data = base64.b64decode(str(body.get("data", "")), validate=True)
            except (binascii.Error, ValueError):
                return self._json(400, {"error": "The file could not be read. Try again."})
            rep = malware.scan_file(str(body.get("filename", ""))[:255], data, use_virustotal=True)
            malware.add_sandbox(rep)                       # only the fingerprint is sent, never the file
            sb = rep.sandbox
            label = {"Malicious": "Phishing", "Suspicious": "Suspicious"}.get(rep.verdict, "Safe")
            result = file_json(rep)
            result["sandbox"] = sb
            result["actions"] = malware.recommended_actions(label, rep.flags, True) if rep.flags else [
                "No known threats found. Only open files you were expecting, from people you know."]
            result["if_happened"] = response.for_file(rep.verdict)
            self._json(200, result)

        def check_url(self, body: dict) -> None:
            url = str(body.get("url", "")).strip()
            if not url:
                return self._json(400, {"error": "Enter a website address first."})
            r = website.check(url[:2000], live=bool(body.get("live", True)))
            self._json(200, {"url": r.url, "final_url": r.final_url, "redirects": r.redirects, "verdict": r.verdict,
                             "score": round(r.score, 4), "flags": flag_json(r.flags), "domain": r.domain,
                             "domain_age_days": r.domain_age_days, "certificate": r.certificate, "page": r.page,
                             "reputation": r.reputation, "live_checked": r.live_checked, "actions": r.actions,
                             "if_happened": response.for_website(r.verdict, r.flags)})

        def mail_connect(self, body: dict) -> None:
            session = MailSession(str(body.get("provider", "")), str(body.get("email", "")).strip(),
                                  host=str(body.get("host", "")).strip())
            session.login_password(str(body.get("password", "")).replace(" ", ""))
            self._json(200, {"session": store.add(session), "email": session.email})

        def ms_start(self, body: dict) -> None:
            client_id = str(body.get("client_id") or ms.default_client_id()).strip()
            flow = ms.start(client_id)
            flow_id = secrets.token_urlsafe(16)
            with store.lock:
                store.flows[flow_id] = {"client_id": client_id, "device_code": flow["device_code"],
                                        "email": str(body.get("email", "")).strip(), "expires": time.time() + int(flow.get("expires_in", 900))}
            self._json(200, {"flow": flow_id, "user_code": flow["user_code"],
                             "verification_uri": flow.get("verification_uri", "https://microsoft.com/devicelogin"),
                             "interval": int(flow.get("interval", 5))})

        def ms_poll(self, body: dict) -> None:
            with store.lock:
                flow = store.flows.get(str(body.get("flow", "")))
            if not flow or time.time() > flow["expires"]:
                raise ms.OAuthError("The sign-in code expired. Start again.")
            token = ms.poll(flow["client_id"], flow["device_code"])
            if token is None:
                return self._json(200, {"status": "pending"})
            with store.lock:
                store.flows.pop(str(body.get("flow", "")), None)
            session = MailSession("outlook", flow["email"])
            session.login_oauth(token)
            self._json(200, {"status": "ok", "session": store.add(session), "email": session.email})

        def mail_scan(self, body: dict) -> None:
            session = store.get(str(body.get("session", "")))
            which = "spam" if body.get("folder") == "spam" else "inbox"
            limit = int(body.get("limit", 50))
            messages = session.scan(model, which, limit, sort="date" if body.get("sort") == "date" else "risk")
            for m in messages:
                m["flags"] = flag_json(m["flags"])
            counts = {k: sum(1 for m in messages if m["label"] == k) for k in ("Phishing", "Suspicious", "Safe")}
            self._json(200, {"folder": which, "messages": messages, "counts": counts})

        def mail_message(self, body: dict) -> None:
            session = store.get(str(body.get("session", "")))
            which = "spam" if body.get("folder") == "spam" else "inbox"
            m = session.fetch_message(model, str(body.get("uid", "")), which)
            m["flags"] = flag_json(m["flags"])
            self._json(200, m)

        def mail_quarantine(self, body: dict) -> None:
            session = store.get(str(body.get("session", "")))
            which = "spam" if body.get("folder") == "spam" else "inbox"
            moved = session.quarantine([str(u) for u in body.get("uids", [])], which)
            self._json(200, {"moved": moved})

        # ---------- real-time protection ----------
        def mail_watch(self, body: dict) -> None:
            token = str(body.get("session", ""))
            session = store.get(token)
            with store.lock:
                watcher = store.watchers.get(token)
            if body.get("on"):
                if watcher is None or not watcher.running:
                    watcher = InboxWatcher(session, model)
                    watcher.start()
                    with store.lock:
                        store.watchers[token] = watcher
            elif watcher:
                watcher.stop()
                with store.lock:
                    store.watchers.pop(token, None)
                watcher = None
            self._json(200, watcher.status(10**9) if watcher else {"watching": False, "events": []})

        def mail_events(self, body: dict) -> None:
            token = str(body.get("session", ""))
            store.get(token)                                # keeps the session alive while the page is open
            with store.lock:
                watcher = store.watchers.get(token)
            if watcher is None:
                return self._json(200, {"watching": False, "events": []})
            st = watcher.status(int(body.get("after", 0) or 0))
            for e in st["events"]:
                e["from"] = e["from"][:200]
            self._json(200, st)

        # ---------- cloud sandbox (upload only with consent) ----------
        def sandbox_submit(self, body: dict) -> None:
            if body.get("consent") is not True:
                return self._json(400, {"error": "Tick the box to agree to upload the file first."})
            try:
                data = base64.b64decode(str(body.get("data", "")), validate=True)
            except (binascii.Error, ValueError):
                return self._json(400, {"error": "The file could not be read. Try again."})
            self._json(200, sandbox.submit(str(body.get("filename", ""))[:255], data))

        def sandbox_report(self, body: dict) -> None:
            res = sandbox.report(str(body.get("job_id", "")))
            name = str(body.get("filename", "file"))[:255]
            flags = sandbox.flags_for(res, name)
            res["flags"] = flag_json(flags)
            if flags:
                verdict = "Malicious" if flags[0].severity == "critical" else "Suspicious"
                res["actions"] = malware.recommended_actions("Phishing" if verdict == "Malicious" else "Suspicious", flags, True)
                res["if_happened"] = response.for_file(verdict)
            self._json(200, res)

        def mail_disconnect(self, body: dict) -> None:
            store.remove(str(body.get("session", "")))
            self._json(200, {"ok": True})

        def log_message(self, *args):     # keep the terminal quiet (and never log emails)
            pass

    return Handler


def main() -> None:
    if not MODEL_PATH.exists():
        if Path("data/emails.csv").exists():
            import subprocess, sys
            print("No trained model yet, training it now (takes about 10 seconds)...")
            subprocess.run([sys.executable, "train.py"], check=True)
        else:
            raise SystemExit(
                "No trained model found.\n"
                "  Option 1: copy models/phishguard.json.gz from your previous PhishGuard folder into models/\n"
                "  Option 2: put the Kaggle CSV at data/emails.csv and run this again (it will train automatically)")
    model = NaiveBayes.load(MODEL_PATH)
    server = ThreadingHTTPServer((HOST, PORT), make_handler(model, Store()))
    url = f"http://localhost:{PORT}"
    print(f"PhishGuard running at {url}   (press Ctrl+C to stop)")
    threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
