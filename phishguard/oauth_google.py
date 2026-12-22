"""
"Sign in with Google" for Gmail (OAuth 2.0 for desktop apps, with PKCE).

The user signs in on Google's own page and approves access. Google sends the
browser back to PhishGuard on 127.0.0.1 with a one-time code, which PhishGuard
swaps for an access token. PhishGuard never sees the Google password.

One-time setup (free): create an OAuth client of type "Desktop app" in Google
Cloud and save its JSON as config/google_client.json - see docs/GMAIL_SETUP.md.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE = "openid email https://mail.google.com/"
CONFIG_FILE = Path(__file__).resolve().parent.parent / "config" / "google_client.json"


class GoogleAuthError(Exception):
    pass


def client() -> tuple[str, str] | None:
    """(client_id, client_secret) from config/google_client.json or environment variables."""
    cid = os.environ.get("PHISHGUARD_GOOGLE_CLIENT_ID", "").strip()
    secret = os.environ.get("PHISHGUARD_GOOGLE_CLIENT_SECRET", "").strip()
    if cid and secret:
        return cid, secret
    if CONFIG_FILE.exists():
        try:
            data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            section = data.get("installed") or data.get("web") or data
            return section["client_id"], section["client_secret"]
        except (ValueError, KeyError, OSError):
            return None
    return None


def configured() -> bool:
    return client() is not None


def start(redirect_uri: str) -> tuple[str, str, str]:
    """Return (url to send the browser to, state, PKCE verifier)."""
    creds = client()
    if not creds:
        raise GoogleAuthError("Google sign-in isn't set up yet. Follow docs/GMAIL_SETUP.md (about 5 minutes, free).")
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(24)
    params = {
        "client_id": creds[0], "redirect_uri": redirect_uri, "response_type": "code", "scope": SCOPE,
        "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
        "access_type": "online", "prompt": "select_account",
    }
    return f"{AUTH_URL}?{urllib.parse.urlencode(params)}", state, verifier


def finish(code: str, verifier: str, redirect_uri: str) -> tuple[str, str]:
    """Swap the one-time code for (email address, access token)."""
    creds = client()
    if not creds:
        raise GoogleAuthError("Google sign-in isn't set up.")
    body = urllib.parse.urlencode({
        "code": code, "client_id": creds[0], "client_secret": creds[1], "redirect_uri": redirect_uri,
        "grant_type": "authorization_code", "code_verifier": verifier,
    }).encode()
    req = urllib.request.Request(TOKEN_URL, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read()).get("error_description", "")
        except (ValueError, OSError):
            detail = ""
        raise GoogleAuthError(f"Google refused the sign-in ({e.code}). {detail}".strip()) from e
    except OSError as e:
        raise GoogleAuthError(f"Could not reach Google: {e}") from e
    token = data.get("access_token")
    email = email_from_id_token(data.get("id_token", ""))
    if not token or not email:
        raise GoogleAuthError("Google didn't return access to the mailbox. Try again and tick the Gmail permission.")
    if "https://mail.google.com/" not in data.get("scope", ""):
        raise GoogleAuthError("Gmail access wasn't granted. Sign in again and allow PhishGuard to read your email.")
    return email, token


def email_from_id_token(id_token: str) -> str:
    """Read the email claim. The token comes straight from Google's token endpoint over TLS."""
    try:
        payload = id_token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("email", "")
    except (IndexError, ValueError):
        return ""
