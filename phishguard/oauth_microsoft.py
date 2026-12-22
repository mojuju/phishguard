"""
Microsoft sign-in for Outlook / Hotmail / Office 365 (OAuth2 device-code flow).

Microsoft no longer accepts plain passwords over IMAP, so Outlook needs OAuth2.
With the device-code flow the user signs in on Microsoft's own website and types
a short code; PhishGuard never sees the password, only a short-lived access token.

Setup (one time, free): register an app in Azure (see docs/OUTLOOK_SETUP.md) and
put its "Application (client) ID" in the PHISHGUARD_MS_CLIENT_ID environment
variable or paste it in the app.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

AUTHORITY = "https://login.microsoftonline.com/common/oauth2/v2.0"
SCOPE = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"


class OAuthError(Exception):
    pass


def default_client_id() -> str:
    return os.environ.get("PHISHGUARD_MS_CLIENT_ID", "").strip()


def _post(url: str, fields: dict) -> dict:
    body = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read())
        except (ValueError, OSError):
            raise OAuthError(f"Microsoft returned HTTP {e.code}") from e
    except OSError as e:
        raise OAuthError(f"Could not reach Microsoft sign-in: {e}") from e


def start(client_id: str) -> dict:
    """Ask Microsoft for a sign-in code. Returns user_code, verification_uri, device_code, interval."""
    if not client_id:
        raise OAuthError("An Azure application (client) ID is needed for Outlook. See docs/OUTLOOK_SETUP.md.")
    data = _post(f"{AUTHORITY}/devicecode", {"client_id": client_id, "scope": SCOPE})
    if "device_code" not in data:
        raise OAuthError(data.get("error_description", "Microsoft did not return a sign-in code."))
    data["started"] = time.time()
    return data


def poll(client_id: str, device_code: str) -> str | None:
    """Return the access token once the user has signed in, or None while still waiting."""
    data = _post(f"{AUTHORITY}/token", {
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "client_id": client_id,
        "device_code": device_code,
    })
    if "access_token" in data:
        return data["access_token"]
    if data.get("error") in ("authorization_pending", "slow_down"):
        return None
    raise OAuthError(data.get("error_description", data.get("error", "Sign-in failed.")))
