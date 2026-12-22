import base64
import json
import urllib.parse

import pytest

from phishguard import oauth_google as g


@pytest.fixture
def creds(monkeypatch):
    monkeypatch.setenv("PHISHGUARD_GOOGLE_CLIENT_ID", "client-123.apps.googleusercontent.com")
    monkeypatch.setenv("PHISHGUARD_GOOGLE_CLIENT_SECRET", "secret")


def test_start_builds_google_url_with_pkce(creds):
    url, state, verifier = g.start("http://127.0.0.1:8501/auth/google/callback")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
    assert url.startswith("https://accounts.google.com/")
    assert q["state"] == state and q["code_challenge_method"] == "S256" and len(verifier) > 40
    assert "https://mail.google.com/" in q["scope"] and q["redirect_uri"].startswith("http://127.0.0.1")


def test_not_configured_gives_setup_message(monkeypatch, tmp_path):
    monkeypatch.delenv("PHISHGUARD_GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("PHISHGUARD_GOOGLE_CLIENT_SECRET", raising=False)
    monkeypatch.setattr(g, "CONFIG_FILE", tmp_path / "missing.json")
    with pytest.raises(g.GoogleAuthError, match="GMAIL_SETUP"):
        g.start("http://127.0.0.1:8501/auth/google/callback")


def test_reads_downloaded_client_json(monkeypatch, tmp_path):
    monkeypatch.delenv("PHISHGUARD_GOOGLE_CLIENT_ID", raising=False)
    f = tmp_path / "google_client.json"
    f.write_text(json.dumps({"installed": {"client_id": "abc", "client_secret": "xyz"}}))
    monkeypatch.setattr(g, "CONFIG_FILE", f)
    assert g.client() == ("abc", "xyz")


def test_email_from_id_token():
    payload = base64.urlsafe_b64encode(json.dumps({"email": "jana@gmail.com"}).encode()).decode().rstrip("=")
    assert g.email_from_id_token(f"h.{payload}.s") == "jana@gmail.com"
