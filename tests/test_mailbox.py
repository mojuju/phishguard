"""Mailbox tests with a fake IMAP server, so no real account is needed."""
from pathlib import Path

import pytest

from phishguard import mailbox
from phishguard.model import NaiveBayes

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class FakeIMAP:
    """Minimal stand-in for imaplib.IMAP4_SSL that records what was done."""
    instances = []

    def __init__(self, host, port, timeout=None):
        self.host, self.calls, self.capabilities = host, [], (b"IMAP4REV1", b"MOVE")
        self.mail = {
            b"1": (SAMPLES / "safe_example.eml").read_bytes(),
            b"2": (SAMPLES / "phishing_example.eml").read_bytes(),
        }
        FakeIMAP.instances.append(self)

    def login(self, user, password):
        if password != "app-password":
            raise mailbox.imaplib.IMAP4.error("AUTHENTICATIONFAILED")
        self.calls.append(("login", user))

    def authenticate(self, mech, cb):
        self.calls.append(("authenticate", mech, cb(b"")))

    def select(self, folder, readonly=False):
        self.calls.append(("select", folder, readonly))
        return ("OK", [b"2"]) if folder in ('"INBOX"', '"[Gmail]/Spam"') else ("NO", [b""])

    def uid(self, command, *args):
        self.calls.append(("uid", command) + args)
        if command == "SEARCH":
            return "OK", [b" ".join(self.mail)]
        if command == "FETCH":
            data = []
            for u in args[0].split(","):
                data += [(b"%s (UID %s BODY[] {100}" % (u.encode(), u.encode()), self.mail[u.encode()]), b")"]
            return "OK", data
        return "OK", [b""]

    def create(self, folder):
        self.calls.append(("create", folder))
        return "OK", [b""]

    def expunge(self):
        return "OK", [b""]

    def logout(self):
        self.calls.append(("logout",))


@pytest.fixture
def model():
    texts = ["verify your account password immediately click", "urgent account suspended login now",
             "team meeting moved to sunday thanks", "please bring the project timeline and budget"] * 5
    return NaiveBayes(min_df=1).fit(texts, [1, 1, 0, 0] * 5)


@pytest.fixture(autouse=True)
def fake_imap(monkeypatch):
    FakeIMAP.instances.clear()
    monkeypatch.setattr(mailbox.imaplib, "IMAP4_SSL", FakeIMAP)


def connected():
    s = mailbox.MailSession("gmail", "me@gmail.com")
    s.login_password("app-password")
    return s


def test_wrong_password_gives_helpful_error():
    s = mailbox.MailSession("gmail", "me@gmail.com")
    with pytest.raises(mailbox.MailboxError, match="app password"):
        s.login_password("wrong")


def test_scan_is_read_only_and_ranks_phishing_first(model):
    s = connected()
    results = s.scan(model, "inbox", 50)
    imap = FakeIMAP.instances[0]
    assert ("select", '"INBOX"', True) in imap.calls                       # opened read-only
    assert any(c[:2] == ("uid", "FETCH") and c[3] == "(BODY.PEEK[])" for c in imap.calls)  # never marks as read
    assert [r["uid"] for r in results] == ["2", "1"]                        # phishing first
    assert results[0]["label"] == "Phishing" and results[0]["auth"]["spf"] == "fail"
    assert results[1]["label"] == "Safe"


def test_missing_folder_is_reported(model):
    s = mailbox.MailSession("outlook", "me@outlook.com")
    s.login_password("app-password")
    with pytest.raises(mailbox.MailboxError, match="not found"):
        s.scan(model, "spam")


def test_quarantine_moves_only_selected(model):
    s = connected()
    assert s.quarantine(["2", "bad;id"], "inbox") == 1
    calls = FakeIMAP.instances[0].calls
    assert ("select", '"INBOX"', False) in calls
    assert ("uid", "MOVE", "2", f'"{mailbox.QUARANTINE_FOLDER}"') in calls


def test_oauth_login_uses_xoauth2():
    s = mailbox.MailSession("outlook", "me@outlook.com")
    s.login_oauth("token123")
    mech, payload = FakeIMAP.instances[0].calls[0][1:]
    assert mech == "XOAUTH2" and payload == b"user=me@outlook.com\x01auth=Bearer token123\x01\x01"


def test_fetch_message_returns_body_links_and_analysis(model):
    s = connected()
    m = s.fetch_message(model, "2", "inbox")
    assert m["label"] == "Phishing" and "Verify your account" in m["body"]
    assert "http://185.234.10.7/paypal/login" in m["links"]
    assert m["reply_to"] == "helpdesk.verify2026@gmail.com"
    assert ("select", '"INBOX"', True) in FakeIMAP.instances[0].calls      # still read-only


def test_scan_newest_first(model):
    assert [r["uid"] for r in connected().scan(model, "inbox", 50, sort="date")] == ["2", "1"]
