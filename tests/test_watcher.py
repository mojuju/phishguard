"""Real-time protection with a fake mailbox that receives new mail."""
from pathlib import Path

import pytest

from phishguard import mailbox
from phishguard.watcher import InboxWatcher
from tests.test_mailbox import FakeIMAP, model  # noqa: F401  (fixture)

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class LiveIMAP(FakeIMAP):
    def uid(self, command, *args):
        if command == "SEARCH" and len(args) > 1 and str(args[1]).startswith("UID "):
            self.calls.append(("uid", command) + args)
            # like a real server, "n:*" always returns at least the newest message
            return "OK", [b" ".join(self.mail)]
        return super().uid(command, *args)


@pytest.fixture(autouse=True)
def live(monkeypatch):
    LiveIMAP.instances.clear()
    monkeypatch.setattr(mailbox.imaplib, "IMAP4_SSL", LiveIMAP)


def session():
    s = mailbox.MailSession("gmail", "me@gmail.com")
    s.login_password("app-password")
    return s


def test_only_new_mail_raises_events(model):  # noqa: F811
    s = session()
    w = InboxWatcher(s, model, interval=3600)
    w.start()
    try:
        assert w.last_uid == 2 and w.check() == []                     # existing mail is not alerted on
        s.imap.mail[b"3"] = (SAMPLES / "phishing_example.eml").read_bytes()
        events = w.check()
        assert [e["uid"] for e in events] == ["3"] and events[0]["label"] == "Phishing" and events[0]["reason"]
        assert w.check() == []                                          # not reported twice
        st = w.status(after=0)
        assert st["watching"] and st["checked"] == 1 and len(st["events"]) == 1
        assert w.status(after=events[0]["id"])["events"] == []
    finally:
        w.stop()


def test_stays_read_only(model):  # noqa: F811
    s = session()
    w = InboxWatcher(s, model, interval=3600)
    w.start()
    s.imap.mail[b"3"] = (SAMPLES / "safe_example.eml").read_bytes()
    w.check()
    w.stop()
    selects = [c for c in s.imap.calls if c[0] == "select"]
    fetches = [c for c in s.imap.calls if c[:2] == ("uid", "FETCH")]
    assert selects and all(c[2] is True for c in selects)             # always EXAMINE (read-only)
    assert fetches and all("PEEK" in c[3] for c in fetches)
    assert not [c for c in s.imap.calls if c[:2] in (("uid", "STORE"), ("uid", "MOVE"))]


def test_connection_loss_stops_and_explains(model):  # noqa: F811
    s = session()
    w = InboxWatcher(s, model, interval=3600)
    w.start()
    s.imap.uid = lambda *a: (_ for _ in ()).throw(OSError("socket closed"))
    assert w.check() == [] and "Connect again" in w.error and not w.running
