from phishguard import response
from phishguard.rules import Flag


def ids(scenarios):
    return [s["id"] for s in scenarios]


def test_safe_email_has_no_guide():
    assert response.for_email("Safe", [], "hello") == []


def test_password_phish_guide():
    flags = [Flag("credential_request", "medium", "x"), Flag("lookalike_domain", "high", "x")]
    out = ids(response.for_email("Phishing", flags, "verify at http://paypa1.xyz your card"))
    assert out[:2] == ["clicked", "password"]
    assert "card" in out and out[-1] == "report"


def test_ceo_fraud_puts_money_first():
    out = ids(response.for_email("Phishing", [Flag("ceo_fraud", "critical", "x")], "wire the funds today"))
    assert out[0] == "money"


def test_attachment_first_when_present():
    out = ids(response.for_email("Suspicious", [], "see attached", has_attachments=True))
    assert out[0] == "attachment"


def test_file_and_website():
    assert response.for_file("Clean") == []
    assert ids(response.for_file("Malicious")) == ["attachment", "report"]
    assert response.for_website("Safe", []) == []
    assert ids(response.for_website("Dangerous", [Flag("drive_by_download", "high", "x")]))[:2] == ["visited", "attachment"]
