"""Raw-email checks added for picture-only emails, fake replies and HTML smuggling (Python side)."""
from email.message import EmailMessage

from phishguard import headers, malware
from phishguard.model import NaiveBayes, analyze_email

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def model():
    return NaiveBayes(min_df=1).fit(["verify your password now", "lunch at noon tomorrow"], [1, 0])


def raw(subject, body, image=False, html=None, reply=False):
    m = EmailMessage()
    m["From"] = "Someone <someone@example.org>"
    m["To"] = "me@example.org"
    m["Subject"] = subject
    if reply:
        m["In-Reply-To"] = "<abc@example.org>"
    m.set_content(body)
    if image:
        m.add_attachment(PNG, maintype="image", subtype="png", filename="notice.png")
    if html:
        m.add_attachment(html, maintype="text", subtype="html", filename="invoice.html")
    return m.as_string()


def rules_of(v):
    return {f.rule: f.severity for f in v.flags}


def test_image_only():
    assert rules_of(analyze_email(model(), raw("Notice", "See below.", image=True), sender_age=None))["image_only"] == "medium"
    long = "Here is the photo from the team dinner last week. " * 3
    assert "image_only" not in rules_of(analyze_email(model(), raw("Dinner", long, image=True), sender_age=None))


def test_fake_reply():
    msg = headers.parse(raw("RE: Invoice 7781", "As discussed, see attached."))
    assert any(f.rule == "fake_reply" for f in headers.analyze(msg).flags)
    msg = headers.parse(raw("RE: Invoice 7781", "As discussed.", reply=True))
    assert not any(f.rule == "fake_reply" for f in headers.analyze(msg).flags)


def test_html_smuggling():
    page = b"<html><script>var b=atob('UEsDBA==');var blob=new Blob([b]);a.download='invoice.zip';</script></html>"
    rep = malware.scan_file("invoice.html", page)
    assert any(f.rule == "html_smuggling" and f.severity == "critical" for f in rep.flags)
