"""
The browser extension runs a JavaScript copy of the PhishGuard engine.
These tests run that copy under Node and check it gives the same answers as
the Python code: same tokens, same model probabilities, same red flags, same verdict.
"""
import json
import shutil
import subprocess
from email import message_from_string, policy
from pathlib import Path

import pytest

from phishguard import headers, rules, text, website
from phishguard.model import NaiveBayes, analyze_email
from tools.export_model import export

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")

PHISH = [
    "URGENT: your PayPal account has been suspended. Verify your account within 24 hours: http://paypa1-secure.xyz/login",
    "Dear customer, unusual activity detected. Confirm your password and credit card at http://192.168.4.20/verify now",
    "Congratulations winner! You have won a free gift. Claim your prize here https://bit.ly/3xYzAb",
    "I need you to buy 5 gift cards for a client. Keep this between us, I am in a meeting. Send me the codes.",
    "Your mailbox is full. Sign in at http://micros0ft-mail.top/office365/login to keep receiving email.",
    "Final notice: invoice_2026.pdf.exe attached. Open immediately or your account will be locked.",
] * 6
SAFE = [
    "Hi team, the meeting moved to 3pm tomorrow. See you in room 204. Thanks, Ahmed",
    "Please find the project report attached. Let me know if you have questions about section 2.",
    "Lunch on Friday? The new place near the office opens at 12:30.",
    "The lecture notes for week 5 are uploaded to the course page https://moodle.qu.edu.qa/course/12",
    "Can you review my pull request on github.com when you are free? It fixes the login page CSS.",
    "Your order #48213 has shipped and will arrive on Tuesday. Track it at https://www.amazon.com/orders",
] * 6

TEXTS = PHISH[:6] + SAFE[:6] + [
    "Our bank account has changed. Please pay invoice INV-1 by wire transfer to the new IBAN.",
    "You have won 1,000,000 USD! Send the processing fee and your passport number.",
    "Send Bitcoin to our wallet and receive double back. Guaranteed returns.",
    "Your subscription has been renewed and 499 USD has been charged. If you did not authorize this, call our billing team to cancel: +1 (808) 555-0142",
    "I hacked your device and recorded you through your camera. Pay in Bitcoin or I send it to all your contacts.",
    "Sara shared a document with you https://docs-share.example.net/d/1",
    "Scan the QR code below. https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x&scope=Mail.Read",
    "مرحبا، تم تعليق حسابك. Verify at http://qnb-secure-verify.com/login ١٢٣ 123,456.78 €50 $ 20 £3",
    "Contact me at john.doe+test@example.co.uk or jane@mail.example.com. Price: $1,200.50!",
    "CAPS LOCK PASSWORD RESET www.example.com/reset?id=123 don't wait, can't talk, it's urgent",
    "Wire transfer needed today. Keep this confidential, I'm travelling and can't take calls. - CEO",
    "Please update the bank details for supplier payments. New bank details attached in details.docm",
    "Hello http://user@evil.example.com/path and https://xn--pypal-4ve.com and http://a-b-c-d.example.com",
    "", "   ", "a an the", "Login PIN SSN social security log in sign in",
    "Verify: https://www.google.com/url?q=http://paypal-account-verify.example/login&source=gmail&ust=1797853871350000&sa=E",
    "Open https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fmicros0ft-login.top%2Fowa&data=05 now",
    "Wrapped but harmless: https://www.google.com/url?q=javascript:alert(1)&sa=D and https://www.google.com/search?q=x",
]
HOSTS = ["paypal.com", "paypa1.com", "paypal-secure-login.com", "paypai.com", "micros0ft.com", "microsoftonline.com",
         "googleusercontent.com", "pineapple.com", "qnb.com.qa", "qnb-verify.com", "login.live.com", "amaz0n.co.uk",
         "applesupport.net", "mannai.com.qa", "mannai-hr.com", "netflix.com", "netflx.com", "dhl-tracking.info", "10.0.0.1", ""]
URLS = ["http://paypa1.com/login", "https://bit.ly/abc", "http://1.2.3.4/a", "http://user@evil.com/", "https://a.b.c.d.e.com",
        "https://xn--pple-43d.com", "https://www.google.com/search?q=x", "http://paypal.com.secure-check.xyz/verify"]
STATIC = URLS + ["paypa1-secure-login.xyz/verify", "javascript:alert(1)", "https://evil.top:8080/paypal/login",
                 "https://example.com/" + "a" * 160, "https://example.com/%61%62%63%64%65%66%67", "data:text/html,hi",
                 "https://safe-site.com/microsoft/news", "not a url", "https://"]
SENDERS = [("PayPal Security", "service@paypal-account-verify.com"), ("PayPal", "service@paypal.com"),
           ("IT Support Team", "helpdesk2026@gmail.com"), ("ceo@company.com", "ceo.company@gmail.com"),
           ("Microsoft account team", "account-security-noreply@accountprotection.microsoft.com"),
           ("Ahmed", "ahmed@gmail.com"), ("QNB Alerts", "alerts@qnb-secure.net"), ("Office 365 Admin", "admin@0ffice-mail.com")]
FILES = ["invoice.pdf", "invoice.pdf.exe", "photo.jpg.scr", "report.docm", "setup.exe", "image.iso",
         "doc\u202Efdp.exe", "page.html", "files.zip", "notes.txt", "noext"]


GOOGLE_NOTICE = ("You're receiving this email because you used Sign in with Google to sign in to Dropbox. "
                 "Keep track of your Google Account data. If you want to stop using Sign in with Google, go to your "
                 "Google Account: https://myaccount.google.com/connections Review Dropbox's Privacy Policy "
                 "https://www.dropbox.com/privacy. Even if you unsubscribe you will continue to receive security alerts.")
TRUSTED = [
    # genuine provider notice -> trusted
    ("Google", "noreply-accounts@google.com", "You shared some Google Account data with Dropbox", GOOGLE_NOTICE),
    # same words, look-alike sender -> not trusted
    ("Google", "noreply@google-accounts-security.com", "You shared some Google Account data with Dropbox", GOOGLE_NOTICE),
    # real sender but link to an unknown site -> not trusted
    ("Google", "no-reply@accounts.google.com", "Security alert", "Verify your account at http://g00gle-login.xyz/verify now"),
    # share notification from the real address -> not trusted (the shared file can be a scam)
    ("Google Drive", "drive-shares-dm-noreply@google.com", "Invoice", "Ahmed shared a document with you https://docs.google.com/document/d/1"),
    # CEO fraud from a free account -> not trusted
    ("CEO", "ceo.office@gmail.com", "Quick favour", "Buy gift cards, keep this between us, I am in a meeting."),
]


@pytest.fixture(scope="module")
def model():
    m = NaiveBayes(min_df=1).fit(PHISH + SAFE, [1] * len(PHISH) + [0] * len(SAFE))
    m.temperature = 3.5      # exercise calibration in the export and both engines
    return m


def file_cases():
    import base64, os
    from tests.test_exploits import docx, rels
    from tests.test_malware import make_zip
    samples = ROOT / "samples" / "test-files"
    usc = "!x-" + "usc:"
    cases = [(p.name, p.read_bytes()) for p in sorted(samples.iterdir()) if p.suffix != ".md"]
    cases += [
        ("cv.docx", docx({"word/_rels/settings.xml.rels": rels(("attachedTemplate", "http://203.0.113.5/t.dotm", ' TargetMode="External"'))})),
        ("doc.docx", docx({"word/_rels/document.xml.rels": rels(("oleObject", "mht" + "ml:http://x/y.html" + usc + "http://x", ' TargetMode="External"'))})),
        ("ole.docx", docx({"word/_rels/document.xml.rels": rels(("oleObject", "http://203.0.113.5/o.bin", ' TargetMode="External"'))})),
        ("ok.docx", docx({"word/_rels/document.xml.rels": rels(("hyperlink", "https://example.com", ' TargetMode="External"'))})),
        ("dde.docx", docx({"word/document.xml": b'<w:document xmlns:w="w"><w:body><w:p><w:r><w:instrText> DDEAUTO c:\\x "y"</w:instrText></w:r></w:p></w:body></w:document>'})),
        ("eq.docx", docx({"word/embeddings/oleObject1.bin": b"\xd0\xcf" + b"Equation" + b".3"})),
        ("ax.docx", docx({"word/activeX/activeX1.xml": b"<ax/>"})),
        ("macro.docm", make_zip({"word/document.xml": b"<x/>", "word/vbaProject.bin": b"VBA"})),
        ("files.zip", make_zip({"report.txt": b"hello"}, encrypted=True)),
        ("bundle.zip", make_zip({"invoice.pdf.exe": b"MZ"})),
        ("order.doc", b"{\\rtf1{\\object\\objemb{\\*\\objclass Equation" + b".3}{\\*\\objdata 0105}}}"),
        ("hex.rtf", b"{\\rtf1{\\object{\\*\\objdata 0105 " + b"4571756174" + b"696f6e2e33" + b"}}}"),
        ("auto.rtf", b"{\\rtf1{\\object\\objupdate{\\*\\objdata 0105}}}"),
        ("bad.rtf", b"{\\rt1 hello}"), ("fine.rtf", b"{\\rtf1\\ansi Hello}"),
        ("s.pdf", b"%PDF-1.7\n/Open#41ction /J#61vaScript /RichMedia /JBIG2Decode /XFA /SubmitForm /Launch /EmbeddedFile\n%%EOF"),
        ("page.html", b"<html><script>var s=unescape('" + b"%u9090" * 20 + b"')</script></html>"),
        ("login.htm", b"<html><form><input type=password></form></html>"),
        ("smuggle.html", b"<html><script>var d=atob('UEsDBA==');var u=URL.createObjectURL(new Blob([d]));a.download='x.zip'</script></html>"),
        ("noise.txt", b"x" + os.urandom(9000)), ("fake.pdf", b"MZ\x90\x00 program"), ("setup.exe", b"MZ" + os.urandom(6000)),
        ("doc\u202efdp.exe", b"MZ"), ("photo.jpg.scr", b"MZ"), ("image.iso", b"\x00" * 10),
        ("short.pdf", bytes([0x4c, 0, 0, 0, 1, 0x14, 2, 0]) + b"lnk"), ("empty.bin", b""),
    ]
    return [(n, d) for n, d in cases]


FILE_CASES = file_cases()


def raw_cases():
    import base64
    samples = ROOT / "samples"
    cases = [p.read_text(encoding="utf-8") for p in sorted(samples.glob("*.eml"))]
    b64 = base64.b64encode("Your account is locked. Verify now at http://paypa1-login.top/v".encode()).decode()
    att = base64.b64encode(b"MZ\x90\x00 not really a pdf").decode()
    cases += [
        # HTML only: the real link hides behind "Click here", entities in the text
        "From: PayPal <service@paypal-secure-alerts.com>\nTo: me@example.com\nSubject: Action required\nMIME-Version: 1.0\n"
        "Content-Type: text/html; charset=utf-8\n\n<html><body><p>Dear customer,&nbsp;your account is <b>suspended</b> &amp; locked.</p>"
        "<a href=\"http://paypa1-verify.top/login?id=1&amp;x=2\">Click here</a> to verify your password.</body></html>\n",
        # multipart/alternative: plain text wins over HTML
        "From: Ahmed <ahmed@company.example>\nTo: me@example.com\nSubject: Lunch\nMIME-Version: 1.0\n"
        "Content-Type: multipart/alternative; boundary=\"ALT\"\n\npreamble\n--ALT\nContent-Type: text/plain; charset=us-ascii\n\n"
        "Lunch at 1pm tomorrow?\n--ALT\nContent-Type: text/html\n\n<p>Lunch at <b>1pm</b> tomorrow?</p>\n--ALT--\nepilogue\n",
        # base64 body, encoded subject and sender name, failed DMARC, Reply-To elsewhere
        "Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=bank.example; dkim=none; dmarc=fail header.from=bank.example\n"
        "From: =?UTF-8?B?QmFuayBTZWN1cml0eQ==?= <security@bank.example>\nReply-To: help@gmail.com\nReturn-Path: <bounce@mailer.xyz>\n"
        "To: me@example.com\nSubject: =?UTF-8?Q?Urgent=3A_account_locked?=\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n"
        "Content-Transfer-Encoding: base64\n\n" + b64 + "\n",
        # quoted-printable with soft line breaks
        "From: IT Support Team <it.helpdesk2026@gmail.com>\nTo: me@example.com\nSubject: Mailbox full\nMIME-Version: 1.0\n"
        "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\nYour mailbox is full. Sign in at http:/=\n"
        "/192.168.7.20/owa within 24 hours or lose your email. =E2=80=94 IT\n",
        # mixed with a disguised program attachment
        "From: Sara <sara@company.example>\nTo: me@example.com\nSubject: Invoice\nMIME-Version: 1.0\n"
        "Content-Type: multipart/mixed; boundary=MIX\n\n--MIX\nContent-Type: text/plain\n\nPlease find the invoice attached.\n"
        "--MIX\nContent-Type: application/pdf; name=\"invoice.pdf\"\nContent-Disposition: attachment; filename=\"invoice.pdf\"\n"
        "Content-Transfer-Encoding: base64\n\n" + att + "\n--MIX--\n",
        # genuine Google notice with DMARC pass: verified sender
        "Authentication-Results: mx.google.com; dkim=pass header.i=@accounts.google.com; spf=pass; dmarc=pass header.from=google.com\n"
        "From: Google <no-reply@accounts.google.com>\nTo: me@gmail.com\nSubject: Security alert\nMIME-Version: 1.0\n"
        "Content-Type: text/plain; charset=UTF-8\n\nA new sign-in on Windows. If this was you, you don't need to do anything. "
        "Check activity: https://myaccount.google.com/notifications\n",
        # picture-only email (inline image, almost no text)
        "From: Notice <notice@shop.example>\nTo: me@example.com\nSubject: Notice\nMIME-Version: 1.0\n"
        "Content-Type: multipart/mixed; boundary=IMG\n\n--IMG\nContent-Type: text/plain\n\nSee below.\n"
        "--IMG\nContent-Type: image/png; name=\"n.png\"\nContent-Disposition: attachment; filename=\"n.png\"\n"
        "Content-Transfer-Encoding: base64\n\niVBORw0KGgoAAAAA\n--IMG--\n",
        # "Re:" that isn't a reply
        "From: Omar <omar@supplier.example>\nTo: me@example.com\nSubject: RE: Invoice 7781\nMIME-Version: 1.0\n"
        "Content-Type: text/plain\n\nAs discussed, please process the payment today.\n",
    ]
    return cases


RAW_CASES = raw_cases()

TRUST_CHECKS = [
    ["no-reply@mail.anthropic.com", "Anthropic", "Sign in https://claude.ai/magic-link#abc", True, None],
    ["noreply@tm.openai.com", "OpenAI", "Log in https://chatgpt.com/auth https://auth.openai.com/x", True, None],
    ["noreply-accounts@google.com", "Google", "Help https://c.gle/a https://myaccount.google.com", True, None],
    ["x@accountprotection.microsoft.com", "Microsoft", "https://account.live.com/c https://go.microsoft.com/f", True, None],
    ["alerts@example-careers.com", "Careers", "Jobs https://jobs.example-careers.com/1 https://www.facebook.com/x", True, 4000],
    ["alerts@example-careers.com", "Careers", "Jobs https://jobs.example-careers.com/1", True, 100],
    ["alerts@example-careers.com", "", "Jobs https://jobs.example-careers.com/1 https://evil.example.net", True, 4000],
    ["AcmeME@noreply1.jobs2web.com", "", "https://careers.acmecorp.com/1 https://career2.successfactors.eu/x", True, 3000],
    ["boss@gmail.com", "CEO", "Pay https://jobs.example-careers.com", True, 9000],
    ["alerts@example-careers.com", "", "URGENT verify your password now https://jobs.example-careers.com", True, 4000],
    ["alerts@example-careers.com", "", "Jobs https://jobs.example-careers.com/1", False, 4000],
]


@pytest.fixture(scope="module")
def js(model):
    jobs = {
        "model": export(model),
        "tokens": TEXTS, "rules": TEXTS, "urls": URLS, "hosts": HOSTS, "static": STATIC,
        "sender": SENDERS, "files": FILES, "proba": TEXTS, "verdicts": TEXTS,
        "trusted": [{"from_name": n, "from_address": a, "subject": s, "body": b} for n, a, s, b in TRUSTED],
        "raws": RAW_CASES,
        "trust_checks": TRUST_CHECKS,
        "files_scan": [{"name": n, "b64": __import__("base64").b64encode(d).decode()} for n, d in FILE_CASES],
    }
    res = subprocess.run([NODE, str(ROOT / "tests" / "js" / "engine_harness.js"), str(ROOT / "extension")],
                         input=json.dumps(jobs), capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def triples(flags):
    return [[f.rule, f.severity, f.detail] for f in flags]


def test_tokenizer_matches(js):
    assert js["tokens"] == [text.tokenize(t) for t in TEXTS]


def test_text_rules_match(js):
    assert js["rules"] == [triples(rules.analyze(t)) for t in TEXTS]


def test_url_rules_match(js):
    assert js["urls"] == [triples(rules.check_url(u)) for u in URLS]
    assert js["lookalike"] == [rules.lookalike_brand(h) for h in HOSTS]


def test_website_static_checks_match(js):
    assert js["static"] == [triples(website.static_checks(website.normalize(u))) for u in STATIC]


def test_sender_checks_match(js):
    expected = []
    for name, addr in SENDERS:
        msg = message_from_string(f'From: "{name}" <{addr}>\nSubject: hi\n\nbody', policy=policy.default)
        expected.append(triples(headers.analyze(msg).flags))
    assert js["sender"] == expected


def test_file_name_checks_match(js):
    from phishguard import malware
    expected = []
    for name in FILES:
        rep = malware.FileReport(filename=name, size=0, sha256="", real_type="")
        malware._check_name(rep)
        flags = triples(rep.flags)
        ext = name.lower().rsplit(".", 1)[-1] if "." in name else ""
        if not flags and ext in malware.HTML_EXT:       # name-only extras the extension adds
            flags = [["html_attachment", "medium", f"{name}: web page attachments are often fake sign-in pages"]]
        if not flags and ext in malware.ARCHIVE_EXT:
            flags = [["archive_attachment", "low", f"{name}: archives can hide programs; only open it if you expected it"]]
        expected.append(flags)
    assert js["files"] == expected


def test_model_probabilities_match(js, model):
    for t, p in zip(TEXTS, js["proba"]):
        assert p == pytest.approx(model.predict_proba(t), abs=1e-4), t


def test_verdicts_match(js, model):
    order = ["critical", "high", "medium", "low"]
    for t, got in zip(TEXTS, js["verdicts"]):
        v = analyze_email(model, t)
        assert got["label"] == v.label, t
        assert got["score"] == pytest.approx(v.score, abs=1e-4), t
        exp = sorted(triples(v.flags), key=lambda f: order.index(f[1]))
        seen, dedup = set(), []
        for f in exp:
            if (f[0], f[2]) not in seen:
                seen.add((f[0], f[2]))
                dedup.append(f)
        assert got["flags"] == dedup, t
        assert got["actions"] == v.actions, t
        assert got["if_happened"] == [s["id"] for s in v.if_happened], t


def test_export_round_trip(model, tmp_path):
    from tools import export_model
    path = tmp_path / "m.json.gz"
    model.save(path)
    out = tmp_path / "model.json"
    assert export_model.main(["--model", str(path), "--out", str(out), "--metrics", str(ROOT / "reports" / "metrics.json")]) == 0
    data = json.loads(out.read_text())
    assert data["format"] == "phishguard-nb-1" and data["weights"] and data["metrics"]["accuracy"] == 0.9709


def eml(name, addr, subject, body, auth="spf=pass dkim=pass dmarc=pass"):
    return (f"Authentication-Results: mx.example.com; {auth}\nFrom: \"{name}\" <{addr}>\nTo: me@example.com\n"
            f"Subject: {subject}\nMIME-Version: 1.0\nContent-Type: text/plain\n\n{body}\n")


def test_temperature_is_exported_and_used(js, model):
    assert js["temperature"] == pytest.approx(3.5)


def test_trusted_sender_matches_python(js, model):
    expected_trusted = [True, False, False, False, False]
    for (name, addr, subject, body), got, want in zip(TRUSTED, js["trusted"], expected_trusted):
        v = analyze_email(model, eml(name, addr, subject, body))
        assert (v.trust is not None) == want, addr
        assert (got["trust"] is not None) == want, addr
        if want:
            assert v.score <= 0.10 and got["score"] <= 0.10 and v.label == got["label"] == "Safe"


def test_file_scanner_matches_python(js):
    from phishguard import malware, response
    assert len(js["fileScans"]) == len(FILE_CASES) >= 30
    for (name, data), got in zip(FILE_CASES, js["fileScans"]):
        rep = malware.scan_file(name, data)
        label = {"Malicious": "Phishing", "Suspicious": "Suspicious"}.get(rep.verdict, "Safe")
        actions = malware.recommended_actions(label, rep.flags, True) if rep.flags else [
            "No known threats found. Only open files you were expecting, from people you know."]
        assert got["real_type"] == rep.real_type, name
        assert got["sha256"] == rep.sha256, name
        assert got["flags"] == [[f.rule, f.severity, f.detail] for f in rep.flags], name
        assert got["verdict"] == rep.verdict, name
        assert got["actions"] == actions, name
        assert got["if_happened"] == [s["id"] for s in response.for_file(rep.verdict)], name


def test_raw_email_matches_python(js, model):
    from phishguard import headers
    assert len(js["raws"]) == len(RAW_CASES) >= 9
    for raw, got in zip(RAW_CASES, js["raws"]):
        msg = headers.parse(raw)
        assert got["body"] == headers.body_text(msg), raw[:60]
        h = headers.analyze(msg)
        for k in ("from_name", "from_address", "reply_to", "return_path", "spf", "dkim", "dmarc"):
            assert got["headers"][k] == getattr(h, k), (k, raw[:60])
        v = analyze_email(model, raw)
        order = ["critical", "high", "medium", "low"]
        assert got["flags"] == sorted([[f.rule, f.severity, f.detail] for f in v.flags], key=lambda f: order.index(f[1])), raw[:60]
        assert got["label"] == v.label and got["score"] == pytest.approx(v.score, abs=1e-4), raw[:60]
        assert got["actions"] == v.actions and got["if_happened"] == [s["id"] for s in v.if_happened]
        assert got["trust"] == (v.trust is not None)
        assert got["files"] == [[a.filename, a.sha256, a.verdict] for a in v.attachments]


def test_trust_checks_match_python(js):
    from phishguard import rules, trust
    for (addr, name, text, dmarc, age), got in zip(TRUST_CHECKS, js["trustChecks"]):
        flags = rules.analyze(text)
        t = trust.check(addr, text, flags, dmarc, dmarc, age, name)
        assert got["level"] == (t["level"] if t else None), addr
        assert got["needsAge"] == trust.needs_age(addr, text, flags, dmarc), addr
        assert got["note"] == (t["note"] if t else None), addr
    assert [g["level"] for g in js["trustChecks"]][:5] == ["provider"] * 4 + ["verified"]
