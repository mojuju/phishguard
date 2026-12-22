from pathlib import Path

from phishguard import headers

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def report(name):
    raw = (SAMPLES / name).read_text(encoding="utf-8")
    assert headers.looks_like_raw_email(raw)
    return headers.analyze(headers.parse(raw))


def rule_names(rep):
    return {f.rule for f in rep.flags}


def test_phishing_headers_are_flagged():
    rep = report("phishing_example.eml")
    assert rep.spf == "fail" and rep.dmarc == "fail"
    assert {"spf_fail", "dmarc_fail", "reply_to_mismatch",
            "return_path_mismatch", "display_name_spoof"} <= rule_names(rep)


def test_safe_headers_have_no_flags():
    rep = report("safe_example.eml")
    assert rep.spf == rep.dkim == rep.dmarc == "pass"
    assert rep.flags == []


def test_body_is_extracted():
    raw = (SAMPLES / "phishing_example.eml").read_text(encoding="utf-8")
    body = headers.body_text(headers.parse(raw))
    assert "Verify your account" in body and "Authentication-Results" not in body


def test_plain_text_is_not_treated_as_raw_email():
    assert not headers.looks_like_raw_email("Hi team, the meeting is on Sunday.")


def test_freemail_impersonation():
    raw = "From: IT Support Team <it.support.desk@gmail.com>\nSubject: Reset\nDate: x\n\nReset your password"
    rep = headers.analyze(headers.parse(raw))
    assert "freemail_impersonation" in rule_names(rep)
