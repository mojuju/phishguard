"""Fixes found by testing on real public email corpora (SpamAssassin ham, phishing_pot)."""
from phishguard import headers
from phishguard.rules import analyze, lookalike_brand


def hdr_rules(raw):
    return {f.rule: f.severity for f in headers.analyze(headers.parse(raw)).flags}


BASE = "From: News <news@lists.newsco.test>\nTo: me@example.com\nSubject: {subj}\n{extra}MIME-Version: 1.0\n\nHello\n"


def test_mailing_lists_may_set_reply_to_and_bounce_address():
    lst = BASE.format(subj="Re: weekly digest", extra="List-Id: <dev.lists.example.org>\nReply-To: dev@other.example.net\n"
                      "Return-Path: <bounce@mailer.example.net>\n")
    r = hdr_rules(lst)
    assert "reply_to_mismatch" not in r and "return_path_mismatch" not in r and "fake_reply" not in r


def test_reply_to_free_mail_is_the_strong_sign():
    free = BASE.format(subj="Invoice", extra="Reply-To: accounts.dept2026@gmail.com\n")
    other = BASE.format(subj="Invoice", extra="Reply-To: help@supportdesk.test\n")
    assert hdr_rules(free)["reply_to_mismatch"] == "high"
    assert hdr_rules(other)["reply_to_mismatch"] == "medium"


def test_same_company_address_in_name_is_not_spoofing():
    raw = "From: TomGardner@fool.example <subscriber@fool.example>\nTo: me@example.com\nSubject: Tips\n\nHi\n"
    assert "display_name_spoof" not in hdr_rules(raw)


def test_brand_inside_a_longer_subdomain_word():
    assert lookalike_brand("applecore.lockergnome.example") is None
    assert lookalike_brand("paypal.evil.example") == "paypal"
    assert lookalike_brand("paypalsecure.example") == "paypal"


def test_sender_domain_imitating_a_brand():
    raw = "From: Service <info@paypal-account-help.example>\nTo: me@example.com\nSubject: Hi\n\nHi\n"
    assert hdr_rules(raw)["sender_lookalike"] == "high"


def test_hidden_characters_and_other_languages():
    hidden = "Reminder: We\u2019ve U\U000e0139pgra\U000e0139ded Our Se\U000e0139cu\U000e0139rit\U000e0139y"
    assert any(f.rule == "hidden_characters" for f in analyze(hidden))
    assert not any(f.rule == "hidden_characters" for f in analyze("Big sale \u034f \u200c \u034f \u200c today"))
    rules = {f.rule for f in analyze("Ihr Konto wurde gesperrt. Bitte bestätigen Sie Ihr Passwort.")}
    assert {"urgency", "credential_request"} <= rules
    assert "credential_request" in {f.rule for f in analyze("الرجاء تسجيل الدخول لتأكيد حسابك")}


def test_file_name_in_text_is_only_a_medium_sign():
    assert {f.rule: f.severity for f in analyze("grab libgcj.zip from the mirror")}["risky_attachment"] == "medium"
