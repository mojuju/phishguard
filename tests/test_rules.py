from phishguard import rules


def names(text):
    return {f.rule for f in rules.analyze(text)}


def test_ip_link_is_flagged():
    assert "ip_address_link" in names("Login here: http://192.168.1.10/verify")


def test_shortener_is_flagged():
    assert "url_shortener" in names("Click https://bit.ly/abc123 now")


def test_at_sign_obfuscation():
    assert "obfuscated_link" in names("https://paypal.com@evil.example/login")


def test_risky_attachment():
    assert "risky_attachment" in names("Open the attached invoice.exe to continue")


def test_urgency_and_credentials():
    found = names("URGENT: verify your account and send your password")
    assert {"urgency", "credential_request"} <= found


def test_clean_email_has_no_flags():
    assert rules.analyze("Hi Sara, lunch on Thursday at 1pm? See https://example.com/menu") == []


def test_rule_score_is_bounded():
    text = "urgent password winner http://1.2.3.4 https://bit.ly/x invoice.exe"
    assert 0 < rules.rule_score(rules.analyze(text)) <= 1


CEO_EMAIL = ("Hi, I'm in a meeting right now and can't talk. I need you to buy 5 gift cards "
             "for a client today and send me the codes by email. Please keep this between us. Ahmed (CEO)")


def test_ceo_fraud_full_pattern_is_critical():
    flags = [f for f in rules.analyze(CEO_EMAIL) if f.rule == "ceo_fraud"]
    assert flags and flags[0].severity == "critical"
    assert rules.rule_score(flags) == 1.0


def test_ceo_fraud_partial_pattern_is_high():
    flags = rules.analyze("Can you buy some gift cards for a client? Keep this between us.")
    assert any(f.rule == "ceo_fraud" and f.severity == "high" for f in flags)


def test_payment_request_alone_is_medium():
    flags = rules.analyze("Please process the wire transfer for invoice 4471 by Friday.")
    assert [f.severity for f in flags if f.rule == "payment_request"] == ["medium"]


def test_lookalike_links():
    assert "lookalike_domain" in names("Log in at https://paypal-secure-login.com/verify")
    assert "lookalike_domain" in names("See https://micros0ft.com/reset")
    assert "lookalike_domain" in names("Track it: https://dhl-parcel-tracking.info/x")


def test_genuine_brand_links_are_not_flagged():
    for url in ("https://www.paypal.com", "https://login.microsoftonline.com", "https://qnb.com.qa",
                "https://accounts.google.com", "https://www.pineapple.com"):
        assert "lookalike_domain" not in names(f"Visit {url} today")
