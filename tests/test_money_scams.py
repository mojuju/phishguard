from phishguard.rules import analyze


def rules_of(text):
    return {f.rule: f.severity for f in analyze(text)}


def test_payment_diversion():
    r = rules_of("Our bank account has changed. Please pay invoice INV-1 by wire transfer to the new IBAN.")
    assert r["payment_diversion"] == "high"
    assert "payment_diversion" not in rules_of("Your invoice INV-1 is attached. Thank you for your payment.")


def test_advance_fee():
    assert rules_of("You have won 1,000,000 USD! Send the processing fee of 250 USD.")["advance_fee"] == "high"
    assert "advance_fee" not in rules_of("Congratulations, you are the winner of our photo contest.")


def test_crypto_scam():
    assert rules_of("Send Bitcoin to our wallet and receive double back. Guaranteed returns.")["crypto_scam"] == "high"
    assert "crypto_scam" not in rules_of("Bitcoin price fell 3% today, analysts say.")


def test_sensitive_data_request():
    assert rules_of("Please send your passport number and CVV to claim.")["sensitive_data_request"] == "high"
    assert "sensitive_data_request" not in rules_of("Never share your CVV with anyone.")
    assert "sensitive_data_request" not in rules_of("We will never ask you to send your card number by email.")


# ---- callback, extortion, fake share, QR, OAuth ----
def test_callback_scam():
    t = ("Your subscription has been renewed and 499 USD has been charged. If you did not authorize this, "
         "call our billing team to cancel: +1 (808) 555-0142")
    assert rules_of(t)["callback_scam"] == "high"
    assert "callback_scam" not in rules_of("Your subscription has been renewed. Thank you! Questions? Call us at +1 808 555 0142.")


def test_extortion():
    t = "I hacked your device and recorded you through your camera. Pay 1000 USD in Bitcoin or I send it to all your contacts."
    assert rules_of(t)["extortion"] == "critical"
    assert "extortion" not in rules_of("How to protect your webcam from hackers: a short guide.")


def test_fake_share():
    assert rules_of("Sara shared a document with you https://docs-share.example.net/d/1")["fake_share"] == "medium"
    assert "fake_share" not in rules_of("Sara shared a document with you https://docs.google.com/document/d/1")


def test_qr_lure_and_oauth():
    assert rules_of("Scan the QR code below with your phone to finish setup.")["qr_lure"] == "medium"
    broad = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x&scope=Mail.Read%20offline_access"
    assert rules_of("Allow the app: " + broad)["oauth_consent"] == "high"
    assert rules_of("Allow: https://accounts.google.com/o/oauth2/auth?client_id=x&scope=profile")["oauth_consent"] == "medium"


def test_hard_evidence_cannot_be_outvoted_by_calm_wording():
    from phishguard.model import NaiveBayes, analyze_email
    calm = ["thanks for the lovely dinner see you soon"] * 3
    m = NaiveBayes(min_df=1).fit(calm + ["verify password urgent"], [0, 0, 0, 1])
    v = analyze_email(m, "Thanks for the lovely dinner, see you soon https://paypa1-login.example.com/x", sender_age=None)
    assert v.label == "Phishing"
    v = analyze_email(m, "Thanks for the lovely dinner, see you soon", sender_age=None)
    assert v.label == "Safe"
