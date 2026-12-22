from phishguard import trust
from phishguard.model import NaiveBayes, analyze_email
from phishguard.rules import Flag


def test_trusted_needs_auth_and_known_provider():
    text = "Your receipt https://www.paypal.com/activity"
    assert trust.check("service@paypal.com", text, [], auth_ok=True)
    assert trust.check("service@paypal.com", text, [], auth_ok=False) is None          # not verified
    assert trust.check("service@paypal-secure.com", text, [], auth_ok=True) is None    # unknown domain
    assert trust.check("alerts@mail.google.com", "hi", [], auth_ok=True)["domain"] == "google.com"


def test_links_must_stay_with_known_providers():
    assert trust.check("noreply@google.com", "see https://myaccount.google.com and https://www.dropbox.com/privacy", [], True)
    assert trust.check("noreply@google.com", "see https://evil.example/login", [], True) is None


def test_blocking_cases():
    assert trust.check("drive@google.com", "Sara shared a document with you", [], True) is None
    assert trust.check("noreply@google.com", "x", [Flag("ceo_fraud", "critical", "")], True) is None
    assert trust.check("noreply@google.com", "x", [Flag("lookalike_domain", "high", "")], True) is None


def test_cap():
    assert trust.cap(0.95, [Flag("credential_request", "medium", "")]) == 0.10
    assert trust.cap(0.95, [Flag("urgency", "high", "")]) == 0.55
    assert trust.cap(0.05, []) == 0.05


def test_temperature_keeps_decisions_and_softens_confidence():
    texts = ["verify your password now urgent", "account suspended click here login", "lunch tomorrow at noon",
             "meeting notes attached see you"] * 5
    labels = [1, 1, 0, 0] * 5
    m = NaiveBayes(min_df=1).fit(texts, labels)
    before = [m.predict_proba(t) for t in texts]
    m.fit_temperature(texts + ["urgent lunch meeting password"], labels + [0])
    after = [m.predict_proba(t) for t in texts]
    assert all((a >= 0.5) == (b >= 0.5) for a, b in zip(after, before))   # same decisions
    assert m.temperature >= 1


def test_saved_temperature_round_trip(tmp_path):
    m = NaiveBayes(min_df=1).fit(["verify password now", "lunch meeting today"], [1, 0])
    m.temperature = 7.5
    m.save(tmp_path / "m.json.gz")
    assert NaiveBayes.load(tmp_path / "m.json.gz").temperature == 7.5


# ---- provider short links and the verified-sender tier ----
def test_provider_short_links_are_known():
    assert trust.check("account-security-noreply@accountprotection.microsoft.com",
                       "Review https://account.live.com/consent and https://go.microsoft.com/fwlink", [], True)
    assert trust.check("noreply-accounts@google.com", "Help https://c.gle/abc https://myaccount.google.com", [], True)


JOBS = "New jobs for you https://jobs.example-careers.com/view/1 https://play.google.com/store https://www.facebook.com/x"


def test_verified_sender_needs_dmarc_age_and_aligned_links():
    v = trust.check("alerts@example-careers.com", JOBS, [], True, dmarc_pass=True, sender_age_days=4000, from_name="Careers")
    assert v["level"] == "verified" and v["domain"] == "example-careers.com" and "Careers" in v["provider"]
    assert trust.check("alerts@example-careers.com", JOBS, [], True, dmarc_pass=False, sender_age_days=4000) is None
    assert trust.check("alerts@example-careers.com", JOBS, [], True, dmarc_pass=True, sender_age_days=90) is None
    assert trust.check("alerts@example-careers.com", JOBS, [], True, dmarc_pass=True, sender_age_days=None) is None
    assert trust.check("someone@gmail.com", JOBS, [], True, dmarc_pass=True, sender_age_days=9000) is None   # free mail


def test_verified_sender_blocked_by_foreign_links_and_red_flags():
    bad = JOBS + " https://login-check.example.net/verify"
    assert trust.check("alerts@example-careers.com", bad, [], True, True, 4000) is None
    assert trust.check("alerts@example-careers.com", JOBS, [Flag("urgency", "high", "")], True, True, 4000) is None
    assert trust.check("alerts@example-careers.com", JOBS + " Sara shared a document with you", [], True, True, 4000) is None


def test_verified_sender_brand_named_in_address_and_services():
    text = "Jobs https://careers.acmecorp.com/1 https://career2.successfactors.eu/x"
    assert trust.check("AcmeCorpME@noreply1.jobs2web.com", text, [], True, True, 3000)["level"] == "verified"
    assert trust.check("Jobs@noreply1.jobs2web.com", text, [], True, True, 3000) is None


def test_needs_age_only_when_it_could_help():
    assert trust.needs_age("alerts@example-careers.com", JOBS, [], True)
    assert not trust.needs_age("alerts@example-careers.com", JOBS, [], False)
    assert not trust.needs_age("noreply@google.com", JOBS, [], True)
    assert not trust.needs_age("alerts@example-careers.com", JOBS + " https://evil.example.net", [], True)


def test_verified_cap():
    assert trust.cap(0.9, [Flag("credential_request", "medium", "")], "verified") == 0.30


def test_cloud_tracking_hosts_are_not_complex_domains():
    from phishguard.rules import check_url
    assert not [f for f in check_url("https://75phpwd9.r.us-east-1.awstrack.me/L0/x") if f.rule == "suspicious_domain"]
    assert [f for f in check_url("https://a.b.c.d.evil-login-secure-check.com/x") if f.rule == "suspicious_domain"]
