"""Cloud sandbox client, tested against a fake Hybrid Analysis API (no network, no real uploads)."""
import io
import json
import urllib.error

import pytest

from phishguard import sandbox

SHA = "a" * 64


class FakeHA:
    def __init__(self):
        self.calls = []
        self.state = "IN_PROGRESS"
        self.known = {}

    def urlopen(self, req, timeout=None):
        url, method = req.full_url, req.get_method()
        self.calls.append((method, url, req.headers, req.data))
        assert req.headers["Api-key"] == "test-key" and req.headers["User-agent"] == "Falcon Sandbox"
        path = url.replace(sandbox.BASE, "")
        if method == "GET" and path.startswith("/report/") and path.endswith("/summary") and ":" in path:
            sha = path.split("/")[2].split(":")[0]
            if sha not in self.known:
                raise urllib.error.HTTPError(url, 404, "not found", {}, io.BytesIO(b""))
            return io.BytesIO(json.dumps(self.known[sha]).encode())
        if method == "POST" and path == "/submit/file":
            return io.BytesIO(json.dumps({"job_id": "job123abc", "sha256": SHA, "environment_id": 160}).encode())
        if path == "/report/job123abc/state":
            return io.BytesIO(json.dumps({"state": self.state}).encode())
        if path == "/report/job123abc/summary":
            return io.BytesIO(json.dumps({"sha256": SHA, "verdict": "malicious", "threat_score": 95, "av_detect": 61,
                                          "vx_family": "Trojan.Generic", "environment_description": "Windows 10 64 bit",
                                          "signatures": [{"name": "Writes to autostart", "threat_level": 2, "description": "persistence"},
                                                         {"name": "Reads registry", "threat_level": 0}]}).encode())
        raise AssertionError(path)


@pytest.fixture
def ha(monkeypatch):
    fake = FakeHA()
    monkeypatch.setenv("PHISHGUARD_HA_API_KEY", "test-key")
    monkeypatch.setattr(sandbox.urllib.request, "urlopen", fake.urlopen)
    return fake


def test_not_configured_does_nothing(monkeypatch):
    monkeypatch.delenv("PHISHGUARD_HA_API_KEY", raising=False)
    assert sandbox.lookup(SHA) is None and not sandbox.configured()
    with pytest.raises(sandbox.SandboxError):
        sandbox.submit("x.exe", b"MZ")


def test_lookup_sends_only_the_fingerprint(ha):
    assert sandbox.lookup(SHA) is None                        # unknown file: no upload happens
    assert all(c[3] is None for c in ha.calls)               # no request body at all
    ha.known[SHA] = {"verdict": "suspicious", "threat_score": 55, "signatures": []}
    r = sandbox.lookup(SHA)
    assert r["verdict"] == "suspicious" and [f.rule for f in sandbox.flags_for(r, "a.pdf")] == ["sandbox_suspicious"]


def test_submit_poll_and_report(ha):
    job = sandbox.submit('in"voice.pdf', b"%PDF-1.4 test")
    body = ha.calls[-1][3]
    assert job["job_id"] == "job123abc" and b'name="environment_id"\r\n\r\n160' in body and b'filename="in_voice.pdf"' in body
    assert sandbox.report("job123abc") == {"status": "running", "state": "IN_PROGRESS"}
    ha.state = "SUCCESS"
    r = sandbox.report("job123abc")
    assert r["verdict"] == "malicious" and r["threat_score"] == 95 and r["family"] == "Trojan.Generic"
    assert [s["name"] for s in r["signatures"]] == ["Writes to autostart"]          # informative ones dropped
    assert sandbox.flags_for(r, "x")[0].severity == "critical"


def test_bad_job_id_and_auth_errors(ha, monkeypatch):
    with pytest.raises(sandbox.SandboxError):
        sandbox.report("../../etc")

    def denied(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "forbidden", {}, io.BytesIO(b""))
    monkeypatch.setattr(sandbox.urllib.request, "urlopen", denied)
    with pytest.raises(sandbox.SandboxError, match="refused the API key"):
        sandbox.lookup(SHA)


def test_ai_and_sandbox_judge_the_same_email(ha):
    """A polite email with a harmless-looking attachment: the words look safe, the sandbox knows the file."""
    import base64
    import hashlib
    from phishguard.model import NaiveBayes, analyze_email
    attachment = b"%PDF-1.4\n% totally normal looking invoice\n%%EOF"
    ha.known[hashlib.sha256(attachment).hexdigest()] = {"verdict": "malicious", "threat_score": 100, "vx_family": "Agent Tesla"}
    raw = ("From: Sara <sara@company.example>\nTo: me@example.com\nSubject: Invoice for March\nMIME-Version: 1.0\n"
           "Content-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nHi, please find the invoice attached. Thanks, Sara\n"
           "--B\nContent-Type: application/pdf\nContent-Disposition: attachment; filename=invoice.pdf\nContent-Transfer-Encoding: base64\n\n"
           + base64.b64encode(attachment).decode() + "\n--B--\n")
    m = NaiveBayes(min_df=1).fit(["please find the invoice attached thanks", "verify your password now urgent"], [0, 1])
    without = analyze_email(m, raw, use_sandbox=False)
    with_sb = analyze_email(m, raw, use_sandbox=True)
    assert without.label == "Safe"                                     # the AI alone is fooled
    assert with_sb.label == "Phishing" and with_sb.score >= 0.9        # the sandbox turns the verdict
    assert any(f.rule == "sandbox_malicious" and "Agent Tesla" in f.detail for f in with_sb.flags)
    assert with_sb.attachments[0].sandbox["verdict"] == "malicious"
    assert all(c[3] is None for c in ha.calls)                        # only the fingerprint was sent
