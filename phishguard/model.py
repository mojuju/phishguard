"""
Multinomial Naive Bayes classifier, written from scratch in pure Python.

Idea: for every word we learn how often it appears in phishing emails and how
often in safe emails. To classify a new email we combine those word
probabilities (using Bayes' theorem) and pick the more likely class.

    log P(class | email) ∝ log P(class) + Σ log P(word | class)

Laplace smoothing (alpha) stops unseen words from giving a probability of 0.
"""
from __future__ import annotations

import gzip
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import headers, malware, response, rules, trust
from .text import tokenize

IMAGE_ONLY_WORDS = 15      # fewer words than this next to a picture = picture-only email
ML_WEIGHT = 0.75          # how much the final verdict trusts the model vs. the rules
PHISHING_THRESHOLD = 0.6
SUSPICIOUS_THRESHOLD = 0.35


class NaiveBayes:
    def __init__(self, alpha: float = 1.0, min_df: int = 2, max_features: int = 50_000):
        self.alpha = alpha
        self.min_df = min_df
        self.max_features = max_features
        self.log_prior: list[float] = [0.0, 0.0]
        self.log_likelihood: dict[str, tuple[float, float]] = {}
        self.log_unseen: tuple[float, float] = (0.0, 0.0)
        self.temperature: float = 1.0   # >1 softens Naive Bayes' over-confident probabilities

    # ---------- training ----------
    def fit(self, texts: list[str], labels: list[int]) -> "NaiveBayes":
        docs = [tokenize(t) for t in texts]

        # 1. Build the vocabulary: words seen in at least `min_df` emails, most common first.
        doc_freq = Counter()
        for tokens in docs:
            doc_freq.update(set(tokens))
        vocab = [w for w, c in doc_freq.most_common(self.max_features) if c >= self.min_df]
        vocab_set = set(vocab)

        # 2. Count every word separately for safe (0) and phishing (1) emails.
        counts = (Counter(), Counter())
        for tokens, y in zip(docs, labels):
            counts[y].update(t for t in tokens if t in vocab_set)

        # 3. Class priors: how common each class is.
        n = len(labels)
        n_phish = sum(labels)
        self.log_prior = [math.log((n - n_phish) / n), math.log(n_phish / n)]

        # 4. Word likelihoods with Laplace smoothing.
        totals = [sum(counts[c].values()) + self.alpha * len(vocab) for c in (0, 1)]
        self.log_likelihood = {
            w: (math.log((counts[0][w] + self.alpha) / totals[0]),
                math.log((counts[1][w] + self.alpha) / totals[1]))
            for w in vocab
        }
        self.log_unseen = (math.log(self.alpha / totals[0]), math.log(self.alpha / totals[1]))
        return self

    # ---------- prediction ----------
    def _log_scores(self, text: str) -> tuple[float, float]:
        safe, phish = self.log_prior
        for tok in tokenize(text):
            ll = self.log_likelihood.get(tok)
            if ll is not None:
                safe += ll[0]
                phish += ll[1]
        return safe, phish

    def logit(self, text: str) -> float:
        """log P(phish | email) - log P(safe | email), before calibration."""
        safe, phish = self._log_scores(text)
        return phish - safe

    @staticmethod
    def _sigmoid(z: float) -> float:
        if z < -700:
            return 0.0
        return 1.0 / (1.0 + math.exp(-z))

    def predict_proba(self, text: str) -> float:
        """Calibrated probability (0..1) that the email is phishing."""
        return self._sigmoid(self.logit(text) / self.temperature)

    def fit_temperature(self, texts: list[str], labels: list[int]) -> float:
        """Temperature scaling: pick T that minimises log loss on held-out emails.

        Naive Bayes multiplies hundreds of word probabilities as if they were
        independent, so it says 0% or 100% far too often. Dividing the logit by T
        keeps every prediction on the same side of 50% (accuracy, precision, recall
        and ROC-AUC don't change) but makes the confidence honest.
        """
        logits = [self.logit(t) for t in texts]

        def log_loss(t: float) -> float:
            total = 0.0
            for z, y in zip(logits, labels):
                p = min(max(self._sigmoid(z / t), 1e-12), 1 - 1e-12)
                total -= math.log(p) if y else math.log(1 - p)
            return total / len(logits)

        grid = [1.0 * (1.15 ** i) for i in range(60)]          # 1 .. ~4,000
        self.temperature = min(grid, key=log_loss)
        return self.temperature

    def predict(self, text: str) -> int:
        return int(self.predict_proba(text) >= 0.5)

    # ---------- explanations ----------
    def term_weight(self, term: str) -> float:
        """> 0 means the word points to phishing, < 0 points to safe."""
        ll = self.log_likelihood.get(term)
        return 0.0 if ll is None else ll[1] - ll[0]

    def top_terms(self, text: str, k: int = 8) -> list[tuple[str, float]]:
        seen = {t: self.term_weight(t) for t in set(tokenize(text))}
        ranked = sorted(((t, w) for t, w in seen.items() if w > 0), key=lambda x: x[1], reverse=True)
        return [(t, w) for t, w in ranked if "token" not in t][:k]

    def most_phishy_terms(self, k: int = 20) -> list[str]:
        ranked = sorted(self.log_likelihood, key=self.term_weight, reverse=True)
        return [t for t in ranked if "token" not in t][:k]

    # ---------- save / load ----------
    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "alpha": self.alpha, "min_df": self.min_df, "max_features": self.max_features,
            "log_prior": self.log_prior, "log_unseen": self.log_unseen, "temperature": self.temperature,
            "log_likelihood": self.log_likelihood,
        }
        with gzip.open(path, "wt", encoding="utf-8") as f:
            json.dump(payload, f)

    @classmethod
    def load(cls, path: str | Path) -> "NaiveBayes":
        with gzip.open(path, "rt", encoding="utf-8") as f:
            p = json.load(f)
        m = cls(p["alpha"], p["min_df"], p["max_features"])
        m.log_prior = p["log_prior"]
        m.log_unseen = tuple(p["log_unseen"])
        m.log_likelihood = {w: tuple(v) for w, v in p["log_likelihood"].items()}
        m.temperature = float(p.get("temperature", 1.0))
        return m


@dataclass
class Verdict:
    label: str                 # "Phishing" | "Suspicious" | "Safe"
    score: float               # combined risk 0..1
    ml_probability: float
    rule_score: float
    flags: list[rules.Flag] = field(default_factory=list)
    top_terms: list[tuple[str, float]] = field(default_factory=list)
    header_report: headers.HeaderReport | None = None
    attachments: list[malware.FileReport] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    if_happened: list[dict] = field(default_factory=list)
    trust: dict | None = None


def _link_intel(text: str, max_links: int = 4) -> list[rules.Flag]:
    from . import website                  # imported here to keep inbox scanning fast
    flags, seen = [], set()
    for url in rules.extract_urls(text):
        host = website.urllib.parse.urlparse(url).hostname or ""
        dom = website.registrable_domain(host) if host else ""
        if not dom or dom in seen or website.IP_HOST_RE.match(host):
            continue
        seen.add(dom)
        age = website.domain_age_days(host)
        if age is not None and age < 30:
            flags.append(rules.Flag("new_domain", "high", f"Link goes to {dom}, registered only {age} day(s) ago"))
        flags += website.reputation_flags(website.reputation(url))
        if len(seen) >= max_links:
            break
    return flags


# Hard evidence sets a minimum, so calm wording can't talk the AI out of it.
STRONG_EVIDENCE = {"lookalike_domain", "punycode_domain", "obfuscated_link", "ip_address_link", "display_name_spoof",
                   "payment_diversion", "advance_fee", "crypto_scam", "callback_scam", "sensitive_data_request",
                   "oauth_consent", "qr_code_link", "html_attachment", "double_extension", "rtlo_filename",
                   "disguised_executable", "executable_attachment", "archive_contains_program", "macro", "macro_document",
                   "hidden_characters"}
STRONG_FLOOR = 0.65            # Phishing. Other high flags (e.g. a Reply-To on another domain, common in newsletters)
                               # don't set a floor: on their own they are not proof.


def evidence_floor(score: float, flags) -> float:
    if any(f.severity in ("high", "critical") and f.rule in STRONG_EVIDENCE for f in flags):
        return max(score, STRONG_FLOOR)
    return score


_age_cache: dict[str, int | None] = {}


def _cached_domain_age(domain: str) -> int | None:
    """Domain age from RDAP, remembered for the session (one lookup per sender domain)."""
    if domain not in _age_cache:
        from . import website
        _age_cache[domain] = website.domain_age_days(domain)
    return _age_cache[domain]


def analyze_email(model: NaiveBayes, text: str, use_virustotal: bool = False, use_sandbox: bool | None = None,
                  sender_age="auto") -> Verdict:
    """Full analysis of one email: model probability + rule checks + attachments.

    Accepts either plain email text or a full raw email (.eml / "Show original").
    For a raw email, the headers and every attachment are checked too.
    """
    header_report, attachments, images = None, [], 0
    if headers.looks_like_raw_email(text):
        msg = headers.parse(text)
        header_report = headers.analyze(msg)
        # The AI reads the words; the sandbox judges the attachments. Both end up in one verdict.
        attachments = malware.scan_message(msg, use_virustotal, use_virustotal if use_sandbox is None else use_sandbox)
        text = headers.body_text(msg)
        images = sum(1 for p in msg.iter_attachments() if p.get_content_maintype() == "image")

    ml_prob = model.predict_proba(text)
    flags = rules.analyze(text) + (header_report.flags if header_report else [])
    for a in attachments:
        flags += a.flags
    if images and len(re.findall(r"[a-z0-9]+", rules.URL_RE.sub(" ", text.lower()))) < IMAGE_ONLY_WORDS:
        flags.append(rules.Flag("image_only", "medium", "The message is a picture with almost no text, a trick to hide "
                                "scam words from filters. Treat any button or QR code in it with care."))
    if use_virustotal:                     # single-email check: also look up the links' reputation and age
        flags += _link_intel(text)
    seen: set[tuple[str, str]] = set()     # the same evidence (e.g. a link repeated three times) counts once
    flags = [f for f in flags if (f.rule, f.detail) not in seen and not seen.add((f.rule, f.detail))]
    r_score = rules.rule_score(flags)
    score = ML_WEIGHT * ml_prob + (1 - ML_WEIGHT) * r_score
    if any(f.severity == "critical" for f in flags):
        score = max(score, 0.9)        # malware or a classic scam pattern overrides a calm-sounding text
    score = evidence_floor(score, flags)

    auth_ok = header_report is not None and (
        header_report.dmarc == "pass" or (header_report.dkim == "pass" and header_report.spf == "pass"))
    from_address = header_report.from_address if header_report else ""
    dmarc_pass = header_report is not None and header_report.dmarc == "pass"
    age = None
    if sender_age == "auto":
        sender_age = _cached_domain_age
    if sender_age is not None and score >= SUSPICIOUS_THRESHOLD and trust.needs_age(from_address, text, flags, dmarc_pass):
        try:
            age = sender_age(trust.sender_domain(from_address))
        except Exception:          # no network: the email simply isn't marked verified
            age = None
    trusted = trust.check(from_address, text, flags, auth_ok, dmarc_pass, age,
                          header_report.from_name if header_report else "")
    if trusted:
        score = trust.cap(score, flags, trusted["level"])

    if score >= PHISHING_THRESHOLD:
        label = "Phishing"
    elif score >= SUSPICIOUS_THRESHOLD:
        label = "Suspicious"
    else:
        label = "Safe"
    actions = malware.recommended_actions(label, flags, bool(attachments))
    if_happened = response.for_email(label, flags, text, bool(attachments))
    return Verdict(label, score, ml_prob, r_score, flags, model.top_terms(text), header_report, attachments, actions,
                   if_happened, trusted)
