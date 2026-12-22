/*
 * PhishGuard engine - Naive Bayes model (inference only).
 *
 * The Python trainer stores two log-likelihoods per word. For a two-class
 * Naive Bayes only their difference matters, so tools/export_model.py ships
 *   bias      = log P(phish) - log P(safe)
 *   weights[w] = log P(w | phish) - log P(w | safe)
 * and P(phish | email) = sigmoid(bias + sum of weights of every token).
 * This gives the same probability as NaiveBayes.predict_proba in Python.
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});

  class NaiveBayes {
    constructor(data) {
      if (!data || typeof data.bias !== "number" || !data.weights) throw new Error("Invalid PhishGuard model file");
      this.bias = data.bias;
      this.temperature = data.temperature > 0 ? data.temperature : 1;   // calibration (see NaiveBayes.fit_temperature)
      this.weights = new Map(Object.entries(data.weights));
      this.info = { version: data.version || "", trainedOn: data.trained_on || null, metrics: data.metrics || null,
        terms: this.weights.size, calibrated: this.temperature !== 1 };
    }

    logit(text) {
      let z = this.bias;
      for (const tok of PG.text.tokenize(text)) {
        const w = this.weights.get(tok);
        if (w !== undefined) z += w;
      }
      return z;
    }

    predictProba(text) {
      const z = this.logit(text) / this.temperature;
      if (z < -700) return 0;
      return 1 / (1 + Math.exp(-z));
    }

    /** Words in this email that pushed it towards phishing, strongest first. */
    topTerms(text, k = 8) {
      const seen = new Set(PG.text.tokenize(text));
      return [...seen]
        .map((t) => [t, this.weights.get(t) || 0])
        .filter(([t, w]) => w > 0 && !t.includes("token"))
        .sort((a, b) => b[1] - a[1])
        .slice(0, k)
        .map(([t]) => t);
    }
  }

  PG.NaiveBayes = NaiveBayes;
})(typeof self !== "undefined" ? self : globalThis);
