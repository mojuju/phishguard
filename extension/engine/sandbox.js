/*
 * PhishGuard engine - cloud sandbox (Hybrid Analysis). Port of phishguard/sandbox.py.
 * lookup() sends only a SHA-256 fingerprint. submit() uploads a file and must only be
 * called after the user agreed to the upload. Uses the user's own API key.
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});
  const BASE = "https://www.hybrid-analysis.com/api/v2";
  const DEFAULT_ENV = 160;                 // Windows 10 64-bit
  const TIMEOUT_MS = 30000;

  class SandboxError extends Error {}

  async function request(key, method, path, body) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
    let res;
    try {
      res = await fetch(BASE + path, { method, body, signal: ctrl.signal, credentials: "omit",
        headers: { "api-key": key, accept: "application/json" } });
    } catch (e) {
      throw new SandboxError("Couldn't reach Hybrid Analysis. Check your internet connection.");
    } finally {
      clearTimeout(timer);
    }
    if (res.status === 404) return null;
    if (res.status === 401 || res.status === 403)
      throw new SandboxError("Hybrid Analysis refused the API key, or the key isn't allowed to do this yet (new accounts may need to be verified first).");
    if (res.status === 429) throw new SandboxError("Hybrid Analysis rate limit reached. Wait a minute and try again.");
    if (!res.ok) throw new SandboxError(`Hybrid Analysis returned HTTP ${res.status}.`);
    return res.json().catch(() => null);
  }

  function normalize(summary, sha256 = "") {
    if (!summary) return null;
    const sha = summary.sha256 || sha256;
    const levels = { 0: "informative", 1: "suspicious", 2: "malicious" };
    const sigs = (summary.signatures || [])
      .map((s) => ({ name: s.name || "", level: s.threat_level_human || levels[s.threat_level] || "", description: (s.description || "").slice(0, 300) }))
      .filter((s) => s.level === "malicious" || s.level === "suspicious")
      .sort((a, b) => (a.level !== "malicious") - (b.level !== "malicious"));
    return {
      status: "done", verdict: (summary.verdict || "no specific threat").toLowerCase(), threat_score: summary.threat_score ?? null,
      av_detect: summary.av_detect ?? null, family: summary.vx_family || "", environment: summary.environment_description || "",
      signatures: sigs.slice(0, 8), link: sha ? `https://www.hybrid-analysis.com/sample/${sha}` : "https://www.hybrid-analysis.com",
    };
  }

  async function lookup(key, sha256, env = DEFAULT_ENV) {
    if (!key || !/^[0-9a-f]{64}$/.test(sha256)) return null;
    return normalize(await request(key, "GET", `/report/${sha256}:${env}/summary`), sha256);
  }

  async function submit(key, filename, bytes, env = DEFAULT_ENV) {
    const form = new FormData();
    form.append("environment_id", String(env));
    form.append("file", new Blob([bytes]), String(filename).replace(/[\r\n"]/g, "_").slice(0, 200) || "sample");
    const res = (await request(key, "POST", "/submit/file", form)) || {};
    if (!res.job_id) throw new SandboxError("Hybrid Analysis didn't accept the file.");
    return { job_id: String(res.job_id), sha256: res.sha256 || "" };
  }

  async function report(key, jobId) {
    if (!/^[0-9a-zA-Z:]{6,80}$/.test(jobId || "")) throw new SandboxError("Unknown sandbox job.");
    const state = ((await request(key, "GET", `/report/${jobId}/state`)) || {}).state || "UNKNOWN";
    if (state === "SUCCESS") return normalize(await request(key, "GET", `/report/${jobId}/summary`)) || { status: "error", error: "Empty report." };
    if (state === "ERROR") return { status: "error", error: "The sandbox couldn't analyse this file." };
    return { status: "running", state };
  }

  function flagsFor(result, filename) {
    if (!result || result.status !== "done") return [];
    const score = result.threat_score != null ? ` (threat score ${result.threat_score}/100)` : "";
    if (result.verdict === "malicious") {
      const fam = result.family ? `, identified as ${result.family}` : "";
      return [{ rule: "sandbox_malicious", severity: "critical", detail: `${filename}: behaved like malware when run in the cloud sandbox${score}${fam}` }];
    }
    if (result.verdict === "suspicious")
      return [{ rule: "sandbox_suspicious", severity: "high", detail: `${filename}: showed suspicious behaviour in the cloud sandbox${score}` }];
    return [];
  }

  PG.sandbox = { lookup, submit, report, normalize, flagsFor, SandboxError };
})(typeof self !== "undefined" ? self : globalThis);
