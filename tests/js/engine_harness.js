// Runs the extension engine under Node for the Python parity tests.
// Usage: node engine_harness.js <extension dir>   (JSON jobs on stdin, JSON results on stdout)
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const dir = process.argv[2];
const ctx = vm.createContext({ console, crypto: globalThis.crypto, TextDecoder, TextEncoder, Blob, DecompressionStream, Uint8Array, DataView, atob, URLSearchParams });
for (const f of ["text.js", "rules.js", "guidance.js", "website.js", "trust.js", "sandbox.js", "files.js", "mime.js", "model.js", "analyzer.js"])
  vm.runInContext(fs.readFileSync(path.join(dir, "engine", f), "utf8"), ctx, { filename: f });
const PG = vm.runInContext("globalThis.PGEngine", ctx);

(async () => {
  const jobs = JSON.parse(fs.readFileSync(0, "utf8"));
  const model = jobs.model ? new PG.NaiveBayes(jobs.model) : null;
  const strip = (flags) => flags.map((f) => [f.rule, f.severity, f.detail]);
  const out = {};
  out.tokens = (jobs.tokens || []).map((t) => PG.text.tokenize(t));
  out.rules = (jobs.rules || []).map((t) => strip(PG.rules.analyzeText(t)));
  out.urls = (jobs.urls || []).map((u) => strip(PG.rules.checkUrl(u)));
  out.lookalike = (jobs.hosts || []).map((h) => PG.rules.lookalikeBrand(h));
  out.static = (jobs.static || []).map((u) => strip(PG.website.staticChecks(PG.website.normalize(u))));
  out.sender = (jobs.sender || []).map(([n, a]) => strip(PG.rules.checkSender(n, a)));
  out.files = (jobs.files || []).map((n) => strip(PG.rules.checkAttachmentName(n)));
  out.proba = (jobs.proba || []).map((t) => model.predictProba(t));
  out.verdicts = [];
  for (const t of jobs.verdicts || []) {
    const r = await PG.analyzer.analyzeEmail(model, { text: t }, { quick: true });
    out.verdicts.push({ label: r.label, score: r.score, flags: strip(r.flags), actions: r.actions,
      if_happened: r.if_happened.map((s) => s.id) });
  }
  out.trusted = [];
  for (const e of jobs.trusted || []) {
    const r = await PG.analyzer.analyzeEmail(model, { ...e, links: [], attachments: [] }, { quick: true, mailboxSender: true });
    out.trusted.push({ label: r.label, score: r.score, trust: r.trust });
  }
  out.temperature = model ? model.temperature : null;
  out.fileScans = [];
  for (const f of jobs.files_scan || []) {
    const r = await PG.files.scanFile(f.name, new Uint8Array(Buffer.from(f.b64, "base64")));
    out.fileScans.push({ verdict: r.verdict, sha256: r.sha256, real_type: r.real_type, flags: strip(r.flags), actions: r.actions,
      if_happened: r.if_happened.map((s) => s.id) });
  }
  out.raws = [];
  for (const raw of jobs.raws || []) {
    const r = await PG.analyzer.analyzeRaw(model, raw, { quick: true });
    out.raws.push({ label: r.label, score: r.score, flags: strip(r.flags), actions: r.actions, trust: !!r.trust,
      if_happened: r.if_happened.map((s) => s.id), headers: r.headers, files: r.files.map((f) => [f.filename, f.sha256, f.verdict]),
      body: PG.mime.bodyText(PG.mime.parse(raw)) });
  }
  out.trustChecks = (jobs.trust_checks || []).map(([addr, name, text, dmarc, age]) => {
    const flags = PG.rules.analyzeText(text);
    const t = PG.trust.check(addr, text, flags, dmarc, dmarc, age, name);
    return { level: t ? t.level : null, needsAge: PG.trust.needsAge(addr, text, flags, dmarc), note: t ? t.note : null };
  });
  process.stdout.write(JSON.stringify(out));
})();
