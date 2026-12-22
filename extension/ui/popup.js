const $ = (id) => document.getElementById(id);

// ---------- status ----------
PG.send({ type: "status" }).then((s) => {
  if (s.error) return;
  $("status").className = "status " + (s.ai ? "on" : "warn");
  $("statusText").textContent = s.ai ? "AI on" : "Rules only";
  const info = $("modelInfo");
  if (s.ai) {
    const m = s.model;
    const acc = m.metrics && m.metrics.accuracy ? ` \u00B7 ${(m.metrics.accuracy * 100).toFixed(1)}% accuracy` : "";
    info.className = "model ok";
    info.textContent = `AI model loaded: ${m.terms.toLocaleString()} words${acc}` + (m.trainedOn ? ` \u00B7 trained on ${m.trainedOn.toLocaleString()} emails` : "");
  } else {
    info.className = "model warn";
    info.textContent = "No AI model installed, so only the rules are used. Run tools/export_model.py and reload the extension.";
  }
  for (const box of document.querySelectorAll("[data-setting]")) box.checked = !!s.settings[box.dataset.setting];
  $("vtKey").value = s.settings.vtKey || "";
  $("gsbKey").value = s.settings.gsbKey || "";
  $("haKey").value = s.settings.haKey || "";
  $("checkAttachments").checked = !!s.settings.checkAttachments;
});

// ---------- tabs ----------
const tabs = [...document.querySelectorAll("[role=tab]")];
function select(tab) {
  tabs.forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
  document.querySelectorAll("[data-pane]").forEach((p) => (p.hidden = p.dataset.pane !== tab.dataset.tab));
}
tabs.forEach((tab, i) => {
  tab.addEventListener("click", () => select(tab));
  tab.addEventListener("keydown", (e) => {
    const next = e.key === "ArrowRight" ? tabs[(i + 1) % tabs.length] : e.key === "ArrowLeft" ? tabs[(i + tabs.length - 1) % tabs.length] : null;
    if (next) { next.focus(); select(next); }
  });
});

// ---------- manual scans ----------
$("scanEmail").addEventListener("click", () => PG.run($("emailResult"), "email", $("emailText").value));
$("checkUrl").addEventListener("click", () => PG.run($("urlResult"), "url", $("urlText").value));
$("urlText").addEventListener("keydown", (e) => { if (e.key === "Enter") $("checkUrl").click(); });
$("checkTab").addEventListener("click", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (t) => {
    const url = t[0] && t[0].url;
    if (!url || !/^https?:/.test(url)) return PG.run($("urlResult"), "url", "");
    $("urlText").value = url;
    PG.run($("urlResult"), "url", url);
  });
});

// ---------- settings ----------
for (const box of document.querySelectorAll("[data-setting]"))
  box.addEventListener("change", () => chrome.storage.local.set({ [box.dataset.setting]: box.checked }));

$("saveKeys").addEventListener("click", async () => {
  const vtKey = $("vtKey").value.trim();
  const gsbKey = $("gsbKey").value.trim();
  const haKey = $("haKey").value.trim();
  const origins = [];
  if (vtKey) origins.push("https://www.virustotal.com/*");
  if (gsbKey) origins.push("https://safebrowsing.googleapis.com/*");
  if (haKey) origins.push("https://www.hybrid-analysis.com/*");
  if (origins.length && !(await chrome.permissions.request({ origins }))) {
    $("keyMsg").textContent = "Keys not saved: PhishGuard needs permission to contact these services.";
    return;
  }
  await chrome.storage.local.set({ vtKey, gsbKey, haKey });
  $("keyMsg").textContent = vtKey || gsbKey || haKey ? "Saved." : "Keys removed.";
});

// ---------- attachments (Gmail) ----------
$("checkAttachments").addEventListener("change", async (e) => {
  const box = e.target;
  if (box.checked) {
    const ok = await chrome.permissions.request({ origins: ["https://mail.google.com/*", "https://*.googleusercontent.com/*"] });
    if (!ok) { box.checked = false; return; }
  }
  chrome.storage.local.set({ checkAttachments: box.checked });
});

// ---------- scan a file ----------
function scanPicked(file) {
  if (!file) return;
  if (file.size > 25 * 1024 * 1024) return PG.showError($("fileResult"), "This file is larger than 25 MB. Choose a smaller file.");
  PG.spinner($("fileResult"), "Checking " + file.name + "\u2026");
  const reader = new FileReader();
  reader.onload = async () => {
    const b64 = String(reader.result).split(",")[1] || "";
    const r = await PG.send({ type: "scanFile", name: file.name, b64 });
    if (r.error) return PG.showError($("fileResult"), r.error);
    PG.renderFile($("fileResult"), r);
  };
  reader.readAsDataURL(file);
}
$("fileInput").addEventListener("change", (e) => { scanPicked(e.target.files[0]); e.target.value = ""; });
$("drop").addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("fileInput").click(); } });
["dragenter", "dragover"].forEach((t) => $("drop").addEventListener(t, (e) => { e.preventDefault(); $("drop").classList.add("over"); }));
["dragleave", "drop"].forEach((t) => $("drop").addEventListener(t, (e) => { e.preventDefault(); $("drop").classList.remove("over"); }));
$("drop").addEventListener("drop", (e) => scanPicked(e.dataTransfer.files[0]));

// ---------- Gmail full-check diagnostics ----------
chrome.storage.local.get({ gmailDiag: null }, ({ gmailDiag: d }) => {
  const box = document.getElementById("diag");
  if (!d) { box.textContent = "Gmail full check: open Gmail in this browser to test it."; return; }
  box.className = "diag " + (d.working ? "ok" : "warn");
  const lines = [d.working ? "Gmail full check: working \u2713" : "Gmail full check: not working yet (using the preview)",
    `Account key: ${d.ik ? "found" : "not found"} \u00B7 emails with an ID: ${d.ids} of ${d.rows}`];
  if (!d.working && d.tries && d.tries.length) lines.push(...d.tries.slice(-4));
  if (d.sample) lines.push(`Last original: ${d.sample.length.toLocaleString()} chars \u00B7 authentication results: ${d.sample.auth ? "yes" : "no"} \u00B7 Gmail-wrapped links: ${d.sample.wrapped ? "yes" : "no"}`,
    "Headers: " + d.sample.headers.join(", "));
  chrome.storage.local.get({ qrDiag: null, attachHint: 0 }, ({ qrDiag: q, attachHint: hint }) => {
    if (hint && !document.getElementById("checkAttachments").checked)
      lines.push("Some emails have pictures or files Gmail's original leaves out. Turn on \u201cCheck attachments\u201d below so PhishGuard can read them.");
    if (q) lines.push(`Last QR check: \u201c${(q.subject || "").slice(0, 40)}\u201d \u00B7 ${q.type || "?"}, ${q.size} bytes${q.pixels ? ", " + q.pixels : ""} \u00B7 reader ${q.jsqr ? "loaded" : "missing"} \u00B7 canvas ${q.canvas ? "ok" : "missing"} \u00B7 ${q.result}`,
      `Picture data: encoding ${q.cte || "none"} \u00B7 ${q.bodyChars ?? "?"} chars \u00B7 starts \u201c${q.start || ""}\u201d`);
    else lines.push("Last QR check: none yet");
    box.replaceChildren(...lines.flatMap((l, i) => (i ? [document.createElement("br"), l] : [l])));
  });
});
