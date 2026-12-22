chrome.storage.session.get("pgJob", ({ pgJob }) => {
  const box = document.getElementById("result");
  const what = document.getElementById("what");
  if (!pgJob) {
    box.textContent = "Nothing to check. Right-click a link or selected text and choose PhishGuard.";
    return;
  }
  chrome.storage.session.remove("pgJob");
  what.append(pgJob.kind === "url" ? "Link checked:" : "Text checked:");
  const pre = document.createElement("pre");
  pre.textContent = pgJob.value.slice(0, 3000);
  what.append(pre);
  PG.run(box, pgJob.kind, pgJob.value);
});
