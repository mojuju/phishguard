// Shared result view for the popup and the result page.
const PG = (() => {
  const TITLES = { Phishing: "Likely phishing", Dangerous: "Dangerous website", Suspicious: "Be careful", Safe: "Looks safe" };

  const el = (tag, props = {}, kids = []) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k === "style") n.style.cssText = v;
      else n.setAttribute(k, v);
    }
    for (const kid of [].concat(kids)) if (kid !== null && kid !== undefined && kid !== "") n.append(kid);
    return n;
  };

  const send = (msg) => new Promise((resolve) => {
    chrome.runtime.sendMessage(msg, (res) =>
      resolve(chrome.runtime.lastError ? { error: "PhishGuard isn't ready. Reload the extension." } : res || { error: "No reply." }));
  });

  function meter(score, zone, top) {
    const mark = el("span", { class: "mark", style: `left:${Math.min(Math.max(score * 100, 1), 99)}%` });
    return el("div", {}, [
      el("div", { class: "meter", "data-zone": zone }, [el("div", { class: "track" }, [el("span", { class: "z1" }), el("span", { class: "z2" }), el("span", { class: "z3" })]), mark]),
      el("div", { class: "scale" }, [el("span", { text: "Safe" }), el("span", { text: "Suspicious" }), el("span", { text: top })]),
    ]);
  }

  function render(box, r, title) {
    const label = r.label || r.verdict;
    const pct = Math.round((r.score || 0) * 100);
    const sub = [];
    if (r.label) sub.push(r.trust ? "Sender verified" : r.ai ? `AI score ${Math.round(r.ml_probability * 100)}%` : "Rules only");
    sub.push(`${r.flags.length} red flag(s)`);
    if (r.domain_age_days !== undefined && r.domain_age_days !== null) sub.push(`site age ${r.domain_age_days} days`);
    const parts = [
      el("div", { class: "verdict" }, [
        el("div", { class: "vtop" }, [
          el("div", { class: "score" }, [String(pct), el("small", { text: "% risk" })]),
          el("div", {}, [
            el("span", { class: `badge b-${label}`, text: label }),
            el("div", { class: "vtitle", text: TITLES[label] || label }),
            el("div", { class: "sub", text: sub.join(" \u00B7 ") }),
          ]),
        ]),
        meter(r.score || 0, label, r.label ? "Phishing" : "Dangerous"),
        r.trust ? el("div", { class: "trusted" }, [el("b", { text: `\u2713 Verified sender: ${r.trust.provider}. ` }), r.trust.note ||
          `This email really comes from ${r.trust.domain}, and its links go to real, known websites.`]) : null,
        title ? el("div", { class: "sub mono", style: "margin-top:10px", text: title.slice(0, 120) }) : null,
      ]),
      el("section", {}, [el("h4", { text: "What to do" }), el("div", { class: `todo t-${label}` }, el("ul", {}, r.actions.map((a) => el("li", { text: a }))))]),
    ];
    if (r.if_happened && r.if_happened.length) {
      parts.push(el("section", { class: "happened" }, [
        el("h4", { text: "Already clicked or opened it? Here's what to do" }),
        ...r.if_happened.map((sc, i) => {
          const d = el("details", {}, [el("summary", { text: sc.title }), el("ol", {}, sc.steps.map((t) => el("li", { text: t })))]);
          if (i === 0) d.open = true;
          return d;
        }),
      ]));
    }
    parts.push(r.flags.length
      ? el("section", {}, [el("h4", { text: "Why" }), el("ul", {}, r.flags.slice(0, 10).map((f) =>
          el("li", {}, [el("span", { class: `sev ${f.severity}`, text: f.severity }), el("b", { text: f.name + ": " }), f.detail])))])
      : el("section", {}, el("div", { class: "sub", text: "No red flags found." })));
    if (r.top_terms && r.top_terms.length && label !== "Safe")
      parts.push(el("section", {}, [el("h4", { text: "Words the AI found suspicious" }),
        el("div", { class: "chips" }, r.top_terms.map((t) => el("span", { class: "chip", text: t })))]));
    box.replaceChildren(...parts);
  }

  const FILE_LABEL = { Malicious: "Phishing", Suspicious: "Suspicious", Clean: "Safe" };
  const FILE_TITLE = { Malicious: "Dangerous file", Suspicious: "Be careful with this file", Clean: "No threats found" };

  function renderFile(box, r) {
    const z = FILE_LABEL[r.verdict];
    const parts = [
      el("div", { class: "verdict" }, [
        el("span", { class: `badge b-${z}`, text: r.verdict }),
        el("div", { class: "vtitle", text: FILE_TITLE[r.verdict] }),
        el("div", { class: "sub mono", text: `${r.filename} \u00B7 ${r.real_type}` }),
      ]),
      el("section", {}, [el("h4", { text: "What to do" }), el("div", { class: `todo t-${z}` }, el("ul", {}, r.actions.map((a) => el("li", { text: a }))))]),
    ];
    if (r.if_happened && r.if_happened.length)
      parts.push(el("section", { class: "happened" }, [el("h4", { text: "Already opened it?" }), ...r.if_happened.map((sc, i) => {
        const d = el("details", {}, [el("summary", { text: sc.title }), el("ol", {}, sc.steps.map((t) => el("li", { text: t })))]);
        if (i === 0) d.open = true;
        return d;
      })]));
    parts.push(r.flags.length
      ? el("section", {}, [el("h4", { text: "Findings" }), el("ul", {}, r.flags.map((f) =>
          el("li", {}, [el("span", { class: `sev ${f.severity}`, text: f.severity }), el("b", { text: f.name + ": " }), f.detail])))])
      : el("section", {}, el("div", { class: "sub", text: "No red flags found." })));
    parts.push(sandboxSection(box, r));
    parts.push(el("section", {}, el("div", { class: "sub mono", text: "SHA-256 " + r.sha256 })));
    box.replaceChildren(...parts);
  }

  function sandboxSection(box, r) {
    const sec = el("section", {}, [el("h4", { text: "Cloud sandbox" })]);
    const sb = r.sandbox;
    if (!sb) { sec.append(el("div", { class: "sub", text: "Optional: add a Hybrid Analysis API key in Settings to run files you're unsure about in a cloud sandbox." })); return sec; }
    if (sb.status === "error") { sec.append(el("div", { class: "sub err", text: sb.error })); return sec; }
    if (sb.status === "done") {
      const v = sb.verdict === "malicious" ? "Behaved like malware" : sb.verdict === "suspicious" ? "Suspicious behaviour" : "No harmful behaviour seen";
      sec.append(el("div", { class: "sub", text: v + (sb.threat_score != null ? ` \u00B7 threat score ${sb.threat_score}/100` : "") + (sb.family ? ` \u00B7 ${sb.family}` : "") }));
      for (const g of sb.signatures || []) sec.append(el("div", { class: "sub", text: `\u2022 ${g.name}` }));
      const a = el("a", { href: sb.link, target: "_blank", rel: "noopener", text: "Open the full report" });
      sec.append(el("div", { class: "sub", style: "margin-top:4px" }, a));
      return sec;
    }
    const tick = el("input", { type: "checkbox" });
    const go = el("button", { class: "go", text: "Run in cloud sandbox" });
    go.disabled = true;
    tick.addEventListener("change", () => (go.disabled = !tick.checked));
    go.addEventListener("click", async () => {
      sec.replaceChildren(el("h4", { text: "Cloud sandbox" }), el("div", { class: "msg" }, [el("span", { class: "spin" }), "Uploading\u2026"]));
      const job = await send({ type: "sandboxSubmit", sha256: r.sha256, consent: true });
      if (job.error) return sec.append(el("div", { class: "sub err", text: job.error }));
      const started = Date.now();
      const poll = async () => {
        const rep = await send({ type: "sandboxReport", job_id: job.job_id, sha256: r.sha256, name: r.filename });
        if (rep.status === "running") {
          sec.replaceChildren(el("h4", { text: "Cloud sandbox" }), el("div", { class: "msg" }, [el("span", { class: "spin" }),
            `Running in the sandbox\u2026 ${Math.floor((Date.now() - started) / 60000)} min so far. You can close this popup; reopen it and scan the file again to see the result.`]));
          if (Date.now() - started < 20 * 60000) setTimeout(poll, 20000);
          return;
        }
        if (rep.status !== "done") return sec.append(el("div", { class: "sub err", text: rep.error || "The sandbox couldn't finish." }));
        const again = await send({ type: "rescanCached", sha256: r.sha256 });   // re-judge with the sandbox result
        if (!again.error) return renderFile(box, again);
        r.sandbox = rep;
        r.flags.push(...(rep.flags || []));
        renderFile(box, r);
      };
      poll();
    });
    sec.append(el("div", { class: "sub", text: "No sandbox has analysed this file before. It can run in Hybrid Analysis, which opens it in an isolated virtual machine and watches what it does." }),
      el("div", { class: "warnbox", text: "The file is uploaded and may become visible to security researchers. Don't upload private or work documents." }),
      el("label", { class: "auto" }, [tick, el("span", { text: "I understand. Upload this file to the sandbox." })]), go);
    return sec;
  }

  const spinner = (box, text) => box.replaceChildren(el("div", { class: "msg" }, [el("span", { class: "spin" }), text]));
  const error = (box, text) => box.replaceChildren(el("div", { class: "msg err", text }));

  async function run(box, kind, value) {
    value = String(value || "").trim();
    if (!value) return error(box, kind === "url" ? "Enter a link first." : "Paste the email or message first.");
    spinner(box, kind === "url" ? "Checking this link\u2026" : "Checking this text\u2026");
    const r = await send(kind === "url" ? { type: "checkUrl", url: value } : { type: "analyzeText", text: value });
    if (r.error) return error(box, r.error);
    render(box, r, kind === "url" ? r.url : "");
  }

  return { run, send, el, renderFile, spinner, showError: error };
})();
