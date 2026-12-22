/*
 * PhishGuard engine - file / attachment scanner.
 * JavaScript port of phishguard/malware.py (static checks) and phishguard/exploits.py.
 * The file is never opened or run: only its bytes are inspected.
 * tests/test_extension_engine.py checks it gives the same red flags as the Python code.
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});

  const MAX_INSPECT = 25 * 1024 * 1024;
  const EXECUTABLE_EXT = new Set(["exe", "scr", "com", "pif", "msi", "dll", "cpl", "bat", "cmd", "ps1", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "jar", "lnk", "reg", "apk", "app", "sh"]);
  const DISK_IMAGE_EXT = new Set(["iso", "img", "vhd", "vhdx"]);
  const MACRO_EXT = new Set(["docm", "xlsm", "pptm", "dotm", "xltm", "xlam"]);
  const HTML_EXT = new Set(["html", "htm", "shtml", "xhtml", "svg"]);
  const SAFE_LOOKING_EXT = new Set(["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "csv"]);
  const RTLO = "\u202E";
  // Split so this file isn't flagged by antivirus scanners (same trick as the Python code).
  const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
  const PROTOCOLS = ["ms-" + "msdt:", "mht" + "ml:", "ms-" + "search:", "search-" + "ms:", "ms-" + "officecmd:", "it" + "s:"];
  const USC = "!x-" + "usc:";
  const EQUATION = ["Equation" + ".3", "E\0q\0u\0a\0t\0i\0o\0n\0 \0N\0a\0t\0i\0v\0e"];
  const EQUATION_HEX = "4571756174696f6e2e33";
  const PACKAGE_HEX = "5061636b616765";
  const PDF_KEYWORDS = new Set(["JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI", "RichMedia", "XFA", "SubmitForm"]);
  const CRITICAL_EXPLOITS = new Set(["follina_protocol", "remote_template", "external_ole", "equation_editor"]);

  const NAMES = {
    rtlo_filename: "Disguised file name", double_extension: "Double extension", executable_attachment: "Program attached",
    disk_image: "Disk image", macro_document: "Macros", eicar_test: "Antivirus test file", disguised_executable: "Disguised program",
    disguised_shortcut: "Disguised shortcut", corrupt_archive: "Damaged archive", encrypted_archive: "Password-protected archive",
    office_embedded_object: "Embedded object", archive_contains_program: "Program inside archive", pdf_javascript: "PDF with JavaScript",
    pdf_launch: "PDF launches a program", pdf_embedded_file: "PDF with hidden file", pdf_auto_action: "PDF auto-action",
    html_credential_form: "Fake sign-in page", html_smuggling: "Hidden download (HTML smuggling)", html_attachment: "Web page attachment",
    follina_protocol: "Follina-style exploit", remote_template: "Remote template injection", external_ole: "External object",
    external_frame: "External web frame", equation_editor: "Equation Editor exploit", dde_field: "DDE command",
    activex_control: "ActiveX control", rtf_malformed: "Damaged RTF header", rtf_auto_object: "Auto-loading object",
    rtf_package: "Packed file inside", rtf_embedded_object: "Embedded object", pdf_obfuscated: "Hidden PDF keywords",
    pdf_richmedia: "Flash in PDF", pdf_jbig2: "JBIG2 stream", pdf_xfa: "XFA form", pdf_submit_form: "Form sends data",
    shellcode_pattern: "Shellcode pattern", heap_spray: "Heap spray", high_entropy: "Encrypted content", packed_program: "Packed program",
    sandbox_malicious: "Malware in sandbox", sandbox_suspicious: "Suspicious in sandbox",
  };

  const latin1 = (bytes) => {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return s;
  };
  const utf8 = (bytes) => new TextDecoder("utf-8").decode(bytes);
  const ext = (name) => (name.includes(".") ? name.split(".").pop().toLowerCase() : "");
  const startsWith = (b, sig) => sig.every((v, i) => b[i] === v);
  const fmt1 = (x) => (Math.round(x * 10) / 10).toFixed(1);

  function detectType(data) {
    const h = data.subarray(0, 8);
    if (startsWith(h, [0x4d, 0x5a])) return "Windows program (EXE/DLL)";
    if (startsWith(h, [0x7f, 0x45, 0x4c, 0x46])) return "Linux program (ELF)";
    if (startsWith(h, [0x50, 0x4b, 3, 4]) || startsWith(h, [0x50, 0x4b, 5, 6])) return "ZIP / Office document";
    if (startsWith(h, [0x25, 0x50, 0x44, 0x46])) return "PDF document";
    if (startsWith(h, [0x7b, 0x5c, 0x72, 0x74])) return "RTF document";
    if (startsWith(h, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return "Old Office document (OLE)";
    if (startsWith(h, [0x52, 0x61, 0x72, 0x21])) return "RAR archive";
    if (startsWith(h, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return "7-Zip archive";
    if (startsWith(h, [0x1f, 0x8b])) return "GZIP archive";
    if (startsWith(h, [0x4c, 0, 0, 0, 1, 0x14, 2, 0])) return "Windows shortcut (LNK)";
    if (data.length > 0x8006 && latin1(data.subarray(0x8001, 0x8006)) === "CD001") return "Disk image (ISO)";
    if (startsWith(h, [0x89, 0x50, 0x4e, 0x47]) || startsWith(h, [0xff, 0xd8, 0xff]) || startsWith(h, [0x47, 0x49, 0x46, 0x38])) return "Image";
    const sample = latin1(data.subarray(0, 2048)).toLowerCase();
    if (sample.includes("<html") || sample.includes("<!doctype html") || sample.includes("<form") || sample.includes("<svg")) return "HTML page";
    return "Unknown / text";
  }

  function entropy(data) {
    if (!data.length) return 0;
    const counts = new Array(256).fill(0);
    for (const b of data) counts[b]++;
    let e = 0;
    for (const c of counts) if (c) e -= (c / data.length) * Math.log2(c / data.length);
    return e;
  }

  // ---------- minimal ZIP reader (central directory + stored/deflate members) ----------
  function readZip(data) {
    const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
    let eocd = -1;
    for (let i = data.length - 22; i >= Math.max(0, data.length - 65557); i--) if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    if (eocd < 0) throw new Error("no zip directory");
    const count = dv.getUint16(eocd + 10, true);
    let p = dv.getUint32(eocd + 16, true);
    const entries = [];
    for (let i = 0; i < count; i++) {
      if (p + 46 > data.length || dv.getUint32(p, true) !== 0x02014b50) throw new Error("bad zip entry");
      const nameLen = dv.getUint16(p + 28, true), extraLen = dv.getUint16(p + 30, true), commentLen = dv.getUint16(p + 32, true);
      const flags = dv.getUint16(p + 8, true);
      entries.push({ name: (flags & 0x800 ? utf8 : latin1)(data.subarray(p + 46, p + 46 + nameLen)), flags,
        method: dv.getUint16(p + 10, true), csize: dv.getUint32(p + 20, true), offset: dv.getUint32(p + 42, true) });
      p += 46 + nameLen + extraLen + commentLen;
    }
    return entries;
  }

  async function readMember(data, entry, limit = 5000000) {
    try {
      if (entry.flags & 1) return new Uint8Array(0);                 // encrypted: can't read (like Python)
      const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
      const o = entry.offset;
      if (dv.getUint32(o, true) !== 0x04034b50) return new Uint8Array(0);
      const start = o + 30 + dv.getUint16(o + 26, true) + dv.getUint16(o + 28, true);
      const raw = data.subarray(start, start + entry.csize);
      if (entry.method === 0) return raw.subarray(0, limit);
      if (entry.method !== 8 || typeof DecompressionStream === "undefined") return new Uint8Array(0);
      const stream = new Blob([raw]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
      const reader = stream.getReader();
      const chunks = [];
      let total = 0;
      while (total < limit) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        total += value.length;
      }
      reader.cancel().catch(() => {});
      const out = new Uint8Array(Math.min(total, limit));
      let pos = 0;
      for (const c of chunks) { const n = Math.min(c.length, out.length - pos); out.set(c.subarray(0, n), pos); pos += n; if (pos >= out.length) break; }
      return out;
    } catch (e) {
      return new Uint8Array(0);
    }
  }

  // ---------- the scanner ----------
  async function scanFile(filename, data) {
    filename = filename || "(unnamed file)";
    data = data.subarray(0, MAX_INSPECT);
    const digest = await crypto.subtle.digest("SHA-256", data);
    const rep = { filename, size: data.length, sha256: [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join(""),
      real_type: detectType(data), verdict: "Clean", flags: [] };
    const add = (rule, severity, detail) => rep.flags.push({ rule, severity, detail: `${filename}: ${detail}`, name: NAMES[rule] || rule });
    const e = ext(filename);

    // name checks (malware._check_name)
    if (filename.includes(RTLO)) add("rtlo_filename", "critical", "the name uses a hidden right-to-left character to disguise its real extension");
    const parts = filename.toLowerCase().split(".");
    const last = parts.length > 1 ? parts[parts.length - 1] : "";
    if (parts.length >= 3 && SAFE_LOOKING_EXT.has(parts[parts.length - 2]) && (EXECUTABLE_EXT.has(last) || DISK_IMAGE_EXT.has(last)))
      add("double_extension", "critical", `pretends to be a .${parts[parts.length - 2]} file but is really a .${last} program`);
    else if (EXECUTABLE_EXT.has(last)) add("executable_attachment", "high", `.${last} files can run code on your computer`);
    else if (DISK_IMAGE_EXT.has(last)) add("disk_image", "high", `.${last} disk images are used to slip programs past email filters`);
    else if (MACRO_EXT.has(last)) add("macro_document", "high", `.${last} documents can contain macros (hidden code)`);

    // content checks (malware._check_content)
    const head = latin1(data.subarray(0, 1024));
    if (head.includes(EICAR)) add("eicar_test", "critical", "matches the EICAR antivirus test signature");
    if (/^(Windows program|Linux program)/.test(rep.real_type) && !EXECUTABLE_EXT.has(e))
      add("disguised_executable", "critical", `is named .${e || "(none)"} but is really a ${rep.real_type}`);
    if (rep.real_type === "Windows shortcut (LNK)" && e !== "lnk") add("disguised_shortcut", "critical", "is really a Windows shortcut that can launch commands");
    if (rep.real_type === "Disk image (ISO)" && !DISK_IMAGE_EXT.has(e)) add("disk_image", "high", "is really a disk image");

    const text = latin1(data);
    if (rep.real_type === "ZIP / Office document") await checkZip(data, add);
    else if (rep.real_type === "Old Office document (OLE)") {
      if (text.includes("_VBA_PROJECT") || (text.slice(0, 200000).includes("VBA") && text.includes("Attribut")))
        add("macro_document", "high", "contains VBA macros (hidden code that runs when opened)");
    } else if (rep.real_type === "PDF document") {
      checkPdfBasic(text, add);
      checkPdfExploits(text, add);
    } else if (rep.real_type === "RTF document") checkRtf(text, add);
    else if (rep.real_type === "HTML page" || HTML_EXT.has(e)) checkHtml(text.toLowerCase(), add);
    checkGeneric(data, text, rep.real_type, add);

    finish(rep);
    return rep;
  }

  function finish(rep) {
    const sev = new Set(rep.flags.map((f) => f.severity));
    rep.verdict = sev.has("critical") ? "Malicious" : sev.has("high") ? "Suspicious" : "Clean";
    rep.actions = fileActions(rep);
    rep.if_happened = PG.guidance.forFile(rep.verdict);
    return rep;
  }

  async function checkZip(data, add) {
    let entries;
    try { entries = readZip(data); } catch (e) { add("corrupt_archive", "medium", "is a damaged or unusual ZIP file"); return; }
    const names = entries.map((x) => x.name);
    const lower = names.map((n) => n.toLowerCase());
    if (entries.some((x) => x.flags & 1))
      add("encrypted_archive", "high", "is password-protected, which stops scanners from looking inside (a common malware trick)");
    if (lower.some((n) => n.endsWith("vbaproject.bin"))) add("macro_document", "high", "contains VBA macros (hidden code that runs when opened)");
    const office = lower.some((n) => /^(word|xl|ppt)\//.test(n));
    if (office && lower.some((n) => n.includes("externallink") || n.includes("oleobject")))
      add("office_embedded_object", "medium", "contains embedded objects or external links");
    const innerBad = names.filter((n) => EXECUTABLE_EXT.has(ext(n)) || DISK_IMAGE_EXT.has(ext(n)));
    if (innerBad.length) add("archive_contains_program", "critical", "hides program files inside: " + innerBad.slice(0, 5).join(", "));
    if (office) await checkOoxml(data, entries, add);
    const dbl = names.filter((n) => { const p = n.toLowerCase().split("."); return p.length >= 3 && SAFE_LOOKING_EXT.has(p[p.length - 2]) && EXECUTABLE_EXT.has(ext(n)); });
    if (dbl.length && !innerBad.length) add("double_extension", "critical", "contains disguised programs: " + dbl.slice(0, 5).join(", "));
  }

  async function checkOoxml(data, entries, add) {
    const seen = new Set();
    for (const ent of entries.filter((x) => x.name.toLowerCase().endsWith(".rels"))) {
      const xml = utf8(await readMember(data, ent));
      for (const rel of xml.match(/<Relationship\b[^>]*>/gi) || []) {
        const attrs = {};
        for (const m of rel.matchAll(/(\w+)\s*=\s*"([^"]*)"/g)) attrs[m[1].toLowerCase()] = m[2];
        const target = (attrs.target || "").trim();
        const rtype = (attrs.type || "").toLowerCase();
        const external = (attrs.targetmode || "").toLowerCase() === "external";
        const low = target.toLowerCase();
        if (PROTOCOLS.some((p) => low.startsWith(p)) || low.includes(USC)) {
          if (!seen.has("protocol")) {
            seen.add("protocol");
            add("follina_protocol", "critical", "points to a Windows protocol handler that can run commands when the file opens (the Follina exploit technique, CVE-2022-30190)");
          }
        } else if (external && rtype.endsWith("/attachedtemplate")) {
          const web = low.startsWith("http://") || low.startsWith("https://");
          add("remote_template", web ? "critical" : "high", `downloads its template from ${web ? "the internet" : "another computer"} when opened (${target.slice(0, 80)}). Attackers use this to fetch macros or exploits after the email has passed the scanners`);
        } else if (external && rtype.endsWith("/oleobject")) {
          add("external_ole", "critical", `loads an embedded object from outside the file when opened (${target.slice(0, 80)})`);
        } else if (external && rtype.endsWith("/frame")) {
          add("external_frame", "high", `loads a web page inside the document (${target.slice(0, 80)})`);
        }
      }
    }
    for (const ent of entries.filter((x) => /^(word|xl|ppt)\/[^/]+\.xml$/.test(x.name.toLowerCase()) || x.name.toLowerCase().includes("externallink"))) {
      const content = latin1(await readMember(data, ent));
      const fields = [...content.matchAll(/<w:instrText[^>]*>([^<]*)<\/w:instrText>|w:instr="([^"]*)"/gi)].map((m) => m[1] || m[2] || "");
      if (content.includes("<ddeLink") || fields.some((f) => /^\s*(DDEAUTO|DDE)\b/i.test(f))) {
        add("dde_field", "high", "uses DDE, a feature that can run commands when the document opens");
        break;
      }
    }
    if (entries.some((x) => x.name.toLowerCase().includes("/activex/"))) add("activex_control", "high", "contains ActiveX controls, which can run code");
    for (const ent of entries.filter((x) => x.name.toLowerCase().includes("/embeddings/"))) {
      const blob = latin1(await readMember(data, ent));
      if (EQUATION.some((sig) => blob.includes(sig))) {
        add("equation_editor", "critical", "embeds an Equation Editor object, used by well-known exploits (CVE-2017-11882)");
        break;
      }
    }
  }

  function checkPdfBasic(text, add) {
    if (/\/(JavaScript|JS)\b/.test(text)) add("pdf_javascript", "high", "contains JavaScript that can run when the PDF opens");
    if (text.includes("/Launch")) add("pdf_launch", "critical", "tries to launch a program when opened");
    if (text.includes("/EmbeddedFile")) add("pdf_embedded_file", "medium", "carries another file hidden inside it");
    if (text.includes("/OpenAction") || text.includes("/AA")) add("pdf_auto_action", "medium", "performs an automatic action when opened");
  }

  function checkPdfExploits(text, add) {
    const hidden = new Set();
    for (const tok of text.match(/\/[A-Za-z0-9]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*/g) || []) {
      const decoded = tok.slice(1).replace(/#([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
      if (PDF_KEYWORDS.has(decoded)) hidden.add(decoded);
    }
    if (hidden.size) add("pdf_obfuscated", "high", "hides PDF keywords (" + [...hidden].sort().join(", ") + ") with #hex encoding to slip past scanners");
    if (text.includes("/RichMedia") || text.includes("/Flash")) add("pdf_richmedia", "high", "contains Flash / RichMedia content, a common exploit target");
    if (text.includes("/JBIG2Decode")) add("pdf_jbig2", "medium", "uses JBIG2 image streams, which zero-click exploits have abused");
    if (text.includes("/XFA")) add("pdf_xfa", "medium", "contains an XFA form, which can carry scripts");
    if (text.includes("/SubmitForm")) add("pdf_submit_form", "medium", "has a form that sends what you type to a website");
  }

  function checkRtf(raw, add) {
    const text = raw.toLowerCase();
    const compact = text.replace(/[\s\x1c-\x1f\x85{}]/g, "");
    if (!text.replace(/^[\s\x1c-\x1f\x85]+/, "").startsWith("{\\rtf"))
      add("rtf_malformed", "medium", "has a damaged RTF header, a trick used to confuse security scanners");
    const hasObject = text.includes("\\objdata") || text.includes("\\object");
    if (text.includes("\\objclass equation") || compact.includes(EQUATION_HEX))
      add("equation_editor", "critical", "embeds an Equation Editor object, used by well-known exploits (CVE-2017-11882)");
    else if (hasObject && text.includes("\\objupdate")) add("rtf_auto_object", "high", "contains an embedded object set to load automatically when opened");
    else if (text.includes("\\objclass package") || (hasObject && compact.includes(PACKAGE_HEX))) add("rtf_package", "high", "carries another file packed inside it");
    else if (hasObject) add("rtf_embedded_object", "medium", "contains an embedded object");
  }

  function checkHtml(low, add) {
    if ((low.includes("atob(") || low.includes("base64,")) && (low.includes("new blob") || low.includes("createobjecturl") || low.includes("mssaveoropenblob"))
        && low.includes("download"))
      add("html_smuggling", "critical", "builds a hidden file inside the page and downloads it (HTML smuggling)");
    else if (low.includes("<form") && (low.includes('type="password"') || low.includes("type='password'") || low.includes("type=password")))
      add("html_credential_form", "critical", "is a fake sign-in page that asks for a password");
    else if (low.includes("<script") || low.includes("window.location") || low.includes('http-equiv="refresh"'))
      add("html_attachment", "high", "is a web page with scripts or redirects; these are used to steal logins");
    else add("html_attachment", "medium", "web page attachments are often used for phishing");
  }

  function checkGeneric(data, text, realType, add) {
    if (/(%u[0-9a-fA-F]{4}){8,}|(\\x[0-9a-fA-F]{2}){32,}/.test(text) || text.includes("\x90".repeat(64)))
      add("shellcode_pattern", "high", "contains a pattern typical of shellcode (machine code hidden in the file)");
    else if (/0c0c0c0c|%u0c0c%u0c0c|0x0c0c0c0c/i.test(text) && ["HTML page", "PDF document", "Unknown / text", "RTF document"].includes(realType))
      add("heap_spray", "high", "contains a heap-spray pattern used by memory exploits");
    if (data.length >= 4096) {
      const e = entropy(data.subarray(0, 2000000));
      if (["Unknown / text", "HTML page", "RTF document"].includes(realType) && e > 7.2)
        add("high_entropy", "high", `looks encrypted or packed (entropy ${fmt1(e)} of 8) although it should be readable text`);
      else if (realType.startsWith("Windows program") && e > 7.4)
        add("packed_program", "medium", `is a packed program (entropy ${fmt1(e)} of 8); packing hides what a program does`);
    }
  }

  /** Same advice as the Python app gives for a scanned file. */
  function fileActions(rep) {
    if (!rep.flags.length) return ["No known threats found. Only open files you were expecting, from people you know."];
    return PG.guidance.actions({ Malicious: "Phishing", Suspicious: "Suspicious" }[rep.verdict] || "Safe", rep.flags, true);
  }

  /** Add sandbox findings to a scanned file and recompute its verdict. */
  function withSandbox(rep, sandboxResult) {
    rep.sandbox = sandboxResult;
    for (const f of PG.sandbox.flagsFor(sandboxResult, rep.filename)) rep.flags.push({ ...f, name: NAMES[f.rule] });
    return finish(rep);
  }

  PG.files = { scanFile, detectType, entropy, withSandbox, NAMES };
})(typeof self !== "undefined" ? self : globalThis);
