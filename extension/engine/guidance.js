/*
 * PhishGuard engine - advice for the user.
 *   actions(): what to do now        (port of malware.recommended_actions)
 *   forEmail / forWebsite(): "already clicked or opened it?" recovery steps (port of response.py)
 */
(function (root) {
  "use strict";
  const PG = (root.PGEngine = root.PGEngine || {});

  const CLICKED = { id: "clicked", title: "I clicked the link", steps: [
    "Close the page straight away. Don't type anything into it.",
    "If a file downloaded, delete it without opening it.",
    "Run a full antivirus scan (Windows Security > Virus & threat protection > Scan options > Full scan).",
    "If you typed anything into the page, follow the steps for passwords or card details below."] };
  const PASSWORD = { id: "password", title: "I entered my password", steps: [
    "Change that password now. Type the real website address yourself; don't use any link in the email.",
    "Change it on every other account where you used the same password.",
    "Turn on two-step verification for that account.",
    "Sign out all other devices (Google: Security > Your devices. Microsoft: Security > Sign out everywhere).",
    "Check your mail settings for forwarding rules or filters you didn't create, and delete them.",
    "Check your recovery email and phone number haven't been changed."] };
  const CARD = { id: "card", title: "I gave my card or bank details", steps: [
    "Call your bank now on the number printed on the back of your card, and ask them to block the card.",
    "Tell them which payments you don't recognise. The sooner you report it, the better your chance of getting money back.",
    "Watch your statements for the next few weeks.",
    "Be careful with calls or messages that claim to be your bank. Scammers often follow up this way."] };
  const ATTACHMENT = { id: "attachment", title: "I opened the attachment", steps: [
    "Disconnect from the internet (turn off Wi-Fi or unplug the cable).",
    "Run a full antivirus scan and remove anything it finds.",
    "Don't sign in to any account on this device until the scan is clean.",
    "Change your important passwords from a different, clean device.",
    "If it's a work device, tell your IT or security team straight away. Don't wait."] };
  const MONEY = { id: "money", title: "I sent money or gift cards", steps: [
    "Call your bank immediately and ask them to stop or recall the transfer.",
    "For gift cards, contact the gift card company with the card numbers and your receipt. Keep them, don't throw them away.",
    "Report it to the police cybercrime unit. Keep the email, the account numbers and any receipts as evidence.",
    "If the request came \"from your manager\", tell your manager and finance team using a phone number you already know."] };
  const REPLIED = { id: "replied", title: "I replied to the email", steps: [
    "Stop replying. Don't send any more information.",
    "Expect follow-up messages or calls from the scammer, and ignore them.",
    "If you shared personal details (ID number, address), watch for scams that use them."] };
  const REPORT = { id: "report", title: "Report it", steps: [
    "Gmail: open the email, click \u22EE (More) > Report phishing.",
    "Outlook: open the email, click Report > Report phishing.",
    "Work email: forward it to your IT or security team, then delete it.",
    "Warn colleagues or family if they may have got the same email."] };

  const MALWARE_RULES = new Set(["html_smuggling", "double_extension", "rtlo_filename", "risky_attachment", "executable_attachment",
    "disk_image", "macro_document", "html_attachment", "eicar_test", "disguised_executable", "archive_contains_program",
    "pdf_launch", "disguised_shortcut", "follina_protocol", "remote_template", "external_ole", "equation_editor", "dde_field",
    "sandbox_malicious", "shellcode_pattern"]);
  const PASSWORD_RULES = new Set(["credential_request", "lookalike_domain", "display_name_spoof", "punycode_domain",
    "freemail_impersonation"]);
  const CARD_WORDS = /\b(card|cvv|credit|debit|bank|iban|account number|payment details|billing)\b/i;
  const LINK_RE = /https?:\/\/|www\./i;

  const rulesOf = (flags) => new Set(flags.map((f) => f.rule));
  const any = (set, list) => list.some((x) => set.has(x));

  function forEmail(label, flags, text = "", hasAttachments = false) {
    if (label === "Safe") return [];
    const r = rulesOf(flags);
    const out = [];
    if (hasAttachments || [...r].some((x) => MALWARE_RULES.has(x))) out.push(ATTACHMENT);
    if (any(r, ["ceo_fraud", "payment_request"])) out.push(MONEY);
    if (LINK_RE.test(text) || any(r, ["lookalike_domain", "url_shortener", "ip_address_link", "obfuscated_link"])) out.push(CLICKED);
    if (label === "Phishing" || [...r].some((x) => PASSWORD_RULES.has(x))) out.push(PASSWORD);
    if (CARD_WORDS.test(text) || r.has("reward_bait")) out.push(CARD);
    if (!out.includes(MONEY) && any(r, ["ceo_fraud", "payment_request", "reward_bait", "payment_diversion", "advance_fee", "crypto_scam", "callback_scam", "extortion"])) out.push(MONEY);
    out.push(REPLIED, REPORT);
    return out;
  }

  function forFile(verdict) {
    return verdict === "Malicious" || verdict === "Suspicious" ? [ATTACHMENT, REPORT] : [];
  }

  function forWebsite(verdict) {
    if (verdict === "Safe") return [];
    return [{ id: "visited", title: "I opened this website", steps: CLICKED.steps }, PASSWORD, CARD];
  }

  // Exact port of malware.recommended_actions (tests check they match).
  const MALWARE_ACTION_RULES = ["eicar_test", "disguised_executable", "double_extension", "rtlo_filename",
    "archive_contains_program", "virustotal_malicious", "pdf_launch", "disguised_shortcut", "sandbox_malicious",
    "executable_attachment", "disk_image", "follina_protocol", "remote_template", "external_ole", "equation_editor", "html_smuggling"];

  function actions(label, flags, hasAttachments) {
    const r = rulesOf(flags);
    const critical = flags.some((f) => f.severity === "critical");
    const acts = [];
    if (any(r, MALWARE_ACTION_RULES)) {
      acts.push("Do not open or download the attachment.",
        "Delete the email, or report it to your IT or security team.",
        "If you already opened the file: disconnect from the internet, run a full antivirus scan and tell your IT team straight away.");
    } else if (any(r, ["html_credential_form", "lookalike_domain", "display_name_spoof"])) {
      acts.push("Do not enter your password on any page this email leads to.",
        "If you already did, change that password now and turn on two-step verification.");
    }
    if (any(r, ["ceo_fraud", "payment_request", "payment_diversion", "advance_fee", "crypto_scam"]))
      acts.push("Do not send money or gift cards. Confirm the request by phone using a number you already know.");
    if (any(r, ["callback_scam"]))
      acts.push("Do not call the phone number in this email. Check the charge by signing in to your real account.");
    if (any(r, ["extortion"]))
      acts.push("Do not pay and do not reply. This is a mass scam sent to thousands of people; change any password it mentions.");
    if (any(r, ["sensitive_data_request"]))
      acts.push("Never send your passport, card number, CVV or PIN by email. Real companies don't ask for them this way.");
    if (!acts.length && (critical || label === "Phishing"))
      acts.push("Do not click links, open attachments or reply.", "Report the email to your IT team, then delete it.");
    if (!acts.length && label === "Suspicious") {
      acts.push("Check the sender another way (phone or a new email) before you act on it.");
      if (hasAttachments) acts.push("Only open the attachment if you were expecting it.");
    }
    if (!acts.length) acts.push("No action needed. Still be careful with anything that asks for money or passwords.");
    return acts;
  }

  PG.guidance = { forEmail, forWebsite, forFile, actions };
})(typeof self !== "undefined" ? self : globalThis);
