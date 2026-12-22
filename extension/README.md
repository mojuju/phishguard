# PhishGuard browser extension

AI phishing detection for **Gmail, Outlook and Yahoo Mail** on the web, running entirely in the browser.
No server, no Python, no account.

| Feature | What it does |
|---|---|
| Inbox badges | In Gmail, every email in the list gets a **full check before you open it**: PhishGuard reads the email's original (the same data as Gmail's *Show original*) and checks SPF / DKIM / DMARC, Reply-To and Return-Path, the text, the real link targets (including the ones hidden behind buttons) and every attachment. Outlook and Yahoo use the sender, subject and preview. Click a badge to see why. |
| Evidence rule | The AI alone can raise **Suspicious**, never **Phishing**. A Phishing verdict needs hard evidence: a fake link, failed authentication, a spoofed sender, CEO fraud or a dangerous file. This keeps false alarms on newsletters and notices down. |
| Full scan of the open email | Text, real link targets (Gmail and Outlook Safe Links redirects are unwrapped), sender name vs address, attachment names. Phishing emails open the warning panel by themselves. |
| Explanations | Every red flag with its severity, the words the AI found suspicious, what to do now, and what to do if you already clicked, typed a password, opened a file or sent money. |
| Attachment scanner | Reads each Gmail attachment (no download needed) and checks it inside the browser: real file type, disguised programs, macros, programs hidden in ZIPs, exploit documents (Follina, template injection, Equation Editor, DDE), dangerous PDFs, shellcode, encrypted content. The results join the email's verdict. |
| Cloud sandbox (optional) | With your own Hybrid Analysis key, every attachment and scanned file is checked by fingerprint; unknown files can be run in the sandbox after you agree to the upload. The AI and the sandbox give one combined verdict. |
| Scan file | Drop any file into the popup to check it, on any mail service. |
| Link checker | Look-alike brands, raw IPs, shorteners, risky domain endings, login bait, domain age (RDAP), optional VirusTotal and Google Safe Browsing. |
| Scam types without a fake link | Bank-detail change on an invoice, pay-first prizes, crypto "doubling", requests for passport / card / CVV, "call this number to cancel" (callback) scams, sextortion threats, fake file-share notices, app-permission (OAuth) links that ask to read your mail or files, and "Re:" subjects that aren't real replies. |
| QR codes and picture-only emails | Emails that are only a picture are flagged. When an email asks you to scan a QR code (or is only a picture), PhishGuard reads the QR code locally (jsQR) and checks the hidden link. |
| Verified senders | Big providers (Google, Microsoft, PayPal, Anthropic, OpenAI…) and any company whose email passes DMARC, whose domain is over a year old, and whose links stay with that company or a known service, are marked as verified instead of being judged on wording alone. |
| Manual scan anywhere | Paste any email or message in the popup, or right-click selected text or a link on any website. |

## Install (developer mode)

1. Export the AI model once (from the project folder): `py -V:3.13 tools/export_model.py`
2. Open `chrome://extensions` (Edge: `edge://extensions`) and turn on **Developer mode**
3. Click **Load unpacked** and choose this `extension` folder
4. Open or refresh Gmail

## Architecture

```
extension/
├── manifest.json          Manifest V3, minimal permissions
├── background.js          Service worker: loads the model, runs the engine, settings, right-click menu
├── engine/                The detection engine (JavaScript port of the Python package)
│   ├── text.js            Tokenizer, identical to phishguard/text.py
│   ├── model.js           Naive Bayes inference
│   ├── rules.js           Phishing rules, sender checks, attachment-name checks
│   ├── website.js         Link analysis, RDAP domain age, optional reputation lookups
│   ├── trust.js           Verified-sender check (fewer false alarms)
│   ├── files.js           File / attachment scanner (port of malware.py + exploits.py)
│   ├── sandbox.js         Hybrid Analysis client (fingerprint lookup, consented upload)
│   ├── mime.js            Raw email parser + header checks (port of headers.py and Python's email package)
│   ├── guidance.js        "What to do" and "already clicked?" advice
│   └── analyzer.js        Combines everything into the verdict
├── model/model.json       Trained model, exported by tools/export_model.py
├── content/content.js     Reads Gmail / Outlook / Yahoo pages, inbox badges, result panel
└── ui/                    Popup, settings, result page, welcome page
```

**Verdict:** risk = 0.75 × AI probability + 0.25 × rule score. Any critical red flag (CEO fraud, disguised
`.pdf.exe`, Safe Browsing hit) lifts the risk to at least 90%. Phishing ≥ 60%, Suspicious ≥ 35%.

**Trusted senders:** Gmail, Outlook and Yahoo reject forged mail from domains with a strict DMARC policy, so a sender
address shown on `google.com`, `paypal.com`, `microsoft.com`... is genuine. If every link also stays with known providers
and there is no critical or look-alike red flag, the risk is capped at 10% (55% if a high red flag remains) and the panel
says **Verified sender**. File-sharing notices are excluded. Same rules as `phishguard/trust.py`.

**Calibration:** the exported model carries a temperature T fitted by `tools/calibrate.py`; the extension uses
`sigmoid(logit / T)`, so its confidence matches the Python app.

**Model export:** a two-class Naive Bayes only needs, per word, `log P(word|phish) − log P(word|safe)` plus one
bias. The extension computes `sigmoid(bias + Σ weights)`, which is mathematically the same probability as the
Python model, in about half the file size.

**Parity tests:** `tests/test_extension_engine.py` runs the JavaScript engine under Node.js and checks it returns
the same tokens, probabilities, red flags, actions and verdicts as the Python code.

```
py -V:3.13 -m pytest tests/test_extension_engine.py tests/test_extension.py
```

## Security design

* **Permissions:** `storage`, `contextMenus`, `activeTab`, `declarativeNetRequestWithHostAccess` and `rdap.org` only.
  Content scripts run only on the three webmail sites. Reading Gmail attachments, VirusTotal, Safe Browsing and
  Hybrid Analysis are optional permissions, requested only when the user turns that feature on.
* **No data leaves the browser** except a domain name to rdap.org (can be turned off) and, only with the user's own
  key, the checked link to VirusTotal / Safe Browsing. See [PRIVACY.md](PRIVACY.md).
* **Untrusted content:** the panel lives in a closed Shadow DOM and every value is written with `textContent`,
  so email content can't inject HTML or script. Pages are never fetched or executed.
* **Read-only:** the extension never changes, moves or deletes anything in the mailbox.

## Limits

* Gmail's "Show original" data isn't an official API. If Google changes it, PhishGuard falls back to the
  sender, subject and preview for inbox badges (and the on-screen email when you open it). The official route is the
  Gmail API with read-only access, which needs a Google Cloud project and Google's review for the Web Store.
* Webmail layouts change. The readers in `content/content.js` are tested against Gmail's current markup;
  Outlook and Yahoo use best-effort selectors.
* QR codes are read in the extension only (the Python app flags QR-code lures and picture-only emails but doesn't decode
  the picture).
* Attachments are read automatically in Gmail only. In Outlook and Yahoo, their names are checked; download a file and
  drop it into **Scan file** to check its content.

## Package

```
py -V:3.13 tools/build_extension.py     # -> dist/phishguard-extension-2.0.0.zip (Chrome Web Store ready)
```
