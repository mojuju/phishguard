# 🛡️ PhishGuard: AI Phishing Email Detector

PhishGuard flags phishing emails by combining a **machine-learning classifier written from scratch** with **SOC-style rule checks**, and explains *why* an email looks suspicious, the way an analyst would triage it.

**Zero dependencies:** the model, metrics and web app use only the Python standard library, so it runs on locked-down machines where scientific libraries can't be installed.

![PhishGuard screenshot](docs/screenshot.png)

![Inbox scan](docs/inbox-scan.png)

## Features

- **Naive Bayes classifier, implemented from scratch**: word and two-word-phrase features, Laplace smoothing, log-probabilities for numerical stability
- **12 security rules**: raw-IP links, URL shorteners, `@`-obfuscated links, look-alike brand domains (`paypa1.com`, `qnb-verify.com`, punycode), non-HTTPS links, complex domains, risky attachments (`.exe`, `.zip`, `.js`…), urgency, credential requests, reward bait and **CEO fraud** (gift-card or wire-transfer requests + secrecy + "I'm in a meeting")
- **Scams without a fake link**: bank-detail changes on invoices, pay-first prizes, crypto "doubling", requests for passport / card / CVV, callback ("call this number to cancel") scams, sextortion, fake file-share notices, OAuth app-permission links, fake "Re:" replies, picture-only emails, QR-code lures and HTML-smuggling attachments
- **Website / link checker**: like a web-reputation service: look-alike and scam-ending domains, domain age (RDAP), redirects to the real destination, TLS certificate, page content (fake login forms, brand impersonation, forms that send data elsewhere, hidden frames, scrambled scripts, automatic downloads) and optional threat lists (VirusTotal, Google Safe Browsing, URLhaus)
- **Malware scanner**: inspects every attachment (or any file you drop in) without opening it: programs disguised as documents (real file type vs. name), double extensions and right-to-left name tricks, Office macros, programs and password-protected archives, PDFs that run JavaScript or launch programs, fake sign-in pages. Optional VirusTotal fingerprint lookup across 70+ antivirus engines
- **Exploit-document detection**: dangerous Office, RTF and PDF files that need no macros or scripts: Follina-style protocol abuse (CVE-2022-30190), remote template injection, external OLE objects, Equation Editor objects (CVE-2017-11882), DDE commands, ActiveX, PDF keywords hidden with #hex encoding, Flash/JBIG2/XFA, shellcode and heap-spray patterns, and encrypted content in files that should be text. These catch exploit *techniques*, so they also work on new files that reuse a known technique
- **Cloud sandbox (optional)**: attachments of every checked email are looked up by fingerprint, and the result joins the email's verdict, so the AI (words) and the sandbox (files) decide together. Hybrid Analysis runs unknown files in an isolated virtual machine and reports what they do. Only the file's fingerprint is checked automatically; a file is uploaded only after the user ticks a consent box ([docs/SANDBOX.md](docs/SANDBOX.md))
- **Real-time protection**: while it's on, PhishGuard checks the connected inbox every minute, analyses new emails the moment they arrive, and raises a desktop notification for risky ones. Read-only, and nothing is moved automatically
- **Recommended actions**: every verdict tells the user what to do next (don't open it, report it, change your password, call to confirm a payment...)
- **Inbox scanning**: connect Gmail, Outlook, Yahoo or any IMAP mailbox and get a risk score for every recent email, most dangerous first. Read-only by default; selected emails can be moved to a `PhishGuard-Quarantine` folder after confirmation
- **Email header analysis** (`.eml` files): SPF / DKIM / DMARC results, Reply-To and Return-Path mismatches, display-name spoofing, look-alike sender domains and free-mail impersonation
- **Combined verdict**: Phishing / Suspicious / Safe from a weighted risk score (75% model, 25% rules)
- **Fewer false alarms**: genuine notifications from providers that block forged email (Google, Microsoft, PayPal, Apple...) are recognised when the sender is verified and every link stays with known providers ("someone shared a file with you" notices are excluded, because the shared file can be the scam). Naive Bayes' over-confidence is corrected with temperature scaling (`tools/calibrate.py`), which changes the confidence but not a single decision
- **Explainability**: every red flag is shown with its severity, plus the words that pushed the model toward "phishing"
- **Evaluation report**: accuracy, precision, recall, F1, ROC-AUC and a confusion-matrix chart saved to `reports/`
- **Security console** (web app): sidebar navigation, overview with model performance and session history, one workspace per tool with the verdict, a risk meter showing where the score sits against the Safe / Suspicious / Phishing thresholds, and the evidence. Built on Python's `http.server`, no framework
- **Unit tests** with `pytest`


## Browser extension: AI phishing detection inside Gmail, Outlook and Yahoo Mail

The `extension/` folder is a standalone Chrome/Edge extension (Manifest V3). The Naive Bayes model and all
the security rules are ported to JavaScript and run in the browser, with no server and no Python needed.

* **Full checks before you open an email**: in Gmail, every email in the inbox is checked from its original (SPF / DKIM / DMARC, text, hidden link targets, attachments); a badge marks risky ones and explains why when clicked
* **Evidence rule**: the AI alone can only say Suspicious; Phishing needs hard evidence, which keeps false alarms low
* **Full scan** of every email you open, with red flags, the words the AI found suspicious, what to do,
  and an "already clicked?" recovery guide
* **Attachment scanner**: reads Gmail attachments by itself and checks them in the browser (the same file and exploit checks as the app)
* **AI + sandbox, one verdict**: the AI judges the words, the file checks and the optional Hybrid Analysis sandbox judge the attachments, and everything feeds one risk score
* **Link checker** with look-alike detection, domain age and optional VirusTotal / Safe Browsing
* **Manual scan anywhere:** paste a message, or right-click text or a link on any website
* **Parity tests** prove the JavaScript engine gives the same results as the Python one

![Extension](docs/extension-gmail.png)

Details, architecture and privacy: [extension/README.md](extension/README.md).

## How it works

```
email text ──► tokenize (words + bigrams) ──► Naive Bayes ──► ML probability ─┐
           │                                                                  ├─► risk score ─► verdict
           └─► rule engine (links, files, wording) ─────────────► rule score ─┘
```

Naive Bayes learns how often each word appears in phishing vs. safe emails, then uses Bayes' theorem:

```
log P(class | email)  ∝  log P(class) + Σ log P(word | class)
```

## Project structure

```
phishguard/
├── phishguard/
│   ├── text.py       # tokenization: lowercase, placeholders for links/numbers, bigrams
│   ├── model.py      # Naive Bayes from scratch + combined verdict
│   ├── rules.py      # rule-based red-flag detection (body and links)
│   ├── headers.py    # email header analysis: SPF/DKIM/DMARC, spoofing
│   ├── website.py    # link / website reputation: domain age, redirects, certificate, page analysis
│   ├── malware.py    # attachment / file malware analysis + optional VirusTotal
│   ├── mailbox.py    # IMAP inbox scanning and quarantine (read-only by default)
│   ├── oauth_microsoft.py  # Microsoft sign-in for Outlook (OAuth2 device code)
│   ├── data.py       # CSV loading (auto-detects columns) + stratified split
│   ├── metrics.py    # accuracy, precision, recall, F1, ROC-AUC, confusion matrix
│   ├── response.py   # "already clicked?" recovery guidance
│   └── static/       # security console (index.html) and mailbox reader (mailbox.html)
├── extension/        # standalone Chrome/Edge extension (JavaScript engine, see extension/README.md)
├── tools/            # export_model.py (model -> extension), build_extension.py (package)
├── docs/             # screenshots, setup guides
├── samples/          # example .eml files + harmless test files for the malware scanner
├── tests/            # pytest unit tests
├── data/             # put the dataset here (not committed)
├── reports/          # metrics.json + confusion_matrix.svg after training
├── train.py          # train and evaluate
└── app.py            # run the web app
```

## Quick start

Requires Python 3.10+. Nothing else to install.

```bash
# 1. Download a phishing dataset from Kaggle and save it as data/emails.csv (see data/README.md)

# 2. Train and evaluate
python train.py

# 3. Launch the app (opens http://localhost:8501)
python app.py

# Optional: run the tests
pip install pytest
pytest
```

## Updating

Windows (PowerShell): download the latest version over your PhishGuard folder. Your trained model
(`models/`, `extension/model/model.json`) is not in the repository, so it is kept.

```powershell
$z = "$env:TEMP\phishguard.zip"; Invoke-WebRequest https://github.com/mojuju/phishguard/archive/refs/heads/main.zip -OutFile $z
Expand-Archive $z "$env:TEMP\phishguard-update" -Force
Copy-Item "$env:TEMP\phishguard-update\phishguard-main\*" "PATH\TO\phishguard" -Recurse -Force
```

Then click **↻** on PhishGuard in `chrome://extensions`. With Git: `git pull`.

## Scanning your inbox

Open the **Scan my inbox** tab, pick your provider and connect:

| Provider | How to sign in |
|---|---|
| Gmail | Your address + an **app password** (turn on 2-Step Verification, then create one at myaccount.google.com/apppasswords) |
| Yahoo | Your address + an app password (Account security > Generate app password) |
| Outlook / Hotmail / Office 365 | **Sign in with Microsoft** (OAuth2). One-time setup: [docs/OUTLOOK_SETUP.md](docs/OUTLOOK_SETUP.md) |
| Other | IMAP server address (port 993, SSL) + password |

PhishGuard checks the last 25, 50 or 100 emails in your Inbox or Spam folder and lists them with a verdict, sender authentication results and every red flag.

**Security by design**
- **Read-only scanning:** folders are opened with IMAP `EXAMINE` and messages fetched with `BODY.PEEK[]`, so nothing is changed or marked as read.
- **Nothing leaves your computer:** the app listens on `127.0.0.1` only and rejects requests from other websites.
- **Credentials in memory only:** never written to disk, forgotten on disconnect or after 30 minutes idle.
- **You decide what moves:** emails go to `PhishGuard-Quarantine` only when you select them and confirm.

## Website and link checking

Paste any link in **Check a website**. PhishGuard checks, in layers:

| Layer | What it catches |
|---|---|
| The address | look-alike brands (`paypa1.com`, `qnb-verify.com`), raw IPs, scam endings (`.top`, `.zip`), `javascript:` links, hidden or very long addresses |
| Website age (RDAP, no key needed) | domains registered in the last 30 days |
| Redirects and certificate | where the link really ends up; invalid or brand-new certificates |
| The page (HTML only, never run) | fake login pages for a known brand, forms that send passwords to another site, hidden frames, scrambled code, automatic program downloads |
| Threat lists (optional keys) | VirusTotal, Google Safe Browsing, URLhaus |

Links inside a single checked email get the age and threat-list checks too.

**Optional free API keys** (set before starting the app):

```powershell
$env:PHISHGUARD_VT_API_KEY = "..."       # virustotal.com > API key
$env:PHISHGUARD_GSB_API_KEY = "..."      # Google Cloud > Safe Browsing API
$env:PHISHGUARD_URLHAUS_KEY = "..."      # auth.abuse.ch
py app.py
```

## Malware and attachment scanning

PhishGuard never opens or runs a file. It reads the bytes and checks:

| Check | Example | Severity |
|---|---|---|
| Real type doesn't match the name | `invoice.pdf` that is really a Windows program | Critical |
| Double extension / hidden RTL character | `invoice.pdf.exe`, `photo‮gpj.exe` | Critical |
| Program hidden in an archive | `documents.zip` containing `scan.pdf.exe` | Critical |
| Fake sign-in page | `.html` attachment with a password form | Critical |
| PDF that launches a program / runs JavaScript | `/Launch`, `/JavaScript` | Critical / High |
| Office macros | `.docm`, or `vbaProject.bin` inside a document | High |
| Password-protected archive | hides its contents from scanners | High |
| Programs, scripts, disk images | `.exe`, `.js`, `.iso`, `.lnk` | High |

A critical finding overrides the text score (the verdict becomes at least 90% risk), and the user is told what to do. Try it with the harmless files in `samples/test-files/`.

**Optional VirusTotal lookup:** set `PHISHGUARD_VT_API_KEY` to a free [VirusTotal](https://www.virustotal.com) API key. Only the file's SHA-256 fingerprint is sent, never the file itself.

```powershell
$env:PHISHGUARD_VT_API_KEY = "your-key"
py app.py
```

## Email header analysis

The body of a phishing email can look perfectly normal; the headers show who really sent it. Upload a `.eml` file (Gmail: ⋮ > *Download message*, Outlook: *Save as*) or paste the full original email, and PhishGuard also checks:

| Check | What it catches | Severity |
|---|---|---|
| SPF / DKIM / DMARC fail | The sending server is not authorised to send for that domain | High |
| Reply-To mismatch | Replies secretly go to a different address (e.g. a Gmail account) | High |
| Display-name spoofing | "PayPal Security" sent from `paypal-account-verify.com` | High |
| Return-Path mismatch | Bounce address on a different domain than the sender | Medium |
| Free-mail impersonation | "IT Support Team" sent from a free webmail account | Medium |

Try it with the files in `samples/`.

## Results

Trained on the Kaggle **Phishing Email Detection** dataset (17,521 unique emails) and evaluated on a held-out, stratified 20% test set (3,503 emails):

| Metric | Score |
|---|---|
| Accuracy | 97.1% |
| Precision | 98.2% |
| **Recall (phishing caught)** | **94.0%** |
| F1 | 96.0% |
| ROC-AUC | 99.1% |

**79 phishing emails missed, 23 false alarms** out of 3,503 test emails.

![Confusion matrix](reports/confusion_matrix.svg)

**Why recall matters most:** a missed phishing email (false negative) can lead to stolen credentials, while a false alarm only costs a few seconds of a user's time.

## Design decisions

- **Why Naive Bayes?** It's a classic, proven approach for spam and phishing filtering: fast to train, works well on text, and easy to explain word by word.
- **Why from scratch?** It shows the maths behind the model, and it removes compiled dependencies that application-control policies on corporate machines often block.
- **Why combine ML with rules?** The model learns wording patterns. The rules catch technical tricks (raw-IP links, shorteners, risky files) that wording alone can miss.

## Limitations

- **CEO fraud / Business Email Compromise** was the main gap in the first version (47%, *Suspicious*). A dedicated rule now flags money requests combined with secrecy and "I can't talk" excuses; very short scams that avoid these phrases can still slip through.
- The dataset mixes phishing with older spam, so the model also learns dataset artifacts (e.g. `nbsp` HTML leftovers, pharmacy spam words).
- Attackers can rephrase emails to avoid the words the model learned (adversarial wording).
- Only the email body is analysed; headers (SPF, DKIM, DMARC, sender domain) are not checked yet.
- Images and attachments are not scanned, only mentioned file names.
- Results depend on the training data; models trained on older datasets may miss new campaigns.

## Roadmap

- [x] CEO-fraud rule (gift-card / wire-transfer requests, secrecy, "I'm in a meeting")
- [x] Look-alike brand domain detection
- [x] Email header analysis and inbox scanning
- [ ] Check links against a threat-intelligence feed (e.g. URLhaus, VirusTotal)
- [ ] Compare against Logistic Regression and a transformer model
- [ ] Batch mode for scanning a folder of emails

## Tech stack

Python standard library (`re`, `csv`, `math`, `http.server`, `json`) · HTML/CSS/JavaScript · pytest

## Disclaimer

For education and triage support only. It does not replace an email security gateway or your security team.
