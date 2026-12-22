# Chrome Web Store listing

Paste these into the Chrome Web Store Developer Dashboard (https://chrome.google.com/webstore/devconsole).

## Store listing

**Name:** PhishGuard - Phishing Email Detector

**Summary (132 characters max):**
AI phishing detector for Gmail, Outlook and Yahoo. Flags risky emails, checks links and attachments, and explains every warning.

**Description:**
PhishGuard warns you about phishing emails before you click.

What it does
- Checks every email in your Gmail inbox before you open it: sender authentication (SPF, DKIM, DMARC), wording, real link targets and attachments, and marks risky ones with a Phishing or Suspicious badge. Click a badge to see why
- Checks every email you open: the wording (with an AI model trained on 17,521 real emails), the real link targets, the sender and the attachments
- Checks Gmail attachments inside your browser: disguised programs, macros, exploit documents and dangerous PDFs
- Optional cloud sandbox (Hybrid Analysis, with your own free key) for files you're unsure about
- Explains every verdict in plain words: what's wrong, what to do now, and what to do if you already clicked
- Recognises genuine emails from Google, Microsoft, PayPal and other providers, so you get fewer false alarms
- Check any link, message or file from the toolbar button, or by right-clicking on any website

Private by design
- Emails are checked inside your browser. PhishGuard has no server and never stores or sends your emails
- Only a link's domain name is looked up to see how old the website is (can be turned off)
- Nothing in your mailbox is ever changed, moved or deleted

**Category:** Productivity (or Tools)  **Language:** English

## Single purpose
PhishGuard has one purpose: warning the user about phishing and malicious emails, links and attachments.

## Permission justifications
- **storage**: saves the user's settings and optional API keys
- **contextMenus**: adds "Check this link / Scan selected text with PhishGuard" to the right-click menu
- **activeTab**: lets the user check the website they are on from the toolbar button
- **declarativeNetRequestWithHostAccess**: sets the User-Agent header that the Hybrid Analysis API requires, only on requests to hybrid-analysis.com
- **Host permission rdap.org**: looks up when a link's domain was registered (new domains are a strong phishing sign)
- **Content scripts on mail.google.com, outlook.live.com, outlook.office.com, outlook.office365.com, mail.yahoo.com**: reads the email the user is viewing to check it, and shows the warning panel
- **Optional: mail.google.com, *.googleusercontent.com**: reads attachments of the opened Gmail email, only after the user turns on "Check attachments"
- **Optional: virustotal.com, safebrowsing.googleapis.com, hybrid-analysis.com**: used only if the user adds their own API key

## Data usage (privacy practices tab)
- Collects: website content (the email being viewed), only to analyse it locally. Not sent to the developer, not sold, not used for anything else
- Privacy policy: host PRIVACY.md (for example as a GitHub page) and paste its link

## Assets
- Icon: icons/icon128.png
- Screenshots (1280x800): docs/store-1.png, docs/store-2.png, docs/store-3.png
- Package: run `py tools/build_extension.py` and upload dist/phishguard-extension-<version>.zip
