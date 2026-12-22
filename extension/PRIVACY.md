# PhishGuard privacy policy

PhishGuard checks emails for phishing **inside your browser**. It has no server.

**What PhishGuard reads.** On Gmail, Outlook and Yahoo Mail it reads the emails shown in your inbox list
(sender, subject, preview) and the email you open (text, links, sender, attachment names). Elsewhere, it reads
only text or links you choose to scan.

**Gmail originals.** To check emails before you open them, PhishGuard asks Gmail (mail.google.com, with your own
signed-in session) for each email's original, the same data as Gmail's *Show original*. It is checked in the browser's
memory and forgotten. It is never stored and never sent anywhere else.

**Attachments.** If you turn on "Check attachments", PhishGuard downloads each attachment of the email you open
from Gmail into the browser's memory, checks it there, and forgets it. Files are never saved to disk.

**What leaves your browser.**
* *Domain age (on by default, can be turned off in Settings):* the domain name of a link, for example
  `example.com`, is sent to rdap.org, the public domain registration directory. No email content is sent.
* *VirusTotal / Google Safe Browsing (off unless you add your own API key):* the link being checked is sent to
  that service, under that service's privacy policy.
* *Hybrid Analysis cloud sandbox (off unless you add your own API key):* the SHA-256 fingerprint of each checked
  file is sent. **A file itself is uploaded only when you tick the consent box and click "Run in cloud sandbox".**
  Uploaded files can become visible to other security researchers on Hybrid Analysis.

Nothing else is sent anywhere. Emails are not stored, logged, sold or shared. PhishGuard has no analytics.

**What PhishGuard stores.** Your settings and any API keys you enter, in your browser's extension storage.
Removing the extension deletes them.

**What PhishGuard changes.** Nothing. It never sends, moves, deletes or edits emails.
