# Cloud sandbox (optional)

PhishGuard can send files it can't judge to **Hybrid Analysis** (CrowdStrike Falcon Sandbox).
The sandbox opens the file inside an isolated virtual machine and reports what it does:
programs it starts, files it changes, servers it contacts.

## Privacy

* When you scan a file, only its **SHA-256 fingerprint** is sent. If the sandbox has analysed
  the same file before, PhishGuard shows that report and uploads nothing.
* A file is **uploaded only when you tick the consent box** and click *Run in cloud sandbox*.
* Files uploaded to Hybrid Analysis can become visible to other security researchers.
  **Never upload private or work documents.**

## Setup (5 minutes)

1. Create a free account at https://www.hybrid-analysis.com
2. Open your profile, choose **API key**, then **Create API key**
   (new accounts may have to be verified before they can submit files)
3. Start PhishGuard with the key (PowerShell):

```
$env:PHISHGUARD_HA_API_KEY = "your-key"
py app.py
```

The key only lasts for that terminal window. Optional: `$env:PHISHGUARD_HA_ENV = "160"` picks the
virtual machine (160 = Windows 10 64-bit, the default).

## In the browser extension (no terminal needed)

1. Click the PhishGuard icon, open **Settings**, then **Threat-intelligence keys**
2. Paste the key under **Hybrid Analysis API key** and click **Save keys** (Chrome asks to allow hybrid-analysis.com)
3. Turn on **Check attachments (Gmail)** so PhishGuard reads the attachments of the email you open

Every attachment is then checked by fingerprint, and unknown ones get a **Run in cloud sandbox** button.
The popup's **Scan file** tab does the same for any file you drop in.

## Real-time protection

Connect your inbox on the **Inbox** page and click **Turn on** under *Real-time protection*.
New emails are checked every minute (change it with `$env:PHISHGUARD_WATCH_SECONDS = "30"`, minimum 15).
