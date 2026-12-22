# Connecting Gmail

There are two ways. **Sign in with Google** is the nicer one; the **app password** is quicker to set up.

---

## Option A: Sign in with Google (recommended)

You click **Sign in with Google**, choose your account on Google's own page, approve, and your
mailbox opens in a new tab. PhishGuard never sees your password.

This needs a free, one-time setup (about 5 minutes) because every app that reads Gmail must be
registered with Google.

1. Go to <https://console.cloud.google.com> and create a project called `PhishGuard`.
2. Open **APIs & Services > Library**, search for **Gmail API** and click **Enable**.
3. Open **Google Auth Platform** (or **OAuth consent screen**):
   - **Branding:** app name `PhishGuard`, your email as support and developer contact. Save.
   - **Audience:** choose **External**, then under **Test users** add your own Gmail address.
4. Open **Clients > Create client**:
   - Application type: **Desktop app**, name `PhishGuard`. Click **Create**.
   - Click **Download JSON**.
5. Rename the downloaded file to `google_client.json` and put it in the project's `config` folder:
   `phishguard/config/google_client.json`
6. Restart PhishGuard (`py app.py`) and click **Sign in with Google**.

Google will show **"Google hasn't verified this app"**. That is normal for your own private app:
click **Continue**, then tick the box to allow reading your email.

> Keep `google_client.json` private. It is already excluded from Git, so it won't be uploaded to GitHub.

---

## Option B: App password (quick)

Google does not let apps use your normal password. Create a separate 16-letter app password:

1. Go to <https://myaccount.google.com/security> and turn on **2-Step Verification**.
2. Go to <https://myaccount.google.com/apppasswords>.
3. Type the name `PhishGuard` and click **Create**.
4. Copy the 16 letters (spaces don't matter) and paste them into PhishGuard's **App password** box.

If you see "Invalid credentials", you probably used your normal password, or 2-Step Verification is off.
School or work Google accounts may not allow app passwords; use Option A instead.
