# Connecting Outlook / Hotmail / Office 365

Microsoft no longer accepts normal passwords for IMAP, so PhishGuard signs in with
Microsoft's own login page (OAuth2). You sign in on microsoft.com, and PhishGuard
only receives a short-lived access token: it never sees your password.

This needs a free, one-time "app registration" in Azure (about 5 minutes).

## 1. Register the app

1. Go to <https://portal.azure.com> and sign in with any Microsoft account.
2. Search for **App registrations** and click **New registration**.
3. Name: `PhishGuard`.
4. Supported account types: **Accounts in any organizational directory and personal Microsoft accounts**.
5. Leave *Redirect URI* empty and click **Register**.
6. Copy the **Application (client) ID**. You will paste it into PhishGuard.

## 2. Allow sign-in from a desktop app

1. In the app, open **Authentication**.
2. Under *Advanced settings*, set **Allow public client flows** to **Yes** and click **Save**.

## 3. Give it permission to read mail over IMAP

1. Open **API permissions** and click **Add a permission**.
2. Choose **APIs my organization uses**, search for **Office 365 Exchange Online**
   (for personal accounts you can also pick **Microsoft Graph**).
3. Choose **Delegated permissions** and tick **IMAP.AccessAsUser.All**.
4. Click **Add permissions**.

## 4. Use it in PhishGuard

Either paste the client ID into the *Outlook* tab each time, or set it once before starting the app:

```powershell
# Windows PowerShell
$env:PHISHGUARD_MS_CLIENT_ID = "your-client-id"
py app.py
```

Then click **Sign in with Microsoft**, open the link, enter the code shown, and approve.

> Work or school accounts: your IT department may block apps they haven't approved.
> Only connect a work mailbox if your organisation allows it.
