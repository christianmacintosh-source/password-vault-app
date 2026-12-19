# Password Vault for iPhone (Home Screen web app)

The same vault as the PC and USB app, on your phone. It opens the same `.pwv` file with the same encryption (scrypt + AES-256-GCM).

**Your passwords never leave your phone.** The web address only delivers the app's code. Your vault is encrypted and kept in the app's own storage on the phone, and the app has no server to send anything to (its security policy blocks all outside connections).

## Install on iPhone
1. Open the app's web address in **Safari** (not Chrome).
2. Tap the **Share** button, then **Add to Home Screen**, then **Add**.
3. Open **Vault** from your Home Screen. After the first open, it works offline.

## Move your vault between PC and phone
- **PC → phone:** put `my_vault.pwv` in iCloud Drive, OneDrive or email it to yourself. In the app tap **Open a vault file from your PC or USB** and pick it.
- **Phone → PC:** **Settings → Save vault file**, then save to Files, iCloud Drive or AirDrop, and open it with the PC app.

There is no automatic sync. Edit in one place at a time and move the file across when you switch, or the copy you move last wins.

## Good to know
- Locks after 5 minutes without use, or 1 minute after you leave the app.
- **Save a backup** from Settings now and then. If you delete the app from your Home Screen, its storage (and the vault on the phone) goes with it.
- iPhone may not let the app clear the clipboard after you copy a password. Copy something else afterwards if that matters to you.
- Anyone who can change the hosted code could change the app. Protect the GitHub account that hosts it with two-factor authentication.
