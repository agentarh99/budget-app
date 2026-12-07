# Budget

A private budget app that runs in the browser on a Mac or iPhone and installs to the Dock or Home Screen.

This repository holds **code only**. It contains no budget data, no account details and no keys.

- All data stays on your device, encrypted with AES-256-GCM. A random data key is locked by your passphrase (PBKDF2-SHA256, 600,000 rounds), by a one-time recovery key, and optionally by Touch ID or Face ID (a WebAuthn passkey with the PRF extension).
- The page has no network access: its Content-Security-Policy sets `connect-src 'none'`.
- The app locks and wipes its memory when hidden and after inactivity.
- It refuses to save card numbers, sort codes, account numbers or IBANs.
- Sync between devices uses an encrypted backup file (for example in iCloud Drive).

## Statement PDFs

Barclays current account and American Express statement PDFs are read on the device by a bundled copy of
[pdf.js](https://github.com/mozilla/pdf.js) (pdfjs-dist 4.10.38, legacy build, Apache-2.0, see `vendor/PDFJS-LICENSE.txt`).
It is loaded only from this site, so the no-network lock still applies. SHA-256 hashes are in `vendor/SHA256SUMS`.
Each import is checked against the statement's own totals before anything is added.
