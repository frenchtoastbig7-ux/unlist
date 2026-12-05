# Security

unlist is an Edge Labs product, published by Sovereign Edge Inc.

## Reporting a vulnerability

Report it privately through GitHub: on https://github.com/frenchtoastbig7-ux/unlist open the
**Security** tab and choose **Report a vulnerability**. Please do not open a public issue for
a security problem, and never include real personal data in a report.

Say what you found, how to reproduce it and what an attacker gains. You will get an answer
within seven days. Fixes for confirmed problems go into the next release and are credited in
the changelog unless you would rather they were not.

Only the latest release is supported.

## What the app protects, and how

unlist holds sensitive material: who you are, where your data is exposed, the evidence, and
the credentials of your opt-out mailbox. The design assumes other software on the same
computer, and web pages you visit, should not be able to read or drive it.

- **Local only.** The dashboard listens on 127.0.0.1. It refuses any request whose Host header
  is not a loopback name (DNS rebinding) and any POST that does not come from its own pages
  (cross-site requests). It loads no script, font or image from anywhere else.
- **Remote access is opt-in and separate.** With a private address set, the app opens a
  second port, still on 127.0.0.1, that Tailscale Serve carries to your own devices. Which
  port a request arrived on decides whether it is remote, so nothing a client sends can turn a
  remote request into a local one, and the local port still refuses the private name. Every
  remote request must come from a paired device. Pairing takes a code shown on the computer
  itself: eight characters, one use, ten minutes, void after five wrong guesses. A device
  holds a random 256-bit token; only its SHA-256 is stored, and a device can be removed at any
  time. Remote sessions cannot open Settings, pair or remove devices, change the daily check
  or open web forms. unlist never listens on a network interface and is never exposed to the
  internet by this; do not put it behind Tailscale Funnel or any public proxy.
- **Private files.** The data folder is created 0700 and files 0600. Settings, including the
  mailbox password and API keys, are in `settings.json` there. A saved secret is never shown
  again by the app, written to the audit log, or returned by the Claude connector.
- **Evidence integrity.** Captures are write-once and stored with a SHA-256. The audit log is
  hash-chained, so a removed or edited entry is detectable; `unlist status` reports whether
  the chain is intact.
- **Leaked values are not kept.** Breach sources that return passwords or other leaked values
  have them dropped at parse time; the stored copy of the answer is redacted.
- **Gates.** No scan or request runs without a consent record in force for the person. No
  request is sent or form opened until it has been approved. A listing is a candidate until
  confirmed.
- **Untrusted input.** Pages fetched from brokers and replies in the mailbox are data. URLs
  from them become links only when they are http(s); confirmation links are followed only on
  the broker's own hosts.
- **No bypassing.** robots.txt is honoured for plain fetches, refusals are recorded and not
  worked around, and the app does not solve CAPTCHAs.

## Limits you should know

- Secrets in `settings.json` are protected by file permissions, not encryption. Anyone who
  can read your user account's files, or a backup of them, can read them. Use full-disk
  encryption (FileVault on a Mac), and an app password for the mailbox, not your main one.
- The app does not protect against malware already running as you.
- Remote access trusts your Tailscale account: anyone who can add a device to your tailnet
  can reach the pairing page, though not get past it without a code from the computer. A
  paired phone that is lost should be removed under Settings.
- If you connect the Claude connector, tool results are sent to Anthropic as part of the
  conversation. See `PRIVACY.md`.
