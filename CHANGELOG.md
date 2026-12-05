# Changelog

Notable changes to unlist, an Edge Labs product. Versions follow semantic versioning; dates are UTC.

## 0.1.0 (unreleased)

The first release.

### Find

- Breach and leak lookups for your emails, usernames and phone numbers across Have I Been
  Pwned, LeakCheck and XposedOrNot, grouped into one entry per breach, each with its own page:
  what was exposed, a link to read it at the source, what happened and what to do.
- People-search scans by name, phone and address, with a visible browser where a site needs
  one. Everything found is a candidate until you confirm it.
- Username presence on about 600 sites, web mentions (shown live, never stored), checks for
  domains you own, and a password check that never sends the password.
- A catalog of 848 data brokers and people-search sites with how each one accepts opt-outs.
- An exposure score from 0 to 100 with its breakdown and trend.

### Remove

- Removal requests drafted under the law that applies to you, sent from your own opt-out
  mailbox only after you approve them, paced to a daily cap.
- Web forms opened prefilled in a visible browser for you to submit; postal requests as PDF
  letters; California DROP and Google's "Results about you" prepared for you.
- Replies read from the mailbox and matched to their requests; deadlines tracked.
- Account clean-up: where and how to delete old accounts.

### Watch

- Scheduled rescans, verification that removed listings stay removed, follow-ups and a
  monitor report.

### The app

- A local dashboard with light and dark themes and a privacy screen that blurs personal
  details.
- Settings in the app: the opt-out mailbox and optional API keys, with connection checks.
  Saved secrets are never shown again.
- A getting-started checklist that follows what you have done.
- Remote access, off by default: reach your own copy from a phone or another computer over
  Tailscale, with devices paired by a one-time code. Nothing is hosted.
- A Mac app (`unlist.app`) that needs no terminal and drives the Chrome or Edge already
  installed; the same executable is the command line (`doctor`, `run-due`, ...) and the
  connector.
- A daily background check that can be switched on from the Monitor page.
- A connector for the Claude desktop app with 51 tools.
- Evidence kept for every finding, and a tamper-evident audit log.
