# Privacy

*Draft for review by Sovereign Edge Inc. before the first sale. Last revised 2026-12-04.*

unlist is an Edge Labs product. Edge Labs is a project of Sovereign Edge Inc., which publishes
the app and is the "we" in this note.

unlist runs on your computer. Sovereign Edge Inc. does not operate a server that the app talks
to, and receives nothing from it.

## What Sovereign Edge Inc. collects through the app

Nothing. There is no account, no sign-in, no telemetry, no analytics, no crash reporting and no
update check. The app does not contact any Sovereign Edge address. You can confirm this in the
source, which is public, or by watching its network traffic.

## What stays on your computer

Everything the app knows about you lives in one folder, `~/.unlist` by default, readable only by
your user account:

- the people you scan for and their identifiers (names, emails, phone numbers, addresses,
  usernames, domains), with the consent record for each
- what scans found: breach names and the kinds of data each exposed, candidate listings,
  accounts and pages
- a copy of each page or answer a finding rests on, with its SHA-256, so you have evidence
- the removal requests drafted for you, what was sent, and the replies
- your settings, including the opt-out mailbox password and any API keys (`settings.json`)
- an audit log of what the app did

Passwords and other leaked values from breaches are never stored. Where a source returns them,
they are dropped before anything is written.

To erase it all, quit the app and delete the folder.

## What leaves your computer, and where it goes

The app sends data out only to do a job you started, and only to the service that job needs.
Each of these services has its own privacy policy; Sovereign Edge Inc. does not control them.

| When you | The app sends | To |
| --- | --- | --- |
| scan breaches | each email address, username or phone number being checked | Have I Been Pwned (only with your key), LeakCheck, XposedOrNot |
| check a password | the first five characters of its SHA-1 hash, never the password | Have I Been Pwned's Pwned Passwords |
| scan people-search sites | the name, city, state, phone number or street address being searched, as a search on that site | each people-search site you scan |
| scan usernames | each username, as a request for that profile page | each site in the WhatsMyName list; the list itself is downloaded from GitHub |
| check a domain you own | the domain name | Cloudflare's DNS-over-HTTPS resolver, crt.sh |
| search for web mentions | your name with city, phone numbers and emails, as search queries | Brave Search (only with your key) |
| send a removal request | the request letter, which names you and the listing, from your own mailbox | the broker or service the request is addressed to, through your mail provider |
| open a removal form | the details the form asks for, typed into a visible browser window that you submit | the broker whose form it is |
| read replies | a sign-in to your opt-out mailbox | your mail provider |

Requests to these services carry a user agent that names this project, so a site can see what
is asking.

A removal request necessarily tells a broker who you are: that is how they find the record to
delete. The app sends requests only for listings you have confirmed, or to brokers you chose,
and only after you approve them.

## Remote access

If you turn on remote access, devices you pair reach the app on your computer through
Tailscale, a service run by Tailscale Inc. that links your own devices with end-to-end
encrypted connections. Your data is sent from your computer to your paired device and nowhere
else; it is not stored by Tailscale and never passes through Sovereign Edge Inc. Tailscale has
its own terms and privacy policy. Remote access is off unless you set it up.

The phone companion apps are a window onto your own copy of unlist over that link. They keep
a device token and the address of your computer, and no copy of your data.

## The Claude connector

If you connect unlist to the Claude desktop app, Claude can call the app's tools, and what the
tools return (which can include your personal data and what was found about you) becomes part
of that conversation with Anthropic's service, under Anthropic's terms and privacy policy. The
dashboard works without the connector. Use the connector only if you are comfortable with that.

## Other people's data

The app is for your own data, and for people who have authorised you to act for them, such as
members of your household. It will not scan or send requests for a person without a consent
record that is in force.

## Buying the app

The website and checkout are separate from the app and will carry their own notice of what
they collect (for a purchase, at least an email address to deliver the download).

## Questions

Open an issue at https://github.com/frenchtoastbig7-ux/unlist/issues. Do not put personal data
in a public issue.
