# What a companion app talks to

unlist has no cloud. A companion app (Android, iPhone) is a window onto the owner's own copy,
reached over their Tailscale network at `https://<computer>.<tailnet>.ts.net`, which Tailscale
Serve carries to unlist's remote port. Everything below is served by `unlist/app/remote.py`
and covered by `tests/test_remote.py`.

## Pairing

The owner makes a code on the computer: Settings, Remote access, Pair a device. It is eight
characters from `ABCDEFGHJKMNPQRSTUVWXYZ23456789`, shown as `XXXX-XXXX`, valid once, for ten
minutes, and void after five wrong guesses. Case, spaces and the dash are ignored.

```
GET /pair            Accept: application/json
200 {"app": "unlist", "version": "0.1.0", "pairing_open": true}
```

Use this to confirm the address really is an unlist before asking for a code.

```
POST /pair           Accept: application/json, Content-Type: application/json
     {"code": "XXXX-XXXX", "name": "Sam's phone"}
200 {"token": "<43 characters>", "cookie": "unlist_device"}      also sets the cookie
403 {"error": "That code did not work. ..."}
```

Keep the token in the platform's secure store (Android Keystore, iOS Keychain). It is the
device's only credential; the server keeps just its hash. There is no refresh and no expiry:
the owner removes a device under Settings, after which every request gets 401.

## Using the token

Send it either way on every request:

- `Authorization: Bearer <token>` for the app's own calls
- the cookie `unlist_device=<token>` for a web view; set it in the web view's cookie store for
  the host (Secure, HttpOnly, path `/`) before loading `/`

Without a valid token, JSON requests get `401 {"error": "not paired"}` and page requests are
redirected to `/pair`.

## Summary, for a home screen and alerts

```
GET /api/summary     Authorization: Bearer <token>
200 {
  "app": "unlist", "version": "0.1.0", "generated_at": "2026-12-05T01:16:27Z",
  "device": "Sam's phone",
  "subjects": [{"id": "me", "label": "Sam Doe", "score": 30, "band": "moderate"}],
  "counts": {
    "listings_to_review": 0, "accounts_to_review": 0, "requests_to_approve": 1,
    "requests_overdue": 0, "reappeared": 0, "removed": 0, "breaches": 27
  }
}
```

An app can poll this in the background and raise a local notification when
`listings_to_review`, `requests_to_approve`, `requests_overdue` or `reappeared` goes up. There
is no push service, by design: nothing about the owner leaves their own devices.

## Everything else is the dashboard

The pages are built for a phone-sized screen. Load `/` in a web view with the cookie set and
the owner can review candidates, approve requests, start scans and read reports. Forms post
back to the same origin; a web view must send its normal `Origin` header.

Refused remotely, with a 403 page that says so: `/settings`, `/devices`, `/monitor/daily` and
`/requests/<id>/form-open`. Links to outside sites (breach pages, brokers) should open in the
phone's browser, not inside the web view.

The link works only while unlist is running on the owner's computer. An app should say so
plainly when the address does not answer, not suggest something is broken.
