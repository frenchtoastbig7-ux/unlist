# Building and releasing the Mac app

unlist is an Edge Labs product, published by Sovereign Edge Inc. The Mac app is the same code
as the source install, frozen with PyInstaller: one executable that is the window, the command
line and the Claude connector depending on its arguments (`unlist/desktop.py`).

## Build

On a Mac, with [uv](https://docs.astral.sh/uv/):

```bash
packaging/macos/build.sh
```

This installs the build dependencies, draws the icon (`make_icon.py`, standard library only),
runs PyInstaller with `unlist.spec`, signs the bundle, checks that it answers, and writes:

- `dist/unlist.app`
- `dist/unlist-<version>-<arch>.dmg` and its `.sha256`

The app is built for the architecture of the Mac doing the build (Apple silicon here). An
Intel build needs an Intel Mac or an x86_64 Python.

No browser is bundled. The app carries Playwright's driver and uses the Google Chrome or
Microsoft Edge installed on the Mac, with its own profile under the data folder.

## Signing and notarisation

Without a signing identity the build is ad-hoc signed. That copy runs on the Mac that built
it. On any other Mac, Gatekeeper blocks it until the owner approves it under System Settings,
Privacy & Security. **An ad-hoc build is for testing, not for sale.**

A build that opens normally anywhere needs an Apple Developer Program membership held by
Sovereign Edge Inc., a "Developer ID Application" certificate in the keychain, and a notary
profile stored once:

```bash
xcrun notarytool store-credentials unlist-notary --apple-id <id> --team-id <team>
```

Then:

```bash
UNLIST_SIGN_IDENTITY="Developer ID Application: Sovereign Edge Inc. (<team>)" UNLIST_NOTARY_PROFILE=unlist-notary packaging/macos/build.sh
```

The script signs every Mach-O file inside the bundle with the hardened runtime and
`entitlements.plist`, signs the bundle and the disk image, submits the image to Apple, waits,
staples the ticket and asks Gatekeeper to assess the result. The signed path has not been run
yet: no Developer ID certificate existed when it was written, so expect to adjust it on the
first real notarisation.

## Check a build before it goes anywhere

```bash
dist/unlist.app/Contents/MacOS/unlist doctor
```

Then, on a Mac that has never run unlist (or with `UNLIST_DATA_DIR` pointing at an empty
folder): open the app from the mounted disk image, confirm the window and the getting-started
list appear, move it to Applications, and confirm Settings saves, the browser check passes and
the Daily check switch turns on and off.

## Release

1. Set the version in `pyproject.toml` and `unlist/__init__.py`, and date the entry in
   `CHANGELOG.md`.
2. `uv run ruff check . && uv run pytest -q`
3. Build, signed and notarised.
4. Tag `v<version>`, and attach the disk image and its `.sha256` wherever it is distributed.
