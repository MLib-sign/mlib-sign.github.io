# M-Lib Passkey Signing Pages

Static WebAuthn pages for enrolling the release-signing passkey (`enroll.html`) and signing Home Engine releases (`sign.html`).

This folder is **never** served by M-Lib's web server (`server.js`) and **never** included in `deploy_mlib.py` packages. It is published separately to a GitHub Pages site you control.

## One-time setup

1. Create a GitHub organization or account `<SIGN_ORG>` and an empty public repository named `<SIGN_ORG>.github.io` (GitHub Pages cannot be turned on while it is empty). Leave `main` branch protection off until after the first upload. Never add another repository to `<SIGN_ORG>`: its pages would share this web address and could use the passkey.
2. Create a public release repository `<RELEASE_REPO>` (format `owner/repo`) in **another** account where prepared release files and signed `manifest.passkey.json` assertions are stored.
3. Copy the files from `signing-page/` (`enroll.html`, `enroll.js`, `sign.html`, `sign.js`, `shared.js`, `style.css`, `.nojekyll`, and optionally `README.md` unchanged) into `<SIGN_ORG>.github.io`.
4. In `shared.js`, replace `<RELEASE_REPO>` with your `owner/repo` string. Keep `ALLOW_LOCALHOST_FOR_TESTS = false` (never publish with it enabled).
5. Push to `<SIGN_ORG>.github.io` (using a temporary deploy key if delegated), turn on GitHub Pages with HTTPS enforced, immediately delete the temporary deploy key, then enable `main` branch protection and verify with `node scripts/check-signing-page.js --org <SIGN_ORG> --repo <RELEASE_REPO>`. Both pages load cleanly at:
   - `https://<SIGN_ORG>.github.io/enroll.html`
   - `https://<SIGN_ORG>.github.io/sign.html#<40-hex-commit>`

## Usage summary

- **Enrol once**: open `https://<SIGN_ORG>.github.io/enroll.html` on your signing phone, create the passkey, verify the test signature, send the JSON block, and read out the 24-hex fingerprint over a separate channel.
- **Verify & pin in M-Lib**:
  - `node scripts/check-enrolment.js <enrolment.json>` (verifies with Node, engine Python, and installer Python verifiers; changes no files)
  - `node scripts/set-passkey-pins.js <enrolment.json>` (pins into `engine/mlib_engine.py`, `engine/install-unix.sh`, and `engine/install-windows.cmd`)
- **Prepare a release**: `node scripts/prepare-release.js <path-to-release-repo>` (writes the 4 files + `signed/latest.json` and prints release + 24-hex fingerprint).
- **Sign a release**: open `https://<SIGN_ORG>.github.io/sign.html#<40-hex-commit>`, compare the 24-hex fingerprint against the Brain's message, tick the box, sign with your passkey, and click **Save to GitHub** (uses your own GitHub login; no tokens).
- **Import into M-Lib**: `node scripts/import-passkey.js <manifest.passkey.json>` (verifies against current files, current pins, and last signed release pins, writes `engine/manifest.passkey.json` atomically, removes stale `engine/manifest.v2.sig`, and runs `check-engine-signature.js`).
  - Note: rotating `PASSKEY_*` to a brand-new passkey requires a laptop bridge signature (`engine/manifest.v2.sig`) on that release so both existing field engines (old pin) and new installers (new pin) accept it; removing or changing `MANIFEST_PUBLIC_KEY` works with the passkey alone.
