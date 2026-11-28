# The browser companion

An extension for Chrome, Edge and Firefox that notices when you **submit a
sign-up or change-password form** and asks, on that page, whether to save
the new login to ABA. Only if you click **Save to ABA** does it go to ABA on
this computer, where it waits encrypted until you approve it with
`aba vault inbox`.

## What it does and doesn't do

- **Off until you turn it on.** It has no access to any site when installed
  (`optional_host_permissions`). Turning it on from its popup shows the
  browser's own permission prompt; turning it off removes the permission.
- **Only what you typed.** A password field counts only if you typed or
  pasted into it, it's visible, and it still holds what you typed. Fields a
  page fills by script or hides are ignored (so are fields another password
  manager extension fills).
- **Only at submit time, only that form.** Nothing runs while you type: no
  key listeners. When you submit a form (a real click or Enter; a form a page
  script submits by itself is ignored), it reads that form's fields and
  decides whether it's a sign-up or a change-password form. Sign-in forms,
  card security codes and one-time codes are recognised and ignored.
- **Held 60 seconds, in the extension only.** The new password goes to the
  extension's background (never back to the page) and is dropped after 60 s,
  when you click *Not now*, or when the tab closes. The page can't see the
  banner's contents or click it (closed shadow root, real clicks only).
- **Never** reads the browser's saved passwords, never sends anything to any
  server, and talks only to ABA through the browser's native messaging (no
  network port is opened).
- **"Never for this site"** remembers the site's name (not the login).

## Who may talk to ABA

1. The browser starts ABA's host only for the extension IDs in ABA's host
   manifest: `dhjimklfagfilddnnjcpbnblljggbaci` (Chrome and Edge; fixed by
   the public key in the manifest) and `companion@a-better-antivirus`
   (Firefox). The host checks the caller again.
2. The extension must be paired: `aba vault extension pair` shows a one-time
   code (5 minutes, 5 tries) which you type into the extension's popup. ABA
   then gives the extension a pairing key.
3. Every offer is signed with that key (HMAC-SHA256 over a unique id, a
   timestamp within 2 minutes, and the offer), and stored under its id, so a
   replayed message is refused.

The host can't read the vault: it seals each offer to the vault's inbox
public key. Only the vault (with your master password) can open it.

## Setting it up

```
aba vault init                        (if you haven't)
aba vault extension install           registers ABA with Chrome, Edge and Firefox, for your user only
go run ./scripts/extension            builds extension/dist/chromium and extension/dist/firefox
```

- **Chrome / Edge:** `chrome://extensions` (or `edge://extensions`), turn on
  Developer mode, *Load unpacked*, pick `extension/dist/chromium`.
- **Firefox:** `about:debugging` → This Firefox → *Load Temporary Add-on*,
  pick `extension/dist/firefox/manifest.json` (temporary add-ons are removed
  when Firefox closes; a permanent install needs a Mozilla-signed build).

Then click the extension's icon, run `aba vault extension pair`, type the
code, and click **Turn on**. `aba vault extension status` shows what's
registered and paired; `aba vault extension uninstall` removes it all.

A copy installed from a store has a different ID: allow it with
`aba vault extension install --extension-id <id>`.

## Reviewing what it offers

`aba vault inbox` shows each offer: the address, the user name, whether it
was a sign-up or a change, and what saving will do (add a login; replace a
login's password; or, for a rotation in progress whose new password the form
had, mark it **submitted**: the browser saw it typed into the site's change
form, but nothing has seen the site accept it, so it isn't recorded as
changed until you confirm it in `aba vault rotate`). Check the address: an
offer from a look-alike site means you typed a password into a phishing page.

## Tested

| | Linux | Windows | macOS |
|---|---|---|---|
| Chrome (Chrome for Testing 153.0.8010.12) | **End to end**, 17 browser checks + 3 inbox/file checks (`extension/test/e2e/run.sh`) | not yet run (runner `-BrowserE2E`) | not run |
| Edge | not run (same code as Chrome) | not yet run | not run |
| Firefox | not run (no Firefox here); manifest built, untested | not yet run | not run |

The end-to-end test, in a real Chrome with a throwaway profile and vault
against a local test site, checks: the extension loads with the fixed ID; it
reaches ABA over native messaging; a wrong pairing code is refused and the
right one pairs; nothing is offered before it's turned on; a sign-up is
offered on the next page and Save sends it; a sign-in form is ignored; a
form submitted by a page script is ignored; a change form is offered as an
update, *Not now* sends nothing, Save sends it; an unanswered offer is
forgotten after 60 s; nothing readable is on disk; and the offers become
logins only when approved in `aba vault inbox`. Hostile pages: one that
fills the password by script, one with hidden pre-filled password fields
(neither offered), one that swaps the password as the form is sent (what you
typed is offered, never the page's text, checked in the vault), and a click
baited onto the banner's first moment (ignored). The one step automation
can't do is click the browser's permission prompt, so the test copy has the
site permission granted at install. The form classifier has its own unit
tests (`node --test extension/test/classify.test.js`, 21 cases).
