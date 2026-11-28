#!/bin/sh
# End-to-end test of the browser companion in a real Chrome (Linux), with a
# throwaway home folder, vault and browser profile, against a local test
# site. Needs: Go, Node, Playwright, google-chrome (Chrome for Testing or
# Chromium: branded Chrome no longer loads unpacked extensions from the
# command line), xvfb-run. Run from the repository root:
#
#     sh extension/test/e2e/run.sh
#
# The one thing it can't do is click the browser's own permission prompt,
# so the test copy of the extension has its site permission granted up
# front (host_permissions); the real one asks (optional_host_permissions).
set -eu
ROOT=$(pwd)
T=$(mktemp -d)
trap 'kill $SITE 2>/dev/null; rm -rf "$T"' EXIT
export HOME="$T/home" XDG_CONFIG_HOME="$T/home/.config" XDG_CACHE_HOME="$T/home/.cache"
NODE=${NODE:-node}
go build -o "$T/aba" ./cmd/aba
go run ./scripts/extension >/dev/null
cp -r extension/dist/chromium "$T/ext"
"$NODE" -e "const f='$T/ext/manifest.json',m=require(f);m.host_permissions=m.optional_host_permissions;require('fs').writeFileSync(f,JSON.stringify(m))"
printf 'correct horse battery staple 9\ncorrect horse battery staple 9\n' | "$T/aba" vault init >/dev/null
"$T/aba" vault extension install >/dev/null
M="$XDG_CONFIG_HOME/google-chrome/NativeMessagingHosts/com.abetterantivirus.companion.json"
mkdir -p "$T/profile/NativeMessagingHosts" "$XDG_CONFIG_HOME/google-chrome-for-testing/NativeMessagingHosts"
cp "$M" "$T/profile/NativeMessagingHosts/"; cp "$M" "$XDG_CONFIG_HOME/google-chrome-for-testing/NativeMessagingHosts/"
"$NODE" extension/test/e2e/site.js & SITE=$!
sleep 1
EXT_ID=$(sed -n 's/.*ChromiumID *= "\([a-p]*\)".*/\1/p' internal/companion/companion.go)
EXT_ID=$EXT_ID EXT="$T/ext" PROFILE="$T/profile" ABA="$T/aba" xvfb-run -a "$NODE" extension/test/e2e/e2e.js
# What the browser sent must be in the inbox, encrypted, and become logins
# only when approved.
D="$XDG_CONFIG_HOME/A Better Antivirus"
if grep -rl "Signup-pass\|me@example.com" "$D/inbox" "$D/vault.aba"; then echo "FAIL plaintext on disk"; exit 1; fi
printf 'correct horse battery staple 9\ns\ns\ns\ns\ns\n' | "$T/aba" vault inbox
printf 'correct horse battery staple 9\n' | "$T/aba" vault list | tee "$T/list"
grep -q "from extension: chrome" "$T/list" && echo "PASS approved offers became logins"
# Nothing a hostile page chose may have reached the vault; what you typed did.
for id in $(printf 'correct horse battery staple 9\n' | "$T/aba" vault list | sed -n 's/^  \([0-9a-f]\{10\}\) .*/\1/p'); do
  printf 'correct horse battery staple 9\n' | "$T/aba" vault show "$id"
done > "$T/shown"
if grep -q "page-chosen" "$T/shown"; then echo "FAIL a password chosen by the page reached the vault"; exit 1; fi
grep -q "Typed-by-me-5521" "$T/shown" && echo "PASS the swap page's offer held what you typed, not the page's text"
