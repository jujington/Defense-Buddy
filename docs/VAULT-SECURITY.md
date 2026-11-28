# Password vault: security design and audit

Two reviews of `internal/vault`, `internal/companion`, the vault commands and
the browser extension, both on 27 November 2026: what was checked, what was
wrong, what changed, and what the design can't protect against.

**What has run on Windows:** every Go test, ABA's administrator integration
tests and its end-to-end run, on GitHub's Windows runner (Windows Server
2025, image windows-2025-vs2026 20261111.635), all passing from 28 November
2026 (pull request #5); plus install and uninstall with ABA-Setup.exe on x64
and Arm64. That covers the vault's encryption,
tampering, rollback, backups, imports, locks and concurrent saves, and the
companion's pairing, signatures and replay protection, on NTFS. **Not yet run
on Windows:** `scripts/eval/run-windows.ps1` (the installed `aba.exe`, the real
clipboard and clipboard history, browser registration, real browsers), which
needs a Windows 11 machine with a desktop.

## Found by GitHub's CI (28 November 2026)

The first CI run on Windows, macOS and Linux found three bugs none of the
Linux runs here could:

| Bug | Where | Fix |
|---|---|---|
| The vault's stale-lock takeover (R11's first fix) let two processes hold the lock at once | Linux runner | OS file locking (see R11) |
| Quarantine refused **every** file: macOS's temp folder is behind the system link `/var` → `/private/var`, and Windows' behind a short name (`RUNNER~1`); the anti-junction check (Phase A) took both for an attack | macOS and Windows runners | Windows: short names expanded before comparing (junctions still refused). macOS/Linux: only root's own links directly under `/`, in a `/` nobody else can write, are followed; any other link is still refused. `TestSystemLinksFollowedPlantedOnesRefused` |
| The Pidgin decoy (round 1) put generated passwords into XML unescaped: about 1 file in 9 had a bare `&` and wasn't valid XML, which a stealer could notice | Windows runner (random) | Escaped. `TestPidginAccountsAlwaysValidXML` (500 files) |

Also fixed: the miner trap's DNS test failed now and then (2 runs in 4 here)
when the TCP side of a randomly chosen port was taken; it now picks again.

The second CI run found two more, once the first ones stopped hiding them:

| Bug | Where | Fix |
|---|---|---|
| A restore refused because of a junction still left an **empty file** wherever the junction pointed: the file was created without the right to delete it through its handle, so the clean-up silently failed | Windows runner | Created with that right (`createNew`). `TestRestoreRefusesARedirectedFolder` now passes on Windows |
| Phone alerts over plain http were refused to anything but this computer (round 1's rule), which broke the end-to-end test's phone at 10.203.0.2 and anyone's self-hosted ntfy on their home network | Linux end-to-end | Plain http is allowed to this computer and private network addresses (10/8, 172.16/12, 192.168/16, fc00::/7, link-local), still refused across the internet |

And the installer jobs built `v0.0.0`, because this repository has no version
tags yet: a tag-less checkout is now tagged locally in those jobs (nothing is
pushed).

## Design

| Part | How |
|---|---|
| Key | Argon2id from the master password: 64 MiB, 3 passes, 4 lanes, 16-byte random salt. A vault asking for less than 19 MiB or 2 passes (OWASP's floor), more than 4 GiB or 64 passes, or a short salt is refused. |
| Encryption | AES-256-GCM, a fresh 12-byte nonce per save. The header (format, generation, KDF settings, the plaintext summary, the inbox public key) is the additional authenticated data: changing any of it makes the vault fail to open. |
| Saves | Locked with the operating system's own file lock on `vault.aba.lock` (flock on Linux and macOS, LockFileEx on Windows): never two holders, and released automatically if a process dies, so there's no stale lock to judge. Written to `vault.aba.new`, fsynced, then the old file is kept as `vault.aba.bak` and the new one renamed into place. |
| Two windows at once | Each save checks that the file on disk is still the generation it opened; if not it refuses (`ErrConflict`) and saves nothing, so one window can't silently erase what another saved, such as a new password a site may already have. |
| Rollback | Every save increments a generation inside the authenticated header, and records the highest one seen in a separate file (`%LOCALAPPDATA%\A Better Antivirus\vault-<id>.fresh`) under an HMAC keyed from the vault key. Opening a vault older than that is refused. |
| Backup | `vault.aba.bak` is the previous vault file: same encryption, same integrity. It is never loaded by itself. `aba vault restore-backup` opens it with the master password (so a tampered one fails), shows what's in both, asks, keeps the current vault as `vault.aba.replaced-<time>`, and saves the backup's contents as a new generation. `aba vault accept-older` does the same for an older vault you put back yourself. |
| Plaintext summary | Logins, at risk, unfinished, next rotation due, last saved: what the dashboard shows without the master password. No site names, user names or passwords. Authenticated, so it can't be edited to hide a warning without the vault failing to open. |
| Import | At most 64 MB and 50,000 logins; fields over 2,048 (address) / 512 (names) / 1,024 (password) characters, or with line breaks or NUL in names and addresses, are skipped and counted. |
| Browser offers | Sealed to the vault's inbox key (X25519, HKDF-SHA256, AES-256-GCM, a new key pair per offer). The companion never has the master password and can't read the vault or the inbox. An offer becomes a login only when approved in `aba vault inbox`. |

## First review: findings, and what changed

| # | Finding | Severity | Fix | Test |
|---|---|---|---|---|
| 1 | An older vault file (the `.bak`, a synced folder's old copy) put back was opened without warning: logins and unfinished rotations silently gone. | High | Generation + separate HMAC'd freshness record; explicit `restore-backup` / `accept-older`. | `TestRollbackIsDetected`, `TestBackupRestore`; Windows runner §6 |
| 2 | Two ABA windows saving the same vault: the second overwrote the first (could lose a new password the site already had). | High | Save lock and generation check (`ErrConflict`). | `TestConcurrentWindowsDontLoseAPendingPassword`, `TestParallelSavesAreSerialised` (8 writers, race detector) |
| 3 | KDF settings were capped from above only. Editing them breaks the authenticated header, so this isn't exploitable without the master password; but a vault built with weak settings (by an older or modified ABA) would open and keep them. | Low (defence in depth) | Minimums enforced on open. | `TestWeakKDFRefused` |
| 4 | Import read files of any size and any field length. | Low | Size, count and field limits. | `TestMalformedImports` |
| 5 | Clipboard: the change number was read before the clipboard was closed; the exclusion marks were set after the text (a monitor could see the text first); a mark that failed was ignored; the clear helper's result was never reported; and "cleared in 30 s" was promised even when it wouldn't be (you'd copied something else). | Medium | Marks first, number read after closing, failed marks reported, re-check with the clipboard held before clearing, the helper's failure shown on the next `aba vault`, honest wording. `aba vault clipboard-test`. | Windows only: runner §6 (not yet run) |
| 6 | (Introduced by fix 2, caught before release.) The first save of a new vault in a profile with no ABA folder yet waited 10 s and failed ("another window is saving"): the lock file's folder didn't exist. Found by the end-to-end run. | Medium (blocks `init`) | Folder made first; any error other than "exists" fails at once. | `TestCreateInNewFolder` |
| 7 | (Introduced by fix 1, caught before release.) An older vault accepted on purpose was saved one generation above itself, below the freshness record, so the next open refused it again. Found by the end-to-end run. | Medium | Saves go above the highest generation seen. | `TestRollbackIsDetected` (several saves after the copy) |
| 8 | (Introduced this round, caught before release.) Sites with IP addresses were grouped by their last two numbers (127.0.0.1 as "0.1"). | Low | IP addresses kept whole (Go and extension). | `TestRegistrable` |

Checked and found sound: nonce generation (crypto/rand, never reused with
one key because every save is a new nonce and the key changes with the salt
on a master change); wrong password vs. damaged file (both fail closed,
nothing written); a half-written `vault.aba.new` after a crash (never read;
the next save replaces it, `TestInterruptedSave`); `Begin` saving a new
password before it's shown; the master password never written anywhere.

## Second review (final pre-Windows review): findings, and what changed

Scope: plaintext exposure, cryptography, authentication, replay, path
traversal, file permissions, races, privilege, hostile websites, untrusted
extension messages, and the Windows runner itself. "Verified" says how each
fix was shown to work; nothing in this table was verified on Windows.

| # | Finding | Severity | Fix | Verified |
|---|---|---|---|---|
| R1 | The content script used any password field with a value in it: one a page filled in by script, or a hidden pre-filled one. A hostile page could get **its own chosen text** offered as your new password; approved in the inbox as a "change", it would replace your stored password. | **High** | A password field counts only if you typed or pasted into it (a trusted input event), it's visible, and its value is unchanged since (a hash is kept while you type, never the text). | In Chrome: the **previous build failed** the "filled by script" and "hidden, pre-filled" tests; this one passes them. |
| R2 | Approving a "change" offer (or `edit --password`, or a confirmed rotation) replaced the stored password and **threw the old one away**: one wrong approval lost the real password. | **High** | Every replaced password is kept (last 5) with when and why; `aba vault show` lists them. | `TestPreviousPasswordsKept` |
| R3 | Offers matched a login anywhere under the same registrable name: a change form on `sites.google.com/view/...` or `someone.github.io` (other people's pages) could target **your Google or GitHub login**. | Medium-High | Replacement needs the same host (`www.` ignored). Across subdomains only for a rotation in progress, and only with the exact password ABA generated for it. | `TestOffersOnlyReplaceTheSameHost` |
| R4 | Replay after approval: a signed offer was refused only while its inbox file existed. Once approved (file deleted), the same message replayed within its 2-minute window was accepted again. | Medium | Accepted offer ids are remembered for 10 minutes. | `TestReplayAfterApproval`; Windows runner checks it too |
| R5 | The companion's settings (pairing tries, keys) were updated under an in-process lock only. Browsers start a separate host per message, so parallel wrong pairing codes could overwrite each other's try count: **more than 5 guesses**. | Medium | Lock shared across processes (the vault's lock file). | `TestParallelPairingTriesAllCount` (12 parallel hosts) |
| R6 | The vault deleted inbox files it couldn't open, including one the host was still writing at that moment. | Medium | Offers are written under a temporary name and linked into place complete (never overwriting); an unreadable offer is deleted only after a minute. | `TestPartialOfferNotDeleted` |
| R7 | **Windows**: renaming the new vault over the old one fails while another process has the file open without delete sharing (another ABA window reading it, Defender scanning it). The save would fail. | Medium | Retried for up to 2 s (vault, freshness record, companion settings). | Linux: unchanged behaviour. **Windows: not run** (runner's 6-instance test exercises it) |
| R8 | Large imports were quadratic: each login was compared with every other, re-parsing addresses (~1.25 billion parses for 50,000). A 50,001-row test didn't finish in 5 minutes. | Medium (denial of service) | An index. | 50,000 logins imported, saved and reopened in 0.66 s (`TestLargestImport`) |
| R9 | `restore-backup` refused when the current vault didn't open: exactly when a backup is needed. | Medium (recovery) | Allowed after a second confirmation; the unreadable file is kept byte for byte. (A damaged vault and one under a different master password look the same, hence the confirmation.) | `TestRestoreOverDamagedVault`; CLI end to end |
| R10 | Import errors said "what was read is kept"; in fact nothing was saved. | Low | Says "nothing was imported". | `TestOversizedImportImportsNothing` |
| R11 | Two processes finding the same crashed lock could both delete it and both go on to save. | **Medium** (could lose a save) | First fix (rename the lock aside) was **still racy: GitHub's Linux runner caught two holders at once**. Replaced by the operating system's own file locking, which has no stale locks at all. | `TestLockIsExclusive`, `TestHeldLockRefusesAfterWaiting`; GitHub CI on Linux, macOS, Windows |
| R12 | A page could time a click on the spot where the banner is about to appear. | Low | Banner ignores clicks in its first 600 ms. | In Chrome: previous build failed this test; this one passes |
| R13 | **Windows**: the clipboard was opened with no owner window. Microsoft documents that EmptyClipboard then leaves it ownerless, after which SetClipboardData may fail. | Low (worked in practice elsewhere) | A hidden message-only window owns it, on a locked OS thread. | Compiles and vets for Windows x64/ARM64. **Not run.** |
| R14 | Imported logins were labelled "from manual". | Low | "from import". | CLI |
| R15 | Offer ids were checked only after being recorded. | Low | Checked first (32 hex characters). | unit |
| R16 | Test gap: the "flipped" tamper tests inserted a character, which the file parser rejects before decryption: GCM's own check was never exercised. | Test quality | Same-length changes to the ciphertext, nonce and every authenticated header field. | `TestAuthenticatedTampering` |

The Windows runner itself had bugs that would have made the validation
meaningless or unsafe, now fixed: in Windows PowerShell 5.1, a native
program's stderr under `$ErrorActionPreference = 'Stop'` ends the script, so
**every test expecting ABA to refuse something would have crashed it**; the
backup-guard test deleted shadow copies "on Z:", assuming no Z: exists (now it
picks a letter that's checked to exist nowhere); the companion test removed
the VM user's real ABA browser registrations; the backup guard was left on;
clipboard history that Windows won't let a script read counted as a failure;
the results file was lost if `docs\eval` didn't exist; and the restore test
answered one of two prompts.

**Checked and found sound:** AES-256-GCM with random 96-bit nonces under a
per-vault key; Argon2id parameters and their limits; X25519 via Go's
`crypto/ecdh` (which rejects low-order points), HKDF-SHA256, a new key pair
per offer; HMAC-SHA256 compared in constant time; pairing codes (~59 bits,
5 tries, 5 minutes, stored only as a hash); offer ids hex-only and file names
fixed (no path traversal: tested with `..\..\..\x`); inbox entries must be
regular files (no following links); messages capped at 64 KiB; the
background script tells extension pages from content scripts by the
sender's origin and uses the address the browser reports, never one a page
supplies; the host refuses unlisted extensions even if a manifest were
edited to allow them; no secret in any error message, log line or file name.

**Privilege:** everything is per-user. The vault, inbox, freshness record and
companion settings are in your profile; browser registration is in HKCU; the
host runs as you, started by your browser; nothing needs or requests
administrator rights, and nothing an administrator-only part of ABA does
reads them. On Windows the files' permissions come from the profile folders
(you, SYSTEM, Administrators); the Unix-style 0600 modes in the code have no
effect there.

## Threat model

| Who | What they can do to the vault | Defence |
|---|---|---|
| Malware running as you **while the vault is unlocked** | Read ABA's memory, the clipboard and the screen | None inside ABA (no user-mode program can stop it). ABA's detection side is the defence. Keep sessions short; rotations lock after 5 minutes idle. |
| Malware running as you, vault locked | Copy the vault file and guess the master password offline | Argon2id at 64 MiB × 3 makes each guess expensive; a long passphrase makes guessing hopeless. |
| | Put an older vault back **and** delete the freshness record | Not prevented (see below). Putting it back alone is detected. |
| | Read the pairing key and send offers | They wait for your approval, which shows the address and what saving will do; replacements keep the old password. |
| Another user on the PC (not an administrator) | Nothing: profile folders aren't readable by other users | Windows profile permissions |
| An administrator, or someone with the disk or a backup of it | Read the encrypted files | Encryption; the master password isn't stored anywhere |
| A hostile website | Fill or hide form fields, script a submit, swap values, bait clicks, pretend to be another site | R1, R12, submit-time only, user-activation check, the browser's own address used; phishing look-alikes are shown with their real address in the inbox |
| Another browser extension | Talk to the host | The browser only lets listed extension IDs start it; the host checks again; pairing and signatures besides |
| The network | Nothing listens; nothing is sent except the 5-character hash prefixes the Pwned Passwords check uses | — |

## Can DPAPI strengthen the freshness record?

The question: would protecting `vault-<id>.fresh` with Windows DPAPI
(`CryptProtectData`, user scope) or a similar Windows mechanism make
rollback detection stronger, without hurting portability or recovery?

**What DPAPI gives:** confidentiality and integrity against *other* users and
offline readers, by a key derived from your logon credentials.

**What the record needs:** it holds only a counter, which isn't secret, and
it's already authenticated with an HMAC keyed from the vault key, so it can't
be forged without the master password. Its one weakness is **deletion** by
something running as you. DPAPI does nothing about that: any process running
as you can call `CryptUnprotectData` and `CryptProtectData`, and can delete
the file anyway.

**What DPAPI would cost:** a user-scope blob becomes unreadable after an
administrator resets your Windows password (not a change you make yourself),
when the profile moves to another PC, or when it's restored from a backup
elsewhere. The record would then have to be ignored, to avoid locking you
out of your own vault, which is exactly the "deleted" case. So it adds a
failure mode and no protection.

The other per-user stores (Credential Manager, the HKCU registry) can likewise
be read and deleted by anything running as you.

**Decision: not adopted.** What *would* help is storage your own account
can't write:

1. **ABA's service** (it runs as SYSTEM) keeping the highest generation in a
   folder only SYSTEM and administrators can write, reached over a local pipe
   that checks the caller is you. This defeats non-administrator malware
   deleting the record. Costs: a new local interface to secure, a vault that
   depends on the service being installed (it would have to fall back to
   today's behaviour without it), and an administrator can still delete it.
2. A **TPM monotonic counter**: needs administrator rights to set up, a TPM,
   and doesn't move with the vault. Too heavy for the gain.

Option 1 is the right one if this gap matters. It's a new feature and was
left out of this round as instructed; recorded for after the Windows gate.

## What it can't protect against

- **Malware running as you, while the vault is open.** It can read ABA's
  memory, the clipboard and the screen. Nothing in a user-mode program
  prevents that; ABA's other half (catching infostealers) is the defence.
- **Plaintext lifetime.** The key and the master-password bytes are wiped
  when the vault locks. Passwords themselves are Go strings, which can't be
  wiped and stay in memory until the garbage collector reuses it. Commands
  are short-lived processes, so this is seconds to minutes; a rotation
  session holds the vault open until it ends or idles out (5 minutes).
- **Someone with your account deleting the freshness record too.** Then
  nothing is known to be newer, and an older vault opens. Stopping that needs
  storage your own account can't write, which a per-user vault doesn't have.
  The record defends against the common cases: a restored backup, a sync
  folder bringing an old file back, a careless copy.
- **Forged offers from malware with your rights.** It can read the pairing
  key and send offers. They still need your approval in `aba vault inbox`,
  which shows the address and what saving will do, and a replaced password is
  kept.
- **A page you type a password into.** If you type a password into a
  phishing page's sign-up form and click Save, the offer is genuine: the inbox
  shows the page's real address, which is the only defence.
- **Autofill.** A field filled by another password manager extension (which
  sets values by script) isn't counted, so those sign-ups won't be offered;
  the browser's own autofill may or may not count (untested). That's the price
  of R1.
- **Third-party clipboard managers** that ignore Windows' exclusion marks.
- **The backup after a master-password change** still opens only with the
  old master password.
- **Verification.** No site offers a way to check, independently, that it
  took a new password. ABA records "generated", "submitted" (you, or the
  extension seeing the change form submitted) and "confirmed by you"; it
  never records "verified".
