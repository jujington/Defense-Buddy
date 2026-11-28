# Implementation status

The record of what's built, what's partly built and what isn't, kept with
the code. "Done" means implemented, wired into ABA, unit-tested, building
for every platform, and documented. It doesn't mean tested on real Windows:
that column says so separately.

Last updated: 27 November 2026 (late night): final pre-Windows security review and fixes; Windows runner rewritten. **Windows validation still not run.**

## Windows validation gate: PARTLY RUN

**On GitHub's Windows runner (Windows Server 2025, 28 November 2026): passing.**
Every Go test (including the vault, companion, quarantine and decoy tests on
NTFS), the administrator integration tests, the full end-to-end run, and
install/uninstall with ABA-Setup.exe on x64 and Arm64. macOS and Linux CI pass
too. Getting there took fixing 6 bugs the runners found (see
`VAULT-SECURITY.md`, "Found by GitHub's CI").

**Still not run:** `scripts/eval/run-windows.ps1` on **Windows 11** with a
desktop (real clipboard and Win+V history, browser registration, the
extension in Chrome, Edge and Firefox, false-positive scans). A server runner
without a signed-in desktop can't do those. Phase B waits for it.

### Final validation request (27 November 2026, late night): what was and wasn't possible

| Asked for | Done? | Where |
|---|---|---|
| Prepare and review `run-windows.ps1` (syntax, paths, permissions, missing commands, destructive steps, real credentials or clipboard) | **Reviewed by hand and rewritten**; 8 bugs fixed (see `VAULT-SECURITY.md`, after R16). **Not syntax-checked by PowerShell**: a PowerShell build was downloaded here, but running it was blocked by this workspace's safety controls, so the script hasn't been parsed by PowerShell at all. | Linux workspace |
| Vault tests on Windows (fresh profile, open/lock, encryption, tampering, rollback, backup, concurrency, interrupted writes, stale locks, malformed and large imports, wrong passwords) | **Written** (runner `-Part vault`: 18 vault, 7 clipboard, 8 companion checks) and **run on Linux** as Go tests and CLI runs. **Not run on Windows.** | Linux only |
| DPAPI for the freshness record | **Investigated, not adopted**: it can't stop deletion by something running as you, which is the only weakness, and it adds a lockout case. A SYSTEM-service store would help; deferred (new feature). | `VAULT-SECURITY.md` |
| Extension on Windows 11 in Chrome, Edge, Firefox | **Not run.** Host protocol checks are in the runner; a real-browser run is optional there (`-BrowserE2E`, Chrome for Testing). Chrome (for Testing 153) on Linux: 17 browser checks + 3 file/inbox checks pass. Edge and Firefox: never run anywhere. | Linux, Chrome only |
| Hostile-webpage review of the content script | **Done**: one High finding (R1) fixed; 4 hostile-page tests added; the previous build fails 3 of them, this one passes all. | Linux, Chrome |
| Real Windows clipboard tests | **Written** (runner: self-test, paste, clear after 30 s with ABA closed, later copy kept, access denied, failed clear reported, Win+V history). **Not run.** | — |
| Final security review, critical/high fixed | **Done**: 2 High, 1 Medium-High, 6 Medium, 7 Low/test findings; all fixed. No Critical. | `VAULT-SECURITY.md` |

Windows build tested: **none**. Browser versions tested: **Chrome for
Testing 153.0.8010.12 on Linux** only. Tools: Go 1.27.4, Node 22.23.5,
Playwright (preinstalled).

**`scripts/eval/run-windows.ps1` has not been run on Windows. No feature has
passed Windows testing.** Development happens in a Linux workspace with no
Windows machine. The only Windows PC within reach is the project owner's
everyday computer, which is exactly what the gate rules out (it needs a VM
with a snapshot and no personal files). So the Windows columns below say
*pending*, and Phase A isn't Windows-validated.

What *was* done for the gate, outside Windows:

- **Security review, with fixes** (next section).
- **Failure conditions** that don't need Windows, as tests: HIBP and Pwned
  Passwords offline, wrong key, rate limits (including a hostile
  `Retry-After`); abuse.ch wrong key and offline (the key never appears in
  errors); malformed intelligence imports and a damaged database (a scan still
  runs, without fingerprints, and says so); corrupt and half-written
  quarantine entries; duplicate file names; files changed between scan and
  quarantine; links and redirected folders; 8 concurrent intelligence writers.
- **Adversarial input:** 98,000 fuzzed files through the scanner (programs,
  zips, shortcuts, scripts) with no crash or hang; the shortcut reader, command
  parser and precursor rules fuzzed earlier.
- **Race detector** clean on every new or changed package.

To pass the gate, someone runs, in a Windows 11 VM (25H2 or 26H2, snapshot,
Defender on, ABA installed from this tree):
`powershell -ExecutionPolicy Bypass -File scripts\eval\run-windows.ps1`,
then sections 1 to 7 of `docs/TESTING-WINDOWS.md`, as a standard user and as
administrator, then a restart, sleep and resume, network loss, and stopping
the service. The JSON it writes and the notes go into this file.

## Security review (27 November 2026): found and fixed

| # | Issue | Severity | Fix | Test |
|---|---|---|---|---|
| 1 | **Quarantine could be turned into "delete any file as administrator."** Malware controls its own folder: between the scan and the quarantine it could swap the folder for a junction to `C:\Windows\System32`; ABA would read and delete the system file of the same name. | Critical (privilege escalation) | The file is opened once, sharing denied, without following links; its real location (`GetFinalPathNameByHandle`) must equal the path; it's fingerprinted through the handle and must match the scan; it's deleted through the same handle (`FileDispositionInfo`). Linux/macOS: no-follow open, same-file check before unlink. | link at the file, link in the folder path, file swapped after the scan: all refused, nothing deleted. *The Windows handle path is compiled and vetted, not run.* |
| 2 | **Restore could write through a junction** into a protected folder. | High | The created file's real location is checked before anything is written; if it's elsewhere, it's discarded through its handle and the quarantined copy kept. | restore into a redirected folder: refused, nothing written, copy kept |
| 3 | **Email addresses in the service log.** A failed HIBP request's error repeats the URL, which holds the address. | Medium (personal data) | Transport errors are reduced to what went wrong, without the URL (Pwned Passwords too). | error text checked for the address |
| 4 | **A hostile `Retry-After` could stall the daily check forever.** | Medium | Waits are capped at 2 minutes; longer fails the check, which says so. | `Retry-After: 99999999` fails at once |
| 5 | **The backup guard could freeze an unrelated program.** Windows reuses process IDs: if what ran the command had exited, its ID could belong to something else. | High (unsafe blocking) | The parent is targeted only if it started before the command; otherwise the alert is about the command itself (Windows' own program, which ABA never freezes). | start-time rule unit-tested; *the live path needs Windows* |
| 6 | **Unbounded goroutines in the backup guard.** A flood of new processes (thousands of `cmd.exe` in a build) meant one goroutine each. | Medium (DoS) | 4 workers and a 1024-job queue; anything dropped is counted and turns its health line to *not working*, rather than being silently missed. | compiled and vetted |
| 7 | **A crafted file could crash a whole scan** (Go's PE parser has had DoS bugs). | Medium | Each file is scanned under a recover; it's reported as *skipped (malformed)*. Structure isn't parsed above 256 MB, zips are listed up to 20,000 entries, scripts judged up to 5,000 lines. | 98k fuzzed files |
| 8 | **Concurrent intelligence updates could corrupt the database** (service update plus manual import, same temporary file; family names written after the fingerprints). | Medium | An exclusive lock around each update (a stale lock is taken over after 10 minutes); family names written first (they only grow). | 8 concurrent writers, race detector |
| 9 | **Quarantine held up to 2 GB in memory** (1 GB file, plain and encrypted). | Low | Limit lowered to 256 MB (about 512 MB peak); larger files are refused with a message. | — |
| 10 | **No cap on watched addresses** (each is a daily paid search). | Low | 50 at most. | unit |

Reviewed and found sound: no password or key is logged or printed (the audit
JSON and screen output are tested for it); keys are only in the encrypted,
admin-only secrets file; the phone alert names breaches, never addresses;
`aba password` runs without admin rights and writes nothing; quarantine and
intelligence live in ABA's admin-only data folder; the abuse.ch key is
redacted from every error.

Known limits, not fixed: Go strings can't be wiped, so a password passes
through memory that isn't overwritten until reused (byte slices are wiped
where ABA controls them); `--shred` overwrites the file's current blocks
only (SSDs, OneDrive, backups and the Recycle Bin may keep copies, and the
command says so); on Linux and macOS a folder can still be swapped between
quarantine's check and its delete (Windows deletes by handle).

## Phase A

| Feature | State | Where | Tests here | Windows VM |
|---|---|---|---|---|
| Honest component status | **Done** | `internal/protection`, `aba protection`, Defender health line (`service/defender*.go`), dashboard and `aba doctor` | unit | pending |
| Password check (Pwned Passwords, k-anonymity, padding) | **Done** | `internal/creds`, `aba password check` | unit, prefix-only assertion, live (ABA_LIVE=1) passed | n/a (no OS dependency) |
| Password audit of a browser/manager CSV export | **Done** | `aba password audit` (`--offline`, `--shred`, `--json`) | unit (Chrome and Firefox formats, no password in output), end-to-end with the binary | n/a |
| Weak and reused password detection | **Done** | `creds.Assess`, audit reuse groups | unit | n/a |
| Email breach watch (HIBP, several addresses, history, new-breach alerts) | **Done** | `aba breaches [add, remove, check, key, pause, resume]`, service `breachLoop`, phone alert without the address, encrypted storage | unit, merge race, live against HIBP's test accounts passed | pending (daily loop, phone alert) |
| Credentials section in the dashboard | **Done** | `ui.CredsLine`, counts only in the public status | unit | pending (look) |
| Ransomware precursor detection (backup guard) | **Done, off by default** | `internal/precursor`, engine `OpBackups`, service `backups_windows.go`, `aba backups on/off` | 18 attack and 18 benign commands, fuzzed; engine test (Windows, compiles) | **pending: must pass before it's on by default** |
| On-demand scan (fingerprints, PE, scripts, shortcuts, zips, names, origin, signature) | **Done** | `internal/scan`, `aba scan` | unit, real PE, ABA's own exe (0 findings), end-to-end with the binary | pending (scale false-positive run) |
| Local threat intelligence | **Done** | `internal/intel`, `aba intel [update, import, key]`, service `intelLoop` (12 h) | unit, key-leak checks | pending (live with a real abuse.ch key) |
| Quarantine and restore | **Done** | `internal/quarantine`, `aba quarantine [list, restore, delete, verify, log]`, `aba scan --quarantine` | unit (encryption, tamper, no overwrite, known-bad needs --force, path traversal), end-to-end | pending (file in use, ACLs) |
| Evaluation framework | **Done (corpus part); VM part written, not run** | `internal/eval`, `go run ./scripts/eval`, `docs/eval/results.md`, `scripts/eval/run-windows.ps1` | the corpus is a regression test | **the VM runner has never been run** |

## Password vault and guided rotation (27 November 2026)

| Part | State | Tests here | Windows VM |
|---|---|---|---|
| Vault: Argon2id + AES-256-GCM, header bound as AAD, atomic save with backup, master change | **Done** | unit: secrecy on disk, wrong password, tampered header, absurd KDF settings refused, backup copy | pending |
| Import (Chrome/Edge/Brave/Opera, Firefox, Bitwarden, 1Password CSV), `--shred` | **Done** | unit (3 formats, duplicates, passkeys), end-to-end | pending |
| Health (Pwned Passwords k-anonymity, reuse, weak, breached-since from `aba breaches`) and priority (email, password managers, money, admin, social, other) | **Done** | unit with a fake range server; end-to-end against the live service | n/a (no OS dependency); the breach match needs admin |
| Rotation transactions (saved before use; confirm, fail, later, discard; resume reuses the same new password; batches of ≤10; idle lock) | **Done** | unit: interruption after generation, resume, fail then retry then confirm; scripted session incl. idle lock; no password in output unless asked | pending |
| Change pages: W3C `/.well-known/change-password`, Google/Microsoft/Apple official pages, home page fallback | **Done** | unit | pending (browser opening) |
| Clipboard: copy kept out of history and cloud sync, cleared after 30 s by a detached helper if unchanged | **Done (Windows)**; other OSes say "not supported" | compiled and vetted | **pending** |
| Automatic changes on websites | **Not built, by design** | — | — |

Why no automatic changes: there's no standard password-change API; site
automation breaks with every redesign and trips CAPTCHAs and sign-in
challenges, which ABA won't bypass. Dashlane, which built the best-known one,
removed it in 2022 as unsupportable. A provider interface for an official API
can be added if one ever appears.

The end-to-end run also found and fixed a bug: password prompts each made
their own reader of standard input, so with piped input the second prompt
got nothing. All prompts now share one reader (this also fixed `aba breaches
key` and `aba intel key` when piped).

## Vault hardening, accounts and browser companion (27 November 2026, night)

Audit and design: `docs/VAULT-SECURITY.md`: 5 weaknesses in the existing
vault and clipboard code, fixed; plus 3 bugs this round's new code
introduced, caught by the tests and end-to-end runs before release.

| Part | State | Tests here | Windows VM |
|---|---|---|---|
| Rollback detection (authenticated generation + HMAC'd freshness record), `restore-backup`, `accept-older` | **Done** | unit: older copy refused after several saves, accepted on purpose then newest, tampered backup refused, restore keeps the replaced vault; CLI end to end | **pending** (runner §6) |
| Concurrent windows (save lock, generation check), crashed saves (stale lock, half-written file) | **Done** | unit incl. 8 parallel writers under the race detector | pending |
| KDF minimums, import limits, corrupt/truncated/garbage vaults | **Done** | unit | n/a |
| Accounts: email, sign-in page, source, updated/synced times, priority, per-login monitoring, schedules, password rules; `list`, `edit`, `duplicates`, `history <id>`, `settings` | **Done** | unit + CLI end to end | pending |
| Rotation states generated → submitted → confirmed by you; never "verified" | **Done** | unit (history wording checked) | pending |
| Clipboard: marks first, number after closing, failed marks reported, re-check before clearing, helper failures reported, `clipboard-test` | **Done (Windows code)** | compiled and vetted for Windows; **not run** (no Windows here) | **pending** (runner §6, incl. reading Win+V history) |
| Native-messaging host: framing, caller check, pairing codes (5 min, 5 tries), HMAC + timestamp + replay protection, sealed inbox | **Done** | unit (refusals for every forged/stale/replayed/oversized case; inbox unreadable without the vault) | pending (runner §6 registers, talks to the host, removes) |
| Host registration: HKCU registry (Windows), profile folders (Linux, macOS) | **Done** | Linux: real Chrome found and launched it | **pending** |
| Extension (MV3): off by default, optional site permission, submit-time only, user-activation required, closed-shadow banner, 60 s hold, never-list | **Done** | 21 classifier cases (Node); **end to end in Chrome for Testing 153 on Linux: 13/13** plus inbox approval | pending (Chrome, Edge, Firefox on Windows) |
| Firefox build | **Built, untested** | none: no Firefox in this workspace | pending |
| Second review fixes (R1-R16) | **Done** | unit tests for each; R1 and R12 shown in Chrome against the previous build (which fails) | pending; R7 and R13 are Windows-only and **unrun** |
| Edge | **Untested** (same build as Chrome) | none | pending |

`scripts/eval/run-windows.ps1` was extended for this round (section 6) and,
like the rest of it, **has not been run**; there's no PowerShell here, so it
hasn't even been syntax-checked.

## From round 1 (also in this tree)

Persistence in the autopsy, "How it started", `aba startup`, three opt-in
decoys, https-only alerts, email header fix: done; Windows VM checklist in
`docs/TESTING-WINDOWS.md`.

## Partially done

- **Kill → quarantine.** `aba scan --quarantine` quarantines known malware;
  `aba kill` doesn't offer to quarantine the program yet.
- **Script analysis** covers PowerShell, cmd, VBScript and JScript by
  patterns; Office macros and PDFs aren't analysed.
- **Archives:** zip entries are listed, not extracted or scanned; 7z/rar
  aren't opened.

## Outstanding (Phase B, in this order)

1. Live persistence watch (registry and task-folder notifications, using
   `internal/autostart`).
2. ETW process history (ancestry that survives a parent exiting), command-line
   indicators on every new script host (alert-only first).
3. Downloads folder watch: new files scanned automatically.
4. Network intelligence: URLhaus/ThreatFox hosts against the network record;
   beaconing.
5. Extended memory analysis (RWX regions, threads outside modules: report
   only).
6. Incident workflow: contain → evidence → remove persistence → quarantine →
   recover, in one guided command.
7. AI-assisted report (opt-in; local model first; evidence-cited).

## Tests

- `go test ./...`: all packages pass on Linux (the Windows-only tests compile
  for windows/amd64 and windows/arm64 but haven't been run on Windows).
- `go vet`: clean for windows, linux and darwin.
- Builds: windows/amd64, windows/arm64, linux/amd64, darwin/arm64.
- Fuzzing: shortcut reader, command parser, precursor rules (15 to 25 s each,
  no crash).
- Live: Pwned Passwords and HIBP test accounts (opt-in, `ABA_LIVE=1`).
- Evaluation: commands 26/26 malicious flagged, 0/37 benign flagged; files
  9/9 and 0/8 (`docs/eval/results.md`: on ABA's own corpus, not the wild).
- Failed tests: none at present. The evaluation found one real gap (a `.bat`
  deleting shadow copies wasn't flagged by the scanner), which was fixed.
- Race detector: clean on intel, quarantine, creds, service, autostart,
  precursor, scan, protection, eval, autopsy, cli, config, ui, vault,
  companion.
- Browser companion: `node --test extension/test/classify.test.js` (21 cases);
  `sh extension/test/e2e/run.sh` in Chrome for Testing on Linux (13 checks
  plus inbox approval and a no-plaintext-on-disk check).
- Windows: the code compiles for x64 and ARM64 and every Windows test binary
  builds; **none has run on Windows**.

## External blockers

| Blocker | What it blocks | What ABA does instead |
|---|---|---|
| WESP enrolment / MVI membership | user-mode real-time file blocking, protected service, Windows Security Center registration | coexists with Defender; reports Defender's real state |
| EV certificate and attestation signing (driver route) | kernel minifilter alternative | not pursued: WESP is the better path |
| Independent lab certification | MVI eligibility, any "replaces Defender" claim | the evaluation harness; no comparative claims |
| abuse.ch Auth-Key (free, per user) | intelligence updates | `aba intel import` works without one |
| HIBP subscription key (paid, per user) | email breach search | the password check is free and keyless |
| A Windows test machine | running Windows tests and the VM runner | everything Windows-only is compiled and vetted, and listed above as pending |
