# ABA next generation: feasibility audit and plan

This answers the "next-generation / antivirus replacement" brief section by
section. For each area it gives the security value, what it needs, what
blocks it, and where it falls in the plan. It's written to be honest about
gaps: nothing here is claimed as done until it's built **and** measured.

## The short version

ABA can grow a lot in user mode: process telemetry (it already runs an ETW
session), ransomware precursors, persistence watching, on-demand and
download scanning, quarantine, credential-exposure checks, honest status, an
evaluation harness and an evidence-grounded report assistant. All of that is
buildable and testable by this project.

Three goals are **gated by Microsoft or by resources only a security vendor
has**, not by engineering effort:

1. **Becoming Windows' registered antivirus** (Windows Security Center, the
   switch that turns Defender off). Registration needs membership of the
   Microsoft Virus Initiative (MVI), which requires an active organisation,
   independent test certification (for example AV-TEST or SKD Labs scores of at
   least 98.5% on on-demand and on-access tests) and Microsoft's Trusted Signing.
   Products that don't qualify aren't allowed to register, and Defender keeps
   running. Sources: Microsoft's MVI criteria and KB5011295.
2. **Kernel components** (a file-system minifilter for true on-access
   blocking; an ELAM driver to run the service as a protected process).
   Minifilters need an EV certificate, Microsoft attestation signing and an
   altitude assigned by Microsoft. ELAM signing requires MVI membership. A bug
   at this level crashes the PC (a blue screen), so it can't be developed
   without dedicated Windows driver test rigs.
3. **Signature coverage comparable to Bitdefender, ESET or Kaspersky.** Their
   detection rests on millions of samples, malware labs and global telemetry.
   Public intelligence (MalwareBazaar, URLhaus, ThreatFox, community YARA)
   helps, but it isn't the same coverage, and claiming parity would be false.

**Recommendation:** keep ABA alongside Defender (which already provides
signature-based real-time protection, and stays on precisely because ABA
can't register) and make ABA the best tool against what Defender is weakest
at: brand-new infostealers, ClickFix-style "paste this" attacks, persistence,
ransomware precursors, and telling the person exactly what happened. Never
offer to switch Defender off: an unregistered product that does that leaves
the PC *less* protected. "Replace Defender" stays a long-term goal that
needs an organisation, certification and driver signing.

## Re-assessed November 2026: the Windows endpoint security platform

Since this plan was first written, Microsoft made the **Windows endpoint
security platform (WESP)** generally available on Windows 11 (17 November
2026). It changes the *technical* path, not the gate:

- **What it offers.** User-mode APIs that monitor, and can block, file-system,
  process, registry and Object Manager activity: what a kernel minifilter
  and process callbacks used to be needed for. It also gives an alternative
  to an ELAM driver for early-boot monitoring and running as a Protected
  Process Light (Microsoft's WESP overview). So real-time on-access
  protection and real tamper resistance no longer *require* writing a kernel
  driver.
- **Who can use it.** Microsoft's Artifact Signing documentation says the
  certificate profile's Program Type stays "None" unless you're *enrolled* in
  the WESP programme. Current reporting of Microsoft's documentation says the
  initial release is limited to Microsoft Virus Initiative members, with
  products signed by an Artifact Signing profile of the WESP programme type
  and reviewed before access is activated. Microsoft has said some future
  capabilities may not need MVI. Reported supported builds: Windows 11 25H2
  (26200.9818) and 26H2 (26300.9818), the October 2026 releases.
- **Windows Security Center registration** (Defender handing over) still
  goes through MVI.

| Need | Without any approval | Needs Artifact Signing (ordinary profile) | Needs WESP enrolment / MVI | Needs independent certification |
|---|---|---|---|---|
| Everything ABA does today (baits, oplocks, auditing, ETW, WFP, scans, quarantine, credentials) | ✓ | recommended (ABA is already code-signed) | | |
| Real-time on-access file blocking without a driver | | | ✓ (WESP) | |
| Real-time blocking with a driver | | EV certificate and attestation signing instead | | |
| Protected service (PPL) / tamper prevention | | | ✓ (WESP or ELAM) | |
| Registering as Windows' antivirus (Defender steps back) | | | ✓ (MVI) | ✓ (MVI requires test-lab results) |

**What ABA does about it now:** everything in the first column. The WESP APIs
are documented to enrolled vendors, so ABA can't build against them yet,
and won't guess at them. Defender stays on, and `aba protection` lists
real-time scanning and tamper prevention as "not in ABA", with the reason.
The day the project is enrolled, real-time protection becomes a WESP backend
behind the same engine (the baits, guard and scanner already decide; only
the event source is missing).

## Section by section

Legend: **A** = next phase (user mode, built and unit-tested here, then a
Windows VM pass). **B** = after A (user mode, but needs Windows test time to
tune false positives). **C** = needs vendor-level resources (signing,
certification, labs). **No** = won't be done, and why.

### 1. Unified detection and correlation: A, then B

- *Value:* ABA already correlates (sweeps across apps, process trees, the
  autopsy). The gap is a common event shape from all sources, and a score
  that says *why*.
- *Design:* a small `signal` package. Every detector emits `{source, pid,
  image, what, weight, evidence}`. The engine keeps a per-process-tree window
  (2 min, bounded). Its verdict tiers stay as they are (critical/warn/info);
  a score is added *only* as an explanation, listing which independent
  signals agreed.
- *Calibration:* weights start at "one signal alone never escalates beyond
  today's tier" and are fitted only from the evaluation harness (section 12).
  No invented percentages.
- *Risk:* changing tiers changes what gets frozen. Phase A adds signals as
  report evidence only; anything that changes tiers waits for B, behind a
  setting, with false-positive numbers.

### 2. EDR telemetry: B (reusing what exists)

- **Process start/stop with ancestry:** ABA's network record already
  subscribes to Microsoft-Windows-Kernel-Process start/stop. Extend it into
  a bounded in-memory process history (image, parent, command line read at
  start, hash on demand). That gives "what started it" even after the parent
  exits, which is a stated limitation today. Cost: the events already arrive.
- **Command-line inspection:** reuse `autostart.Indicators` (round 1) on every
  new script host, so a ClickFix command is flagged the moment it runs, not
  only after a bait trips. Alert-only at first.
- **Persistence monitoring:** event-driven `RegNotifyChangeKeyValue` on the
  Run keys plus directory notifications on `System32\Tasks` and the Startup
  folders, diffed with `autostart.List`. Service installs come from System
  event 7045, which ABA's event-log reader can subscribe to.
- **Registry and DLL monitoring beyond persistence keys:** not in B. Kernel
  registry ETW is very noisy, and module loads per process are already read
  at autopsy time. Revisit with harness numbers.
- **Access to sensitive processes (LSASS):** needs a kernel callback
  (ObRegisterCallbacks) or PPL. **C.** Microsoft's own mitigation (LSA
  protection / Credential Guard) is the right answer meanwhile: `aba doctor`
  can report whether it's on.

### 3. Ransomware: A (precursors) and B (behaviour)

- **A: backup-destruction commands.** `vssadmin delete shadows`, `wmic
  shadowcopy delete`, `wbadmin delete catalog`, `bcdedit /set … recoveryenabled
  no`, and their PowerShell equivalents (`Win32_ShadowCopy` deletion) are
  almost never run legitimately outside admin maintenance. These are pure
  command-line rules, testable here. Response follows the existing tiers.
- **B: ransomware canaries.** ABA's document baits and two-folder overwrite
  rule already exist. Add canaries placed to be *reached early* in typical
  enumeration order (named to sort first in Documents, Pictures and
  Desktop), plus a rename-burst rule (many extensions changing within
  seconds).
- **Recovery:** only with a real copy. Optional versioning of a few
  user-chosen folders using Volume Shadow Copy *snapshots ABA creates and
  protects* is B/C research. The rule from the brief stands: never claim a
  file can be recovered without a verified copy.

### 4. Static analysis: A

- `aba scan <path>`, on demand. It does:
  - SHA-256 against a **local** hash set imported from MalwareBazaar's free
    exports, with its date shown ("intelligence from 3 days ago");
  - PE structure with Go's standard `debug/pe` (section entropy, packer
    traces, odd entry points, suspicious import combinations);
  - Authenticode (exists: `provenance`);
  - script analysis with round 1's indicators;
  - the Mark-of-the-Web origin (exists: `origin`).
- **YARA:** the reference library is C, and cgo cross-compilation would
  complicate ABA's pure-Go build. Option: a vetted pure-Go subset for
  string/hex rules. Decision deferred to A's design review.
- *False positives:* game anti-cheat, packers and installers. Results are
  worded as findings ("packed, unsigned, from the internet"), and a verdict
  only comes from a hash match.

### 5. Memory analysis: exists, B to extend

ABA already finds whole programs in private executable memory and
sideloaded DLLs. Next: RWX private regions and threads starting outside any
module, reported only, never a kill on one indicator (JIT engines, games and
anti-cheat do odd things legitimately).

### 6. Network intelligence: B

The network record already maps processes to destinations, names and bytes.
Add: a local URLhaus/ThreatFox host list (freshness shown) checked against
connections; beacon detection (regular-interval connections from a process
with no window); `aba net <pid|alert>` to show a process's traffic. Blocking
known-bad hosts could reuse the miner trap's name-resolution rules (NRPT),
but its scale needs measuring first.

### 7. Self-protection: A (detect), C (prevent)

- *A:* the service already restarts and alerts on audit-policy changes. Add
  an integrity check of ABA's program files and config against a signed
  manifest at start and daily; alerts when the service stops unexpectedly,
  when baits are deleted (already alerted) and when Defender's own settings
  are weakened (Defender's event log channel). Updates are already signed
  (ed25519, checked before install).
- *C:* actually *preventing* an administrator-level process from killing ABA
  needs Protected Process Light, which needs an ELAM driver, which needs MVI.
- Uninstall and repair must always work for the person who owns the PC.

### 8. Threat intelligence: A (import), B (updates)

`aba intel update|status|import <file>`: MalwareBazaar hashes, URLhaus
hosts, ThreatFox IOCs and community YARA (if adopted), each with source,
licence and date. Stored locally; updates are optional and opt-in, through
the same allow-listed hosts model as today. No telemetry back.

### 9. AI-assisted investigation: B, opt-in

Input is **only** the autopsy's structured findings (alerts JSON, no memory
images, no staged files, which may hold the person's own data). Output must
cite which findings each statement rests on, and keep ABA's
Seen/Likely/Unknown labels. Local models (an Ollama endpoint on this PC) come
first; an external provider only with explicit consent per report. It never
runs actions; at most it suggests existing `aba` commands.

### 10. Incident response: A (quarantine), B (workflow)

- *A: quarantine.* Move to an admin-only folder, encrypt at rest (so
  Defender and others don't re-detect it there, and it can't be run),
  record hash, original path, ACL and times, restore with a hash check, and
  require a typed confirmation to restore anything matching intelligence.
  `aba kill` can offer to quarantine the program after evidence is saved.
- *B:* an incident view: one alert → contain → evidence → remove persistence
  (round 1 lists the entries) → quarantine → recover, each step reversible
  where possible and logged.

### 11. Performance: every phase

Rules: no polling where Windows can notify; bounded memory per feature;
nothing scans the disk unless asked or a new download appears; every
feature has an off switch; the harness measures CPU, memory and disk per
feature, and a feature that costs more than it was budgeted for doesn't ship
on by default.

### 12. Evaluation framework: A (foundation)

- `scripts/eval/`: scenario files (harmless simulations in the style of
  `scripts/e2e.ps1`: a sweeping reader, a ClickFix-launched reader, a
  persisting reader, a backup-deleting command, an injected-code simulator,
  a ransomware-like writer on canaries), plus **benign** scenarios (installers,
  game launchers, backup tools, developer tools) for false positives.
- It records detection yes/no, tier, latency, containment latency, CPU, memory
  and disk, and writes a dated results table in `docs/eval/`, with the ABA
  version and Windows build.
- Compares against the ABA before each phase, so "better" has numbers.
- Never published as "X% detection" against real malware: these are
  simulations, and the results say so.

### 14. "Complete antivirus replacement"

| Capability | Status after A/B | Blocker to parity |
|---|---|---|
| Real-time on-access file scanning | Downloads folder watch + scan (B) | Minifilter: EV cert, attestation, altitude (C) |
| Signature detection | Local hash/intel sets (A) | Vendor-scale samples and labs (C) |
| Behavioural detection | ABA's strength; extended in A/B | — |
| Script/document threats | Command-line and script indicators (A/B) | AMSI provider registration needs a signed DLL in a trusted process (C) |
| Exploit protection | Report Windows' own (DEP, ASLR, CFG, ASR rules) in `aba doctor` | Custom exploit mitigation needs injection or a driver (C) |
| Web protection | Local bad-host list on connections (B) | Browser extensions need store publishing; phishing detection needs URL reputation at scale |
| WSC registration | — | MVI membership (C) |
| Scheduled and custom scans | `aba scan` (A), scheduled (B) | — |
| Removable drives | Scan on insert, prompt only (B) | — |

**Don't disable Defender.** If ABA ever registers through MVI, Windows itself
hands over. Until then, ABA's status page says plainly that Defender
provides the real-time signature protection.

### 14.6 Honest protection status: A

`aba status` gains a per-component list: each component is *on*, *off (by
you)*, *failed (with why)* or *not implemented*, and is never green when
it isn't. "Not implemented" rows are listed on purpose (web protection,
on-access scanning…) so nobody mistakes ABA for something it isn't yet. A
component that fails raises an alert, as audit-policy changes already do.

### 15. Credential exposure: A

- **Passwords (15.3):** `aba password check`, with input hidden. SHA-1
  happens locally and only the first 5 hex characters go to the free Pwned
  Passwords range API. Padding is on, so even the response size reveals
  nothing. Nothing is stored or logged; the buffer is wiped after use. No
  API key is needed.
- **Email breaches (15.1):** HIBP's breached-account search requires a paid
  HIBP subscription key, which the person supplies (opt-in). It's stored in
  ABA's existing encrypted, admin-only secrets file. The list of monitored
  addresses lives there too, and only the breach names and dates are kept
  as results. The check runs daily from the service (B) with a phone or
  desktop alert for *new* breaches. Unverified and spam-list breaches are
  labelled as such, as HIBP marks them.
- **Saved logins (15.2):** ABA will **not** read or decrypt browser
  password stores. That's exactly what an infostealer does: it would trip
  ABA's own model, could get ABA flagged as malware, and the brief rules it
  out. The supported routes:
  - point the person to the browser's built-in check (Chrome's and Edge's
    Password Checkup, Firefox Monitor);
  - or `aba password audit <export.csv>`: audit a CSV the person exports
    from their browser themselves. Checks run locally (weak, reused) plus
    k-anonymity range queries. ABA then tells them to delete the export and
    offers to overwrite it. Results show site and username, never a
    password.
- **Personal information (15.5):** only through HIBP's documented APIs,
  which are built around email addresses. Whether phone numbers or usernames
  can be searched will be checked against HIBP's documentation when this is
  built; anything not available is shown as "not available", never taken
  from somewhere less reputable.
- **Dashboard (15.6):** a "Credentials" section in `aba` and the report
  pages, in the existing look.
- "Not found in a breach" is always worded as "not found in HIBP's
  database", never "safe".

### 16. Comparison with commercial products

The honest comparison table only goes into the README once the evaluation
harness has numbers. Until then, the README keeps its "runs alongside
Defender" framing.

## Phase A, in build order

1. Honest component status (`aba status`), the frame everything else reports into.
2. Credential checks: `aba password check`, `aba password audit`, `aba breaches` (HIBP key, opt-in).
3. Ransomware precursor rules (backup-deletion commands), as signals.
4. `aba scan` (hash intel, PE, script, signature, origin) and `aba intel`.
5. Quarantine, and `aba kill --quarantine`.
6. Evaluation harness, scenarios and the first baseline measurement.

Each item gets unit tests here, cross-builds for x64/ARM64, and an entry in
`docs/TESTING-WINDOWS.md` before it's considered done.
