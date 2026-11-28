# Roadmap: the next versions of ABA

> The plan for the next generation (EDR telemetry, ransomware, scanning,
> quarantine, credential exposure, evaluation, and what blocks becoming a
> Defender replacement) is in [NEXT-GENERATION.md](NEXT-GENERATION.md).

This file records where ABA is going, what has been built, and what is still
an idea. It follows ABA's own rules: tripwires first, behaviour over
signatures, nothing claimed without evidence, and nothing new that acts on
your PC before it has been tested on real Windows.

## Where ABA stands (audit, November 2026)

ABA is already a deep, careful tool. What it does well:

- **Deception.** 21 baits: tempting files plus fake data for apps you don't
  use, and fake profiles inside the browsers you do use. Names change per
  install. They are guarded by oplocks (instant freeze, ~0.1 s) and NTFS
  auditing (backup path).
- **Judgement.** Severity comes from what a program *is* (signed, where it
  runs from, script host) and what it *does* (sweeps several apps' data,
  evasion tricks, injected code, sideloaded DLLs, ransomware-style writes).
- **Response.** Freeze the whole tree in a job only the service can reach,
  block its network with WFP, isolate the PC. All of it is reversible.
- **Autopsy.** The flight recorder and network record answer "did it take my
  real data, and did anything leave?" with proof-only wording.

The gaps found in the audit, in order of impact:

1. **Persistence is invisible.** The autopsy only notices a new file in the
   Startup folders. It doesn't check Run keys, scheduled tasks, services or
   Winlogon, which is where loaders and RATs put themselves. "Will it come
   back after a restart?" goes unanswered.
2. **"How did it get here?" goes unanswered.** The alert records the parent
   chain and command lines, but nothing reads them. A stealer started by
   `powershell -c irm … | iex` (the "paste this into Run" trick, ClickFix) or
   by encoded PowerShell looks the same in the report as one you
   double-clicked.
3. **No way to review what starts with Windows.** People who suspect an
   infection have to check by hand.
4. **Bait gaps.** Common stealer targets that have no decoy yet: Bitcoin
   Core, Ethereum keystores, Pidgin, Thunderbird.
5. **Release risk to keep in mind.** 0.10.0 was flagged by antivirus engines
   for strings it contained (mining pool names). The command-line indicators
   in this round contain PowerShell and download-command names by nature:
   check every release build on VirusTotal before publishing.

## Built in this round (v-next)

| # | What | Kind | Default | Tested here | Needs Windows VM test |
|---|---|---|---|---|---|
| 1 | `internal/autostart`: reads Run/RunOnce (per user and machine, 32/64-bit), Winlogon, Startup folders (shortcuts resolved), scheduled tasks and auto-start services; works out what each entry really runs | read-only investigation | on (read-only) | parser and matching: unit tests | enumeration on Win10/11 |
| 2 | Command-line indicators: download-and-run, encoded or hidden PowerShell, alias-obfuscated `Invoke-Expression`, LOLBin downloads (certutil, bitsadmin, mshta, regsvr32, rundll32 javascript:) | analysis | on (report only) | unit tests, including real ClickFix samples | — |
| 3 | Autopsy: **"What will start it again"**: autostart entries that run the caught program, anything it started, its folder or what it dropped, plus how to remove them | report | on | unit tests | end-to-end with a fake persisting stealer |
| 4 | Autopsy: **"How it started"**: indicators found in the caught program's own command line and its parents', labelled as observations | report | on | unit tests | — |
| 5 | `aba startup`: lists everything that starts with Windows and flags what deserves a look (unsigned in a user-writable folder, script host running a download, target missing). Read-only | command | n/a | formatting and flagging: unit tests | real machines |
| 6 | New decoys: Bitcoin Core, Ethereum keystore, Pidgin | baits | **opt-in** (`aba bait add`) until tested | generators: unit tests, Windows tests compile | plant/retire, signer names, false-positive pass |
| 7 | Phone alerts: https only (except to this PC); no header injection in alert emails | hardening | on | unit tests | — |

Nothing in this round freezes, kills, deletes or changes anything new.
See `docs/TESTING-WINDOWS.md` for what has to be checked on real Windows
before a release. Every
addition reads and reports. Removing a persistence entry stays the user's
decision, with exact instructions.

## Next (needs Windows test time before it can ship on by default)

- **Live autostart watch.** Event-driven: `RegNotifyChangeKeyValue` on the
  Run keys and a directory watch on `System32\Tasks` and the Startup folders,
  with no polling. A new entry whose target is unsigned and user-writable, or
  a script host running a download, becomes an alert. It ships as
  `aba startup watch on|off`, **off by default** until tested against
  installers (Discord, Steam, Opera GX, iCUE all add Run keys).
- **Persistence clean-up on `aba kill`.** Back up, then disable the entries
  the autopsy tied to the program for certain (`aba kill --clean-startup`),
  reversible from the backup. Never for entries that are only "suspicious".
- **Paste-command guard.** The clipboard guard already runs per session as
  SYSTEM for the clipboard bait. It could also flag download-and-run commands
  copied from a web page (uses #2). It warns only and must be opt-in.
- **Browser extension watch.** A new extension in a real browser profile,
  especially one asking for cookies or all-sites access, is the in-browser
  version of a stealer.
- **Thunderbird decoy.** Its profile layout overlaps the Firefox decoy's
  handling (`*.default-release` folders, `profiles.ini`), so it needs its own
  tests against a real Thunderbird and Firefox side by side.
- **More decoys,** only where there is a clean signal: OpenVPN configs,
  Minecraft launcher accounts (heavily targeted on gaming PCs), Signal,
  WinSCP. Each needs a false-positive pass against the real app's updater
  and against Windows Search.

## Later (complex engineering)

- Process-creation history: an ETW process-start record alongside the
  network record, so "what started it" survives the parent exiting.
- Report timeline: one ordered view of start, file opens, bait, network,
  freeze and autostart writes, from the records ABA already keeps.
- Kernel drivers: **not planned.** The README's reasoning still holds: the
  maintenance and compatibility cost is high, and ABA's user-mode design
  covers its threat model.

## Compatibility rules for every change

- Existing configs, alerts and state load unchanged: new fields are optional
  in JSON (`omitempty`), and nothing is renamed.
- The presets (Alert only, Balanced, Strict) mean exactly what they meant.
- New decoys follow the catalog's existing rules: never planted when the
  real app is installed, retired when it appears.
