#Requires -Version 5.1
<#
ABA's evaluation on Windows. Run it in a Windows 11 virtual machine (snapshot
first, no personal files, Defender on), never on an everyday PC:

    powershell -ExecutionPolicy Bypass -File scripts\eval\run-windows.ps1                 everything (as administrator)
    powershell -ExecutionPolicy Bypass -File scripts\eval\run-windows.ps1 -Part vault     vault, clipboard, companion only
                                                                                          (run it once as a standard user too)
    ... -GoTests                  also run ABA's Go tests on Windows (needs Go and this repository)
    ... -BrowserE2E -Browser <path to Chrome for Testing>   also the extension in a real browser (needs Node + Playwright)

Use Windows PowerShell 5.1 (powershell.exe), not PowerShell 7: the clipboard
history check needs the Windows Runtime bridge only 5.1 has.

What it changes, and puts back:
  - The vault, clipboard and companion tests run in a throwaway profile
    (APPDATA and LOCALAPPDATA pointed at a temporary folder) with a test
    master password and generated test logins. No real password is used.
  - The clipboard's text is saved first and put back at the end (other
    clipboard formats, such as a copied picture, are not). Clipboard history
    is switched on for the check and put back as it was.
  - ABA's browser registrations (HKCU ...\NativeMessagingHosts\com.abetterantivirus.companion)
    are saved first and put back.
  - The backup guard is switched on for its test and put back as it was.
  - The backup-guard test runs a shadow-copy deletion aimed at a drive letter
    that is checked to exist nowhere on the machine: nothing can be deleted.

It writes docs\eval\windows-<date>-<part>.json (or next to the script).
#>
param(
    [ValidateSet('all', 'protection', 'vault')] [string]$Part = 'all',
    [string]$Aba,
    [switch]$GoTests,
    [switch]$BrowserE2E,
    [string]$Browser
)

$ErrorActionPreference = 'Stop'

if (-not $Aba) {
    $cmd = Get-Command aba -ErrorAction SilentlyContinue
    if (-not $cmd) { throw 'aba is not on PATH: install ABA, or pass -Aba <path to aba.exe>.' }
    $Aba = $cmd.Source
}
$Aba = (Resolve-Path $Aba).Path
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$results = [ordered]@{
    at        = (Get-Date).ToUniversalTime().ToString('o')
    windows   = "$($cv.ProductName) $($cv.DisplayVersion) build $($cv.CurrentBuild).$($cv.UBR)"
    edition   = $cv.EditionID
    powershell = "$($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"
    admin     = $isAdmin
    aba       = $Aba
    abaVersion = ''
    defender  = $null
    part      = $Part
    scenarios = @()
}
try { $mp = Get-MpComputerStatus; $results.defender = [ordered]@{ realTime = $mp.RealTimeProtectionEnabled; antivirus = $mp.AntivirusEnabled; engine = $mp.AMEngineVersion } } catch { $results.defender = "unknown: $_" }

function Record($name, $ok, $data) {
    $results.scenarios += [ordered]@{ name = $name; ok = $ok; data = $data }
    $mark = if ($ok -eq $true) { 'PASS' } elseif ($ok -eq $false) { 'FAIL' } else { 'INFO' }
    Write-Host "[$mark] $name"
}

# Runs aba and returns its exit code and all of its output as text. In
# Windows PowerShell 5.1, a native program's stderr under
# $ErrorActionPreference = 'Stop' ends the script at the first line, and ABA
# reports refusals on stderr, so preference is relaxed around the call.
function Invoke-Aba {
    param([string[]]$A, [string[]]$In)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($In) { $out = $In | & $Aba @A 2>&1 } else { $out = & $Aba @A 2>&1 }
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    [pscustomobject]@{ Code = $code; Text = (@($out | ForEach-Object { "$_" }) -join "`n") }
}
function Last($text, $n = 2) { @($text -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last $n) }

$results.abaVersion = (Invoke-Aba @('--version')).Text.Trim()
Write-Host "Windows: $($results.windows)  PowerShell: $($results.powershell)  admin: $isAdmin  ABA: $($results.abaVersion)"
if ($PSVersionTable.PSEdition -ne 'Desktop') { Write-Warning 'Not Windows PowerShell 5.1: the clipboard-history check will be skipped.' }

# ---------------------------------------------------------------- protection
if ($Part -in 'all', 'protection') {
    if (-not $isAdmin) { throw 'The protection part needs an administrator PowerShell (or use -Part vault).' }
    $svc = Get-CimInstance Win32_Service -Filter "Name='FileAccessMonitor'"
    if (-not $svc -or $svc.State -ne 'Running') { throw 'The ABA service is not running.' }

    function Sample-Service($seconds) {
        $p = Get-Process -Id $svc.ProcessId
        $cpu0 = $p.TotalProcessorTime.TotalMilliseconds
        $mem = @()
        for ($i = 0; $i -lt $seconds; $i += 2) { Start-Sleep -Seconds 2; $p.Refresh(); $mem += $p.WorkingSet64 }
        $cpu = ($p.TotalProcessorTime.TotalMilliseconds - $cpu0) / ($seconds * 10)
        [ordered]@{ cpuPercentOfOneCore = [math]::Round($cpu, 3); workingSetMBMax = [math]::Round(($mem | Measure-Object -Maximum).Maximum / 1MB, 1) }
    }
    function Latest-Alert {
        $r = Invoke-Aba @('alerts', 'json', 'latest')
        if ($r.Code -eq 0 -and $r.Text.Trim().StartsWith('{')) { return $r.Text | ConvertFrom-Json }
        return $null
    }
    function Prop($o, $n) { if ($o -and $o.PSObject.Properties[$n]) { $o.$n } else { $null } }

    Record 'idle: service CPU and memory over 60 s' $null (Sample-Service 60)

    $before = Latest-Alert
    Invoke-Aba @('test') | Out-Null
    Start-Sleep -Seconds 5
    $a = Latest-Alert
    $ok = [bool]($a -and (-not $before -or $a.id -ne $before.id) -and (Prop $a 'test'))
    Record 'aba test: harmless stealer caught' $ok ([ordered]@{ latencyMs = (Prop $a 'latencyMs'); instant = (Prop $a 'instant'); tier = (Prop $a 'tier') })

    # Backup guard, against a drive letter that exists nowhere.
    $used = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpper() }) + @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name.ToUpper() })
    $vols = @(Get-CimInstance Win32_Volume -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DriveLetter)".TrimEnd(':').ToUpper() })
    $free = @('Q', 'X', 'Y', 'Z', 'W', 'V', 'U', 'T') | Where-Object { $_ -notin $used -and $_ -notin $vols } | Select-Object -First 1
    if (-not $free) {
        Record 'backup guard: skipped (no unused drive letter to aim at safely)' $null $null
    } else {
        $guardWas = (Invoke-Aba @('backups')).Text
        Invoke-Aba @('backups', 'on') | Out-Null
        Start-Sleep -Seconds 3
        $ps1 = Join-Path $env:TEMP 'aba-eval-backups.ps1'
        "vssadmin delete shadows /for=$($free): /quiet`nStart-Sleep -Seconds 30" | Set-Content $ps1
        $before = Latest-Alert
        $t0 = Get-Date
        $p = Start-Process powershell -ArgumentList '-NoProfile', '-File', $ps1 -PassThru -WindowStyle Hidden
        Start-Sleep -Seconds 8
        $a = Latest-Alert
        $ok = [bool]($a -and (-not $before -or $a.id -ne $before.id) -and (Prop $a 'kind') -eq 'backups')
        $froze = [bool]($a -and @((Prop $a 'actions') | Where-Object { $_.action -eq 'freeze' -and $_.ok }).Count)
        Record 'backup guard: deletion command stops what ran it' $ok ([ordered]@{ drive = "$($free):"; alertKind = (Prop $a 'kind'); froze = $froze; secondsToAlert = if ($a) { [math]::Round(([datetime]$a.time - $t0).TotalSeconds, 2) } else { $null } })
        if ($a) { Invoke-Aba @('kill', $a.id) | Out-Null }
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        Remove-Item $ps1 -ErrorAction SilentlyContinue
        if ($guardWas -match '\boff\b') { Invoke-Aba @('backups', 'off') | Out-Null }
    }

    foreach ($dir in @("$env:SystemRoot\System32", $env:ProgramFiles)) {
        $t0 = Get-Date
        $r = Invoke-Aba @('scan', $dir, '--json', '--limit', '3000')
        $sec = ((Get-Date) - $t0).TotalSeconds
        try { $json = @($r.Text.Substring($r.Text.IndexOf('[')) | ConvertFrom-Json) } catch { $json = $null }
        if ($null -eq $json) { Record "scan $dir (false positives)" $false ([ordered]@{ error = (Last $r.Text 3) }); continue }
        $flagged = @($json | Where-Object { $_.verdict -eq 'malicious' -or $_.verdict -eq 'suspicious' })
        Record "scan $dir (false positives)" ($flagged.Count -eq 0) ([ordered]@{ files = $json.Count; flagged = $flagged.Count; seconds = [math]::Round($sec, 1); flaggedFiles = @($flagged | Select-Object -First 20 -ExpandProperty path) })
    }

    $t0 = Get-Date
    $r = Invoke-Aba @('startup', '--json')
    try { $st = $r.Text.Substring($r.Text.IndexOf('{')) | ConvertFrom-Json } catch { $st = $null }
    if ($st) {
        $strong = @($st.entries | Where-Object { $_.flags | Where-Object { $_.strong } })
        Record 'aba startup on a clean VM (false positives)' ($strong.Count -eq 0) ([ordered]@{ entries = @($st.entries).Count; worthALook = $strong.Count; seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1); names = @($strong | Select-Object -First 20 -ExpandProperty name) })
    } else { Record 'aba startup on a clean VM (false positives)' $false ([ordered]@{ error = (Last $r.Text 3) }) }
}

# --------------------------------------------------- vault, clipboard, companion
if ($Part -in 'all', 'vault') {
    $vt = Join-Path $env:TEMP ('aba-eval-vault-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path "$vt\Roaming", "$vt\Local", "$vt\files" | Out-Null
    $saved = @{ APPDATA = $env:APPDATA; LOCALAPPDATA = $env:LOCALAPPDATA }
    $env:APPDATA = "$vt\Roaming"; $env:LOCALAPPDATA = "$vt\Local"
    $m = 'eval master password one two three'
    $vdir = Join-Path $env:APPDATA 'A Better Antivirus'
    $vf = Join-Path $vdir 'vault.aba'
    # Changes one character of the encrypted data, same length: only the
    # AES-GCM integrity check can notice.
    function Flip-Data($text) {
        [regex]::Replace($text, '"data": "(.)', { param($x) '"data": "' + $(if ($x.Groups[1].Value -eq 'A') { 'B' } else { 'A' }) })
    }
    function Count-Logins($text) { @($text -split "`n" | Where-Object { $_ -match '^\s+[0-9a-f]{10}\s' }).Count }
    function Ids($text) { @($text -split "`n" | ForEach-Object { if ($_ -match '^\s+([0-9a-f]{10})\s') { $Matches[1] } }) }

    # Clipboard and registry state to put back afterwards.
    $clipBefore = $null; try { $clipBefore = Get-Clipboard -Raw } catch {}
    $hk = 'HKCU:\Software\Microsoft\Clipboard'
    $hadHistory = $null; try { $hadHistory = (Get-ItemProperty $hk -Name EnableClipboardHistory -ErrorAction Stop).EnableClipboardHistory } catch {}
    $hostKeys = @(
        'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.abetterantivirus.companion',
        'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.abetterantivirus.companion',
        'HKCU:\Software\Mozilla\NativeMessagingHosts\com.abetterantivirus.companion',
        'HKCU:\Software\Google\Chrome for Testing\NativeMessagingHosts\com.abetterantivirus.companion',
        'HKCU:\Software\Chromium\NativeMessagingHosts\com.abetterantivirus.companion')
    $hostsBefore = @{}
    foreach ($k in $hostKeys) { if (Test-Path $k) { $hostsBefore[$k] = (Get-ItemProperty $k).'(default)' } }

    try {
        # --- Vault ---
        $t0 = Get-Date
        $r = Invoke-Aba @('vault', 'init') @($m, $m)
        Record 'vault: created in a fresh profile' ($r.Code -eq 0 -and (Test-Path $vf)) ([ordered]@{ seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1); output = (Last $r.Text 2) })
        Invoke-Aba @('vault', 'add', '--url', 'https://one.example', '--user', 'eval-one', '--generate') @($m) | Out-Null
        $raw = [IO.File]::ReadAllText($vf)
        Record 'vault: encrypted on disk (no site or user name in the file), Argon2id header' ($raw -notmatch 'one\.example|eval-one' -and $raw -match 'argon2id') $null
        $r = Invoke-Aba @('vault', 'list') @('a wrong master password 123')
        Record 'vault: wrong master password refused' ($r.Code -ne 0 -and $r.Text -match 'wrong master password') ([ordered]@{ output = (Last $r.Text 1) })
        $r = Invoke-Aba @('vault', 'list') @($m)
        Record 'vault: opens with the right password' ($r.Code -eq 0 -and (Count-Logins $r.Text) -eq 1) $null

        Copy-Item $vf "$vt\files\older.aba"
        Invoke-Aba @('vault', 'add', '--url', 'https://two.example', '--user', 'eval-two', '--generate') @($m) | Out-Null
        Invoke-Aba @('vault', 'add', '--url', 'https://three.example', '--user', 'eval-three', '--generate') @($m) | Out-Null
        $bak = Test-Path "$vf.bak"
        Copy-Item "$vt\files\older.aba" $vf -Force
        $r = Invoke-Aba @('vault', 'list') @($m)
        Record 'vault: an older copy put back is refused (rollback)' ($r.Code -ne 0 -and $r.Text -match 'OLDER') ([ordered]@{ backupExists = $bak; output = (Last $r.Text 1) })
        $r1 = Invoke-Aba @('vault', 'accept-older') @($m, 'yes')
        $r = Invoke-Aba @('vault', 'list') @($m)
        $r2 = Invoke-Aba @('vault', 'list') @($m)
        Record 'vault: accepting it on purpose works, and keeps working' ($r1.Code -eq 0 -and $r.Code -eq 0 -and $r2.Code -eq 0 -and $r.Text -match 'one\.example' -and $r.Text -notmatch 'two\.example') $null

        # Tampered vault: one character of the ciphertext changed; then the
        # authenticated header (the generation) changed; then a truncated file.
        Invoke-Aba @('vault', 'add', '--url', 'https://four.example', '--user', 'eval-four', '--generate') @($m) | Out-Null
        $good = [IO.File]::ReadAllText($vf)
        [IO.File]::WriteAllText($vf, (Flip-Data $good))
        $r = Invoke-Aba @('vault', 'list') @($m)
        $r2 = $null
        [IO.File]::WriteAllText($vf, ($good -replace '"generation": (\d+)', '"generation": 99$1'))
        $r2 = Invoke-Aba @('vault', 'list') @($m)
        [IO.File]::WriteAllText($vf, $good.Substring(0, [int]($good.Length / 2)))
        $r3 = Invoke-Aba @('vault', 'list') @($m)
        Record 'vault: tampering refused (ciphertext, authenticated header, truncation)' ($r.Code -ne 0 -and $r.Text -match 'wrong master password or|altered' -and $r2.Code -ne 0 -and $r3.Code -ne 0) ([ordered]@{ ciphertext = (Last $r.Text 1); header = (Last $r2.Text 1); truncated = (Last $r3.Text 1) })
        [IO.File]::WriteAllText($vf, (Flip-Data $good))
        # Recovery: the backup over the damaged vault, which is kept.
        # Two confirmations: restore, and restore although the current file doesn't open.
        $r = Invoke-Aba @('vault', 'restore-backup') @($m, 'yes', 'yes')
        $kept = @(Get-ChildItem $vdir -Filter 'vault.aba.replaced-*')
        $r2 = Invoke-Aba @('vault', 'list') @($m)
        Record 'vault: backup restored over a damaged vault, damaged file kept' ($r.Code -eq 0 -and $r2.Code -eq 0 -and $kept.Count -ge 1) ([ordered]@{ output = (Last $r.Text 1); logins = (Count-Logins $r2.Text) })
        # A tampered backup is refused.
        $b = [IO.File]::ReadAllText("$vf.bak")
        [IO.File]::WriteAllText("$vf.bak", (Flip-Data $b))
        $r = Invoke-Aba @('vault', 'restore-backup') @($m, 'yes')
        Record 'vault: a tampered backup is refused' ($r.Code -ne 0 -and $r.Text -match "backup can't be used") ([ordered]@{ output = (Last $r.Text 1) })
        Invoke-Aba @('vault', 'add', '--url', 'https://five.example', '--user', 'eval-five', '--generate') @($m) | Out-Null   # a good .bak again

        # Concurrent instances: 6 adds at once, each its own process.
        $pw = Join-Path $vt 'files\master.txt'
        [IO.File]::WriteAllText($pw, "$m`r`n")
        $before = Count-Logins (Invoke-Aba @('vault', 'list') @($m)).Text
        $procs = 1..6 | ForEach-Object { Start-Process $Aba -ArgumentList 'vault', 'add', '--url', "https://par$_.example", '--user', 'p', '--generate' -RedirectStandardInput $pw -RedirectStandardOutput "$vt\files\par$_.out" -RedirectStandardError "$vt\files\par$_.err" -NoNewWindow -PassThru }
        $procs | Wait-Process -Timeout 120
        $okN = @($procs | Where-Object { $_.ExitCode -eq 0 }).Count
        $after = Count-Logins (Invoke-Aba @('vault', 'list') @($m)).Text
        $errs = @(1..6 | ForEach-Object { (Get-Content "$vt\files\par$_.err" -Raw -ErrorAction SilentlyContinue) } | Where-Object { $_ } | ForEach-Object { $_.Trim() })
        Record 'vault: 6 instances adding at once lose nothing (each either saved or said so)' ($after - $before -eq $okN -and $okN -ge 1) ([ordered]@{ succeeded = $okN; added = ($after - $before); refusals = $errs })

        # Locks: held by another program, a save waits then refuses; the lock
        # file a crashed save leaves behind doesn't block anything (the lock is
        # the operating system's, released when a process dies).
        $lock = "$vf.lock"
        $holder = [IO.File]::Open($lock, 'OpenOrCreate', 'ReadWrite', 'None')
        $t0 = Get-Date
        $r = Invoke-Aba @('vault', 'add', '--url', 'https://locked.example', '--user', 'l', '--generate') @($m)
        $secs = ((Get-Date) - $t0).TotalSeconds
        $holder.Close()
        Record 'vault: a save waits for a lock held by another program, then refuses' ($r.Code -ne 0 -and $r.Text -match 'saving the vault') ([ordered]@{ seconds = [math]::Round($secs, 1); output = (Last $r.Text 1) })
        Set-Content $lock '99999'
        $r = Invoke-Aba @('vault', 'add', '--url', 'https://stale.example', '--user', 's', '--generate') @($m)
        Record "vault: a crashed save's leftover lock file doesn't block saving" ($r.Code -eq 0) ([ordered]@{ output = (Last $r.Text 1) })

        # Interrupted write: a half-written vault.aba.new left by a crash.
        Set-Content "$vf.new" '{"format":"aba-vault-1","gener'
        $r = Invoke-Aba @('vault', 'add', '--url', 'https://after-crash.example', '--user', 'c', '--generate') @($m)
        $r2 = Invoke-Aba @('vault', 'list') @($m)
        Record 'vault: a half-written save from a crash is ignored, and the next save works' ($r.Code -eq 0 -and $r2.Code -eq 0 -and $r2.Text -match 'after-crash') $null

        # Malformed imports.
        $bad = Join-Path $vt 'files\bad.csv'
        $long = 'x' * 3000
        [IO.File]::WriteAllText($bad, "url,username,password`r`nhttps://ok-import.example,me,fine-password-1`r`nhttps://$long.example,me,pw-1234567`r`nhttps://p.example,me,$('p' * 2000)`r`n`"https://nl.example`",`"a`nb`",pw-1234567`r`nbroken,`"unterminated`r`n")
        $r = Invoke-Aba @('vault', 'import', $bad) @($m)
        $r2 = Invoke-Aba @('vault', 'list') @($m)
        Record 'vault: malformed import: bad rows skipped and counted, vault intact' ($r2.Code -eq 0 -and $r2.Text -match 'ok-import' -and $r.Text -match 'skipped') ([ordered]@{ output = (Last $r.Text 2) })
        $junk = Join-Path $vt 'files\junk.csv'
        [IO.File]::WriteAllBytes($junk, [byte[]](0..255 + 0..255))
        $r = Invoke-Aba @('vault', 'import', $junk) @($m)
        Record 'vault: a binary file as an import is refused' ($r.Code -ne 0) ([ordered]@{ output = (Last $r.Text 1) })

        # Large imports: the most allowed (50,000), one more, and a file over 64 MB.
        function Write-Csv($path, $n, $pad) {
            $w = New-Object IO.StreamWriter($path, $false, (New-Object Text.UTF8Encoding($false)))
            $w.WriteLine('url,username,password,note')
            for ($i = 0; $i -lt $n; $i++) { $w.WriteLine("https://big$i.example,u$i,pw-$i-abcdefgh,$pad") }
            $w.Close()
        }
        $big = Join-Path $vt 'files\big.csv'
        Write-Csv $big 50001 ''
        $t0 = Get-Date
        $r = Invoke-Aba @('vault', 'import', $big) @($m)
        Record 'vault: 50,001 logins: refused, nothing imported' ($r.Code -ne 0 -and $r.Text -match 'nothing was imported') ([ordered]@{ seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1); output = (Last $r.Text 1) })
        Write-Csv $big 50000 ''
        $t0 = Get-Date
        $r = Invoke-Aba @('vault', 'import', $big) @($m)
        $imp = ((Get-Date) - $t0).TotalSeconds
        $t0 = Get-Date
        $r2 = Invoke-Aba @('vault', 'list') @($m)
        Record 'vault: 50,000 logins imported, saved and reopened' ($r.Code -eq 0 -and $r2.Code -eq 0 -and (Count-Logins $r2.Text) -ge 50000) ([ordered]@{ importSeconds = [math]::Round($imp, 1); openAndListSeconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1); vaultMB = [math]::Round((Get-Item $vf).Length / 1MB, 1) })
        Write-Csv $big 300000 ('n' * 200)
        $r = Invoke-Aba @('vault', 'import', $big) @($m)
        Record 'vault: an import over 64 MB is refused' ($r.Code -ne 0 -and $r.Text -match 'larger than') ([ordered]@{ fileMB = [math]::Round((Get-Item $big).Length / 1MB); output = (Last $r.Text 1) })
        Remove-Item $big -Force

        # A small vault again for the clipboard part.
        Remove-Item "$vdir\*" -Recurse -Force
        Remove-Item "$env:LOCALAPPDATA\A Better Antivirus" -Recurse -Force -ErrorAction SilentlyContinue
        Invoke-Aba @('vault', 'init') @($m, $m) | Out-Null
        Invoke-Aba @('vault', 'add', '--url', 'https://clip.example', '--user', 'eval-clip', '--generate') @($m) | Out-Null
        $id = (Ids (Invoke-Aba @('vault', 'list') @($m)).Text)[0]
        $testPW = ((Invoke-Aba @('vault', 'show', $id) @($m)).Text -split "`n" | Where-Object { $_ -match 'password: ' } | Select-Object -First 1) -replace '^.*password: ', ''

        # --- Clipboard ---
        Add-Type -Namespace AbaEval -Name Clip -MemberDefinition '[DllImport("user32.dll", SetLastError=true)] public static extern bool OpenClipboard(IntPtr h); [DllImport("user32.dll")] public static extern bool CloseClipboard();'
        $historyReadable = $PSVersionTable.PSEdition -eq 'Desktop'
        if ($historyReadable) {
            New-Item $hk -Force | Out-Null
            Set-ItemProperty $hk -Name EnableClipboardHistory -Value 1 -Type DWord
            Start-Sleep -Seconds 2
        }
        $control = 'aba-eval-control-' + [guid]::NewGuid().ToString('N')
        Set-Clipboard -Value $control
        Start-Sleep -Seconds 1

        $r = Invoke-Aba @('vault', 'clipboard-test')
        Record 'clipboard: aba vault clipboard-test (marks present, cleared, later copy kept)' ($r.Code -eq 0) ([ordered]@{ output = @($r.Text -split "`n" | Where-Object { $_.Trim() }) })

        # A real copy of the test login: pasteable, then cleared after 30 s by
        # the helper, after the aba command that copied it has exited.
        $r = Invoke-Aba @('vault', 'copy', $id) @($m)
        $pasted = Get-Clipboard -Raw
        Record 'clipboard: aba vault copy puts the password on the clipboard' ($r.Code -eq 0 -and $pasted -eq $testPW) ([ordered]@{ output = (Last $r.Text 1) })
        Start-Sleep -Seconds 34
        $now = Get-Clipboard -Raw
        Record 'clipboard: cleared after 30 s, with ABA closed' ([string]::IsNullOrEmpty($now)) $null

        # Something you copy afterwards is left alone.
        Invoke-Aba @('vault', 'copy', $id) @($m) | Out-Null
        Start-Sleep -Seconds 3
        $mine = 'aba-eval-mine-' + [guid]::NewGuid().ToString('N')
        Set-Clipboard -Value $mine
        Start-Sleep -Seconds 32
        Record 'clipboard: what you copied after it is NOT cleared' ((Get-Clipboard -Raw) -eq $mine) $null

        # Clipboard access denied: another program holds it open.
        $held = [AbaEval.Clip]::OpenClipboard([IntPtr]::Zero)
        $r = Invoke-Aba @('vault', 'copy', $id) @($m)
        [AbaEval.Clip]::CloseClipboard() | Out-Null
        Record 'clipboard: when another program holds the clipboard, the copy fails and says so' ($held -and $r.Code -ne 0 -and $r.Text -match 'clipboard is in use') ([ordered]@{ held = $held; output = (Last $r.Text 1) })

        # The clear fails (clipboard held at the 30 s mark): reported on the next aba vault.
        Invoke-Aba @('vault', 'copy', $id) @($m) | Out-Null
        Start-Sleep -Seconds 28
        $held = [AbaEval.Clip]::OpenClipboard([IntPtr]::Zero)
        Start-Sleep -Seconds 6
        [AbaEval.Clip]::CloseClipboard() | Out-Null
        $r = Invoke-Aba @('vault') @($m)
        Record 'clipboard: a clear that failed is reported on the next aba vault' ($held -and $r.Text -match "couldn't be cleared") ([ordered]@{ output = @($r.Text -split "`n" | Where-Object { $_ -match 'clipboard' }) })
        Set-Clipboard -Value 'aba-eval-overwrite'

        # What Windows' clipboard history kept.
        if ($historyReadable) {
            Start-Sleep -Seconds 2
            try {
                Add-Type -AssemblyName System.Runtime.WindowsRuntime
                $null = [Windows.ApplicationModel.DataTransfer.Clipboard, Windows.ApplicationModel.DataTransfer, ContentType = WindowsRuntime]
                $asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } | Select-Object -First 1
                function Await($op, $t) { $task = $asTask.MakeGenericMethod($t).Invoke($null, @($op)); if (-not $task.Wait(5000)) { throw 'timed out' }; $task.Result }
                $h = Await ([Windows.ApplicationModel.DataTransfer.Clipboard]::GetHistoryItemsAsync()) ([Windows.ApplicationModel.DataTransfer.ClipboardHistoryItemsResult])
                if ("$($h.Status)" -ne 'Success') {
                    Record "clipboard history: Windows didn't let this script read it ($($h.Status)); check Win+V by hand" $null ([ordered]@{ status = "$($h.Status)" })
                } else {
                    $texts = @()
                    foreach ($it in $h.Items) { try { $texts += (Await ($it.Content.GetTextAsync()) ([string])) } catch {} }
                    $sawControl = $texts -contains $control
                    $sawABA = @($texts | Where-Object { $_ -eq $testPW -or $_ -like 'ABA clipboard self-test*' -or $_ -eq 'something you copied later' }).Count
                    if (-not $sawControl) {
                        Record 'clipboard history: the control copy is missing, so the check proves nothing; check Win+V by hand' $null ([ordered]@{ items = $texts.Count })
                    } else {
                        Record 'clipboard history: test password and self-test copies kept out (control copy present)' ($sawABA -eq 0) ([ordered]@{ items = $texts.Count; abaCopiesInHistory = $sawABA })
                    }
                }
            } catch {
                Record "clipboard history: couldn't be read here; check Win+V by hand" $null ([ordered]@{ error = "$_" })
            }
        }

        # --- Browser companion ---
        $r = Invoke-Aba @('vault', 'extension', 'install')
        $reg = [ordered]@{}
        foreach ($k in $hostKeys[0..2]) { $reg[$k] = if (Test-Path $k) { (Get-ItemProperty $k).'(default)' } else { $null } }
        $manOK = $true
        foreach ($v in $reg.Values) {
            if (-not $v -or -not (Test-Path $v)) { $manOK = $false; continue }
            $mj = Get-Content $v -Raw | ConvertFrom-Json
            if ($mj.path -ne $Aba -or $mj.name -ne 'com.abetterantivirus.companion' -or $mj.type -ne 'stdio') { $manOK = $false }
        }
        Record 'companion: registered for Chrome, Edge and Firefox (HKCU, no admin), manifests point at this aba.exe' ($r.Code -eq 0 -and $manOK) ([ordered]@{ keys = $reg })

        # Talk to the host as a browser does: length-prefixed JSON on stdin/stdout.
        function Invoke-Host($origin, [object[]]$msgs) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $Aba
            $psi.Arguments = "$origin --parent-window=0"
            $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
            $p = [System.Diagnostics.Process]::Start($psi)
            $in = $p.StandardInput.BaseStream
            foreach ($msg in $msgs) {
                $b = [Text.Encoding]::UTF8.GetBytes(($msg | ConvertTo-Json -Compress -Depth 5))
                $in.Write([BitConverter]::GetBytes([uint32]$b.Length), 0, 4); $in.Write($b, 0, $b.Length)
            }
            $in.Close()
            $ms = New-Object IO.MemoryStream
            $p.StandardOutput.BaseStream.CopyTo($ms)
            $p.WaitForExit(10000) | Out-Null
            $all = $ms.ToArray(); $i = 0; $replies = @()
            while ($i + 4 -le $all.Length) {
                $n = [BitConverter]::ToUInt32($all, $i); $i += 4
                $replies += ([Text.Encoding]::UTF8.GetString($all, $i, $n) | ConvertFrom-Json); $i += $n
            }
            ,$replies
        }
        function Mac($keyHex, $id, $ts, $body) {
            $k = [byte[]]::new($keyHex.Length / 2); for ($i = 0; $i -lt $k.Length; $i++) { $k[$i] = [Convert]::ToByte($keyHex.Substring(2 * $i, 2), 16) }
            $h = New-Object Security.Cryptography.HMACSHA256 (, $k)
            -join ($h.ComputeHash([Text.Encoding]::UTF8.GetBytes("aba-offer`n$id`n$ts`n$body")) | ForEach-Object { $_.ToString('x2') })
        }
        $chrome = 'chrome-extension://dhjimklfagfilddnnjcpbnblljggbaci/'
        $hello = (Invoke-Host $chrome @(@{ type = 'hello' }))[0]
        $other = (Invoke-Host 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/' @(@{ type = 'hello' }))[0]
        Record 'companion: the host answers the ABA extension, and refuses another extension' ($hello.ok -and $hello.vault -and -not $other.ok) ([ordered]@{ hello = $hello; otherExtension = $other.error })

        $wrong = (Invoke-Host $chrome @(@{ type = 'pair'; code = 'WRNG-WRNG-WRNG' }))[0]
        $code = [regex]::Match((Invoke-Aba @('vault', 'extension', 'pair')).Text, '[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}').Value
        $paired = (Invoke-Host $chrome @(@{ type = 'pair'; code = $code }))[0]
        $again = (Invoke-Host $chrome @(@{ type = 'pair'; code = $code }))[0]
        Record 'companion: pairing (wrong code refused, right code pairs once)' (-not $wrong.ok -and $paired.ok -and $paired.key.Length -eq 64 -and -not $again.ok) $null

        $ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $oid = [guid]::NewGuid().ToString('N')
        $body = '{"kind":"new","url":"https://companion.example/signup","username":"eval@companion.example","password":"Eval-offer-pass-7781","browser":"chrome"}'
        $offer = @{ type = 'offer'; id = $oid; ts = $ts; body = $body; mac = (Mac $paired.key $oid $ts $body) }
        $first = (Invoke-Host $chrome @($offer))[0]
        $replay = (Invoke-Host $chrome @($offer))[0]
        $forged = (Invoke-Host $chrome @(@{ type = 'offer'; id = [guid]::NewGuid().ToString('N'); ts = $ts; body = $body; mac = ('0' * 64) }))[0]
        $oldTs = $ts - 5 * 60 * 1000; $oid2 = [guid]::NewGuid().ToString('N')
        $stale = (Invoke-Host $chrome @(@{ type = 'offer'; id = $oid2; ts = $oldTs; body = $body; mac = (Mac $paired.key $oid2 $oldTs $body) }))[0]
        $trav = (Invoke-Host $chrome @(@{ type = 'offer'; id = '..\..\..\x'; ts = $ts; body = $body; mac = (Mac $paired.key '..\..\..\x' $ts $body) }))[0]
        Record 'companion: signed offer accepted; replayed, forged, stale and path-traversal ones refused' ($first.ok -and -not $replay.ok -and -not $forged.ok -and -not $stale.ok -and -not $trav.ok) ([ordered]@{ replay = $replay.error; forged = $forged.error; stale = $stale.error; traversal = $trav.error })

        $inboxFiles = @(Get-ChildItem (Join-Path $vdir 'inbox') -Filter *.offer)
        $plain = @($inboxFiles | Where-Object { (Get-Content $_.FullName -Raw) -match 'Eval-offer-pass|companion\.example' }).Count
        Record 'companion: the offer waits encrypted (no plaintext in the inbox)' ($inboxFiles.Count -eq 1 -and $plain -eq 0) $null
        $r = Invoke-Aba @('vault', 'inbox') @($m, 's')
        $r2 = Invoke-Aba @('vault', 'list') @($m)
        $replay2 = (Invoke-Host $chrome @($offer))[0]
        Record 'companion: approved in aba vault inbox, becomes a login; replay after approval refused' ($r2.Text -match 'companion\.example' -and $r2.Text -match 'from extension: chrome' -and -not $replay2.ok) $null
        # The same sign-up again (a duplicate account).
        $oid3 = [guid]::NewGuid().ToString('N'); $ts3 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $body3 = $body -replace 'Eval-offer-pass-7781', 'Eval-offer-pass-9902'
        (Invoke-Host $chrome @(@{ type = 'offer'; id = $oid3; ts = $ts3; body = $body3; mac = (Mac $paired.key $oid3 $ts3 $body3) })) | Out-Null
        $r = Invoke-Aba @('vault', 'inbox') @($m, 'r')
        Record 'companion: a sign-up for an account already in the vault is flagged as such' ($r.Text -match 'already have a login for this account') ([ordered]@{ output = @($r.Text -split "`n" | Where-Object { $_ -match 'already|replace' }) })

        $r = Invoke-Aba @('vault', 'extension', 'uninstall')
        $gone = -not @($hostKeys[0..2] | Where-Object { Test-Path $_ }).Count
        Record 'companion: uninstall removes the registrations' ($r.Code -eq 0 -and $gone) $null

        # --- Optional: the extension in a real browser ---
        if ($BrowserE2E) {
            if (-not $Browser -or -not (Test-Path $Browser)) { throw '-BrowserE2E needs -Browser <path to chrome.exe of Chrome for Testing>' }
            $node = (Get-Command node -ErrorAction SilentlyContinue)
            if (-not $node) { throw '-BrowserE2E needs Node.js and Playwright (npm i -g playwright)' }
            Push-Location $repo
            try {
                $go = Get-Command go -ErrorAction SilentlyContinue
                if ($go) { & go run ./scripts/extension | Out-Null }
                $ext = Join-Path $vt 'ext'
                Copy-Item 'extension\dist\chromium' $ext -Recurse
                $mf = Get-Content "$ext\manifest.json" -Raw | ConvertFrom-Json
                $mf | Add-Member -NotePropertyName host_permissions -NotePropertyValue $mf.optional_host_permissions
                [IO.File]::WriteAllText("$ext\manifest.json", ($mf | ConvertTo-Json -Depth 5))   # no BOM
                Remove-Item "$vdir\*" -Recurse -Force
                Invoke-Aba @('vault', 'init') @('correct horse battery staple 9', 'correct horse battery staple 9') | Out-Null
                Invoke-Aba @('vault', 'extension', 'install') | Out-Null
                $man = (Get-ItemProperty $hostKeys[0]).'(default)'
                foreach ($k in $hostKeys[3..4]) { New-Item $k -Force | Out-Null; Set-ItemProperty $k -Name '(default)' -Value $man }
                $site = Start-Process node -ArgumentList 'extension\test\e2e\site.js' -PassThru -WindowStyle Hidden
                Start-Sleep -Seconds 1
                $env:NODE_PATH = (& npm root -g)
                $env:EXT_ID = 'dhjimklfagfilddnnjcpbnblljggbaci'; $env:EXT = $ext; $env:PROFILE = Join-Path $vt 'profile'; $env:ABA = $Aba; $env:CHROME = $Browser
                $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
                $out = & node extension\test\e2e\e2e.js 2>&1 | ForEach-Object { "$_" }
                $code = $LASTEXITCODE
                $ErrorActionPreference = $prev
                Stop-Process -Id $site.Id -Force -ErrorAction SilentlyContinue
                $ver = (Get-Item $Browser).VersionInfo.ProductVersion
                Record "extension end to end in $([IO.Path]::GetFileName((Split-Path $Browser))) $ver" ($code -eq 0) ([ordered]@{ checks = @($out | Where-Object { $_ -match 'PASS|FAIL' }) })
                foreach ($k in $hostKeys[3..4]) { Remove-Item $k -Force -ErrorAction SilentlyContinue }
                Invoke-Aba @('vault', 'extension', 'uninstall') | Out-Null
            } finally { Pop-Location }
        }
    } finally {
        $env:APPDATA = $saved.APPDATA; $env:LOCALAPPDATA = $saved.LOCALAPPDATA
        foreach ($k in $hostKeys) {
            if ($hostsBefore.ContainsKey($k)) { New-Item $k -Force | Out-Null; Set-ItemProperty $k -Name '(default)' -Value $hostsBefore[$k] }
            elseif (Test-Path $k) { Remove-Item $k -Force -ErrorAction SilentlyContinue }
        }
        if ($null -eq $hadHistory) { Remove-ItemProperty $hk -Name EnableClipboardHistory -ErrorAction SilentlyContinue } else { Set-ItemProperty $hk -Name EnableClipboardHistory -Value $hadHistory }
        try { if ($clipBefore) { Set-Clipboard -Value $clipBefore } else { Set-Clipboard -Value ' ' } } catch {}
        Remove-Item $vt -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# --------------------------------------------------- Go tests on Windows (optional)
if ($GoTests) {
    $go = Get-Command go -ErrorAction SilentlyContinue
    if (-not $go) { Record 'go tests: skipped (Go not installed)' $null $null }
    else {
        Push-Location $repo
        # The tests write freshness records to LOCALAPPDATA: keep them out of the real one.
        $gt = Join-Path $env:TEMP ('aba-eval-go-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory $gt | Out-Null
        $savedLocal = $env:LOCALAPPDATA; $env:LOCALAPPDATA = $gt
        try {
            $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            $out = & go test -count=1 ./... 2>&1 | ForEach-Object { "$_" }
            $code = $LASTEXITCODE
            $ErrorActionPreference = $prev
            $env:LOCALAPPDATA = $savedLocal
            Record 'go test ./... on Windows' ($code -eq 0) ([ordered]@{ go = (& go version); failed = @($out | Where-Object { $_ -match '^(FAIL|---|panic)' }); packagesOK = @($out | Where-Object { $_ -match '^ok' }).Count })
        } finally { $env:LOCALAPPDATA = $savedLocal; Remove-Item $gt -Recurse -Force -ErrorAction SilentlyContinue; Pop-Location }
    }
}

# --------------------------------------------------- idle again, and results
if ($Part -in 'all', 'protection') { Record 'idle after: service CPU and memory over 60 s' $null (Sample-Service 60) }

$dir = Join-Path $repo 'docs\eval'
if (-not (Test-Path $dir)) { $dir = $PSScriptRoot }
$out = Join-Path $dir "windows-$(Get-Date -Format yyyy-MM-dd-HHmm)-$Part.json"
$results | ConvertTo-Json -Depth 8 | Set-Content $out -Encoding UTF8
$fails = @($results.scenarios | Where-Object { $_.ok -eq $false }).Count
Write-Host ""
Write-Host "$(@($results.scenarios | Where-Object { $_.ok -eq $true }).Count) passed, $fails failed, $(@($results.scenarios | Where-Object { $null -eq $_.ok }).Count) informational. Results: $out"
if ($fails) { exit 1 }
