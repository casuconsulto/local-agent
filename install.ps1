# local-agent installer (windows), phase 2b.2. pure ascii on purpose:
# powershell 5.1 reads bom-less scripts as ansi and chokes on utf-8 dashes.
#
# what it does, idempotently:
#   - creates %ProgramData%\local-agent (config, audit, trash)
#   - copies local-agent.exe there
#   - generates the bearer token on first install (shown once; only its
#     sha256 hash is stored in config.json)
#   - locks the config acl to SYSTEM, Administrators, and the service
#   - registers the "local-agent" windows service running as the virtual
#     service account NT SERVICE\local-agent, grants it modify on the
#     allow roots (phase 2a write tools act inside granted scopes there;
#     the grant gate is agent policy, the acl is the outer wall), starts
#     it, and health-checks it on loopback
#   - records profile_root in config (oz's profile, not the service
#     account's) so diagnose suspects resolve against the right tree
#   - prints the tailscale serve command and vault registration details
#
# it does NOT expose anything to the network. the agent binds 127.0.0.1
# only; tailscale serve is a separate, manual step printed at the end.
#
# run from an elevated powershell:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
#
# re-running upgrades the exe in place and preserves config, token, audit,
# and approvers.json (pinned phone-approval passkeys, phase 2b).
# upgrade from phase 1: stop service, replace exe, record profile_root,
# widen allow-root acls from read to modify, restart. token is NOT rotated
# unless -RotateToken; live grants do not survive the restart (by design,
# grants are memory-only and restart returns to R).
# phase 2b: config ensure also generates the relay key (phone-approval
# mailbox credential) into config when missing and prints it once so the
# relay server can be configured with it. it is not an approval credential:
# approvals are passkey signatures the agent verifies itself. enroll a key
# after install with: local-agent.exe approve enroll --name phone
# phase 2b.2 signed self-update: this elevated install is the bootstrap.
# it grants the service modify on local-agent.exe itself and creates the
# updates staging dir with the same acl, so a phone-approved update can
# rename-swap the exe and restart via the service failure actions below.
# config.json stays read-only for the service; update never touches it.
# every update after this one can be approved from the phone.
# phase 3.5 ssh grant: this elevated install is also the one-time
# sshd setup. windows sshd StrictModes refuses an authorized_keys
# writable by the agent service account, and AuthorizedKeysCommand
# is unsupported on windows openssh, so the agent writes grant lines
# to its managed file (acl: service modify, oz read) and a SYSTEM
# sync service (local-agent-ssh-sync, same exe) validates each line
# strictly and copies it to a trusted file under ProgramData\ssh
# (acl: SYSTEM + Administrators only) that sshd actually reads.
# records ssh_user + managed dir + sshd path in config, inserts a
# marked Match User block BEFORE the default Match Group
# administrators block in sshd_config (sshd first-obtained
# AuthorizedKeysFile wins; after it, only administrators keys are
# consulted and the grant key is denied - device-proven
# 2026-12-21) naming oz's own
# keys, the trusted file, and administrators keys. sets sshd,
# sync, and local-agent autostart explicitly, verifies, starts
# sshd. the
# agent itself never edits sshd_config at runtime. re-running is
# idempotent: the marked block is replaced in place, everything
# else in sshd_config is preserved, and a timestamped backup is
# kept whenever the file actually changes. -SkipSsh skips all of
# it (health then reports ssh unavailable, proposals refuse).

param(
    [string]$ExePath = (Join-Path $PSScriptRoot "local-agent.exe"),
    [string]$InstallDir = (Join-Path $env:ProgramData "local-agent"),
    [int]$Port = 47832,
    [string[]]$AllowRoot = @(),
    [switch]$RotateToken,
    [switch]$SkipStart,
    [string]$SshUser = $env:USERNAME,
    [switch]$SkipSsh,
    [switch]$SkipVaultPrompt
)

$ErrorActionPreference = "Stop"
$ServiceName = "local-agent"
$ServiceAccount = "NT SERVICE\local-agent"
$DestExe = Join-Path $InstallDir "local-agent.exe"
$ConfigPath = Join-Path $InstallDir "config.json"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run this from an elevated powershell (right-click, run as administrator)"
}
if (-not (Test-Path $ExePath)) {
    throw "exe not found: $ExePath (build it or pass -ExePath)"
}

$ExistingConfig = Test-Path $ConfigPath
if ($AllowRoot.Count -eq 0 -and $ExistingConfig) {
    # upgrade: acl the roots the config actually names, not the defaults
    try {
        $cfgJson = Get-Content $ConfigPath -Raw | ConvertFrom-Json
        if ($cfgJson.allow_roots) { $AllowRoot = @($cfgJson.allow_roots) }
    } catch {
        Write-Warning "could not parse existing config for allow roots; falling back to defaults"
    }
}
if ($AllowRoot.Count -eq 0) {
    foreach ($name in @("Downloads", "Documents", "Desktop")) {
        $candidate = Join-Path $env:USERPROFILE $name
        if (Test-Path $candidate) { $AllowRoot += $candidate }
    }
}
Write-Host "install dir : $InstallDir"
Write-Host "allow roots : $($AllowRoot -join ', ')"
Write-Host "port        : $Port (loopback only)"

# stop existing services before replacing the exe. the ssh sync
# service runs the same exe, so leaving it up locks the file and
# Copy-Item fails (proven on rerun, dec 21 2026).
$svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
$SyncName = "local-agent-ssh-sync"
$syncSvc = Get-Service $SyncName -ErrorAction SilentlyContinue
$syncWasRunning = $syncSvc -and $syncSvc.Status -ne "Stopped"
# vault-prompt helper runs the same exe in oz's session; stop it
# too or Copy-Item locks. the logon task restarts it below.
Get-Process local-agent -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $DestExe } |
    Stop-Process -Force -ErrorAction SilentlyContinue
foreach ($name in @($SyncName, $ServiceName)) {
    $s = Get-Service $name -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne "Stopped") {
        Write-Host "stopping existing service $name..."
        Stop-Service $name -Force
        $s.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "trash") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "updates") | Out-Null
if ((Resolve-Path $ExePath).Path -ne $DestExe) {
    Copy-Item $ExePath $DestExe -Force
}

# token: generate on first install, rotate only when asked, else preserve.
# the token is printed by the exe exactly once; config stores only its hash.
if (-not (Test-Path $ConfigPath)) {
    Write-Host ""
    Write-Host "=== first install: generating token ==="
    $genArgs = @("token", "generate", "--config", $ConfigPath, "--port", $Port, "--profile-root", $env:USERPROFILE)
    foreach ($root in $AllowRoot) { $genArgs += @("--allow-root", $root) }
    & $DestExe @genArgs
    if ($LASTEXITCODE -ne 0) { throw "token generate failed" }
    Write-Host "=== copy the token above into the vault registration; it is not stored anywhere ==="
    Write-Host ""
} elseif ($RotateToken) {
    Write-Host ""
    Write-Host "=== rotating token (old token dies on service restart) ==="
    & $DestExe token rotate --config $ConfigPath
    if ($LASTEXITCODE -ne 0) { throw "token rotate failed" }
    Write-Host ""
} else {
    Write-Host "existing config preserved (use -RotateToken to replace the token)"
}
# config ensure on every path (first install, rotate, upgrade): records
# profile_root if the config predates it, generates the phase 2b relay
# key when missing (printed once, configure the relay with it). token,
# allow roots, audit settings, and approvers.json are untouched.
$SshManagedDir = Join-Path $InstallDir "ssh"
if ($ExistingConfig) {
    try {
        $cfgJson2 = Get-Content $ConfigPath -Raw | ConvertFrom-Json
        if ($cfgJson2.ssh_managed_dir) { $SshManagedDir = $cfgJson2.ssh_managed_dir }
        if ($cfgJson2.ssh_user -and -not $PSBoundParameters.ContainsKey("SshUser")) { $SshUser = $cfgJson2.ssh_user }
    } catch {
        Write-Warning "could not parse existing config for ssh settings; using defaults"
    }
}
$SshdExe = Join-Path $env:SystemRoot "System32\OpenSSH\sshd.exe"
$ensureArgs = @("config", "ensure", "--config", $ConfigPath, "--profile-root", $env:USERPROFILE)
if (-not $SkipSsh) {
    $SshTrustedFile = Join-Path $env:ProgramData "ssh\local-agent_authorized_keys"
    $ensureArgs += @("--ssh-user", $SshUser, "--ssh-managed-dir", $SshManagedDir, "--ssh-trusted-file", $SshTrustedFile)
    if (Test-Path $SshdExe) { $ensureArgs += @("--ssh-sshd-path", $SshdExe) }
}
# vault fill prompt (phase 4): pin the vault identity key into
# config if absent, fetched over https from the vault itself.
# prompts refuse until pinned; the fingerprint is printed so oz
# can eyeball it against the vault identity endpoint.
if (-not $SkipVaultPrompt) {
    $pinned = $null
    try {
        $cfgJson3 = Get-Content $ConfigPath -Raw | ConvertFrom-Json
        $pinned = $cfgJson3.vault_identity_pubkey_spki_b64
    } catch { }
    if (-not $pinned) {
        try {
            $identity = Invoke-RestMethod -Uri "https://vault.casuconsulto.click/api/identity" -TimeoutSec 10
            if ($identity.identity_pubkey_spki_b64) {
                $pinned = $identity.identity_pubkey_spki_b64
                $ensureArgs += @("--vault-identity-pubkey", $pinned)
            }
        } catch {
            Write-Warning "could not fetch vault identity; vault fill prompts will refuse until pinned"
        }
    }
    if ($pinned) {
        $sha = [Security.Cryptography.SHA256]::Create()
        $fp = [BitConverter]::ToString($sha.ComputeHash([Convert]::FromBase64String($pinned))).Replace("-", "").ToLower()
        Write-Host "vault identity pinned: sha256 $fp"
    }
}
& $DestExe @ensureArgs
if ($LASTEXITCODE -ne 0) { throw "config ensure failed" }
# logon task: the agent-owned fill window helper in oz's session
# (the service is session 0 and cannot show ui). limited rights,
# no stored password, restart on failure.
if (-not $SkipVaultPrompt) {
    $taskName = "local-agent-vault-prompt"
    $action = New-ScheduledTaskAction -Execute $DestExe -Argument "vault-prompt"
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -User $env:USERNAME -RunLevel Limited -Force | Out-Null
    Write-Host "vault-prompt helper task registered: $taskName (at logon, $env:USERNAME)"
    if (-not $SkipStart) {
        Start-ScheduledTask -TaskName $taskName
        Write-Host "vault-prompt helper started"
    }
}

# register or update the service FIRST: the virtual account
# NT SERVICE\local-agent has no sid to map until the service exists, so
# every icacls grant below fails with "no mapping between account names
# and security IDs" if it runs before registration (first install on
# oz's Lenovo, dec 15 2026). sc.exe options go as separate option/value
# args; combined "obj= NT SERVICE\..." strings break on the space in the
# account name (same incident). both shapes proven against a dummy
# service on the Lenovo before this fix landed.
$binPath = '"' + $DestExe + '" serve --config "' + $ConfigPath + '"'
if (-not $svc) {
    & sc.exe create $ServiceName binPath= $binPath start= auto obj= $ServiceAccount DisplayName= "local-agent (gated harness)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed" }
} else {
    & sc.exe config $ServiceName binPath= $binPath start= auto obj= $ServiceAccount | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe config failed" }
}
& sc.exe description $ServiceName "gated local harness: read-only by default, C/U/D only under narrow expiring grants (local cli or signed phone approval, phase 2b)" | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null

# acls: config dir readable/writable by the service (audit), config file
# read-only for the service, everything else SYSTEM + Administrators only.
& icacls $InstallDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "$ServiceAccount`:(OI)(CI)M" | Out-Null
& icacls $ConfigPath /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" "$ServiceAccount`:R" | Out-Null
# phase 2b.2: the exe's own acl, explicitly. the swap renames the running
# exe aside and renames the staged exe into place; that needs modify
# (incl. delete) on the exe file itself, and the exe was copied before
# the dir acl above was set, so do not rely on inheritance propagation.
# updates staging gets the same explicit grant. nothing else widens:
# config stays read-only, no scm rights are granted to the service
# account (the restart trigger is the failure actions, not sc start).
& icacls $DestExe /grant:r "SYSTEM:F" "Administrators:F" "$ServiceAccount`:M" | Out-Null
& icacls (Join-Path $InstallDir "updates") /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "$ServiceAccount`:(OI)(CI)M" | Out-Null

# phase 3.5 ssh setup (one-time elevated, idempotent). see header.
function Get-StartTypeText($name) {
    $qc = & sc.exe qc $name 2>$null | Out-String
    if ($qc -match "START_TYPE\s+:\s+\d+\s+(\S+)") { return $Matches[1] }
    return "unknown"
}
if (-not $SkipSsh) {
    $SshManagedFile = Join-Path $SshManagedDir "authorized_keys"
    New-Item -ItemType Directory -Force -Path $SshManagedDir | Out-Null
    if (-not (Test-Path $SshManagedFile)) {
        New-Item -ItemType File -Path $SshManagedFile | Out-Null
    }
    # acl: service modify (agent writes grant lines), oz read,
    # SYSTEM + Administrators full. inheritance flags on the dir
    # so the agent's temp-file-and-rename rewrite of the managed
    # file keeps the same acl.
    & icacls $SshManagedDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "$ServiceAccount`:(OI)(CI)M" "$SshUser`:(OI)(CI)RX" | Out-Null
    & icacls $SshManagedFile /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" "$ServiceAccount`:M" "$SshUser`:R" | Out-Null
    Write-Host "ssh managed authorized_keys: $SshManagedFile (service modify, $SshUser read)"
    New-Item -ItemType Directory -Force -Path (Split-Path $SshTrustedFile) | Out-Null
    if (-not (Test-Path $SshTrustedFile)) { New-Item -ItemType File -Path $SshTrustedFile | Out-Null }
    & icacls $SshTrustedFile /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null
    Write-Host "ssh trusted authorized_keys: $SshTrustedFile (SYSTEM + Administrators only)"
    $syncBin = "`"$DestExe`" ssh-sync --source `"$SshManagedFile`" --dest `"$SshTrustedFile`""
    if (Get-Service $SyncName -ErrorAction SilentlyContinue) {
        & sc.exe config $SyncName binPath= $syncBin start= auto obj= LocalSystem | Out-Null
    } else {
        & sc.exe create $SyncName binPath= $syncBin start= auto obj= LocalSystem | Out-Null
    }
    & sc.exe failure $SyncName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
    Start-Service $SyncName
    Write-Host "ssh sync service: $((Get-Service $SyncName).Status), start type $(Get-StartTypeText $SyncName)"

    $sshdSvc = Get-Service sshd -ErrorAction SilentlyContinue
    $SshdConfig = Join-Path $env:ProgramData "ssh\sshd_config"
    if (-not $sshdSvc) {
        Write-Warning "sshd service not found: OpenSSH Server is not installed. ssh grants will report unavailable until it is (Settings > Optional features > OpenSSH Server), then re-run this installer."
    } elseif (-not (Test-Path $SshdConfig)) {
        Write-Warning "sshd_config not found at $SshdConfig; skipping the Match block. ssh grants will report unavailable."
    } else {
        $lines = [System.IO.File]::ReadAllLines($SshdConfig)
        # strip any previous marked block (idempotent replace)
        $kept = @()
        $inBlock = $false
        foreach ($line in $lines) {
            if ($line -match "^# BEGIN local-agent ssh grant") { $inBlock = $true; continue }
            if ($line -match "^# END local-agent ssh grant") { $inBlock = $false; continue }
            if (-not $inBlock) { $kept += $line }
        }
        # preserve oz's existing key files: a global AuthorizedKeysFile
        # if one is set, else the windows default; plus the
        # administrators file when it is referenced in the config or
        # the ssh user is an administrator (break-glass stays first).
        $keyFiles = @(".ssh/authorized_keys")
        $seenMatch = $false
        foreach ($line in $kept) {
            if ($line -match "^\s*Match\s") { $seenMatch = $true }
            if (-not $seenMatch -and $line -match "^\s*AuthorizedKeysFile\s+(.+)$") {
                $keyFiles = @($Matches[1] -split "\s+" | ForEach-Object { $_.Trim('"') } | Where-Object { $_ })
                break
            }
        }
        $adminKeys = "__PROGRAMDATA__/ssh/administrators_authorized_keys"
        $isAdmin = $false
        if ($SshUser -eq $env:USERNAME) {
            $isAdmin = [bool]((whoami /groups) -match "S-1-5-32-544")
        }
        if (($kept -join "`n") -match "administrators_authorized_keys" -or $isAdmin) {
            if ($keyFiles -notcontains $adminKeys) { $keyFiles += $adminKeys }
        }
        if ($keyFiles.Count -eq 0) { $keyFiles = @(".ssh/authorized_keys") }
        $managedFwd = $SshTrustedFile -replace "\\", "/"
        if ($keyFiles -notcontains $managedFwd) {
            # trusted file goes second, right after oz's own, so
            # break-glass keys stay authoritative (spec section 5)
            $keyFiles = @($keyFiles[0], $managedFwd) + @($keyFiles | Select-Object -Skip 1)
        }
        $quoted = ($keyFiles | ForEach-Object { '"' + $_ + '"' }) -join " "
        $block = @(
            "# BEGIN local-agent ssh grant (phase 3.5) - managed by install.ps1, do not edit",
            "Match User $SshUser",
            "    AuthorizedKeysFile $quoted",
            "Match all",
            "# END local-agent ssh grant (phase 3.5)"
        )
        # insert BEFORE the default Match Group administrators
        # block: sshd first-obtained AuthorizedKeysFile wins, so
        # after it only administrators_authorized_keys is consulted
        # for an admin user and the grant key is denied
        # (device-proven 2026-12-21; v0.5.1 appended at end and
        # the drill key was refused). no administrators block:
        # append at end. Match all inside our block restores
        # global scope before the administrators block.
        $adminIdx = -1
        for ($i = 0; $i -lt $kept.Count; $i++) {
            if ($kept[$i] -match "^\s*Match\s+Group\s+administrators\b") { $adminIdx = $i; break }
        }
        if ($adminIdx -ge 0) {
            $newLines = @($kept[0..($adminIdx - 1)]) + $block + @($kept[$adminIdx..($kept.Count - 1)])
            if ($adminIdx -eq 0) { $newLines = $block + @($kept) }
        } else {
            $newLines = @($kept) + $block
        }
        $newText = ($newLines -join "`r`n") + "`r`n"
        $configChanged = (($lines -join "`n") -ne ($newLines -join "`n"))
        if ($configChanged) {
            $backup = $SshdConfig + ".local-agent-backup-" + (Get-Date -Format "yyyyMMdd-HHmmss")
            Copy-Item $SshdConfig $backup
            [System.IO.File]::WriteAllText($SshdConfig, $newText, (New-Object System.Text.UTF8Encoding($false)))
            Write-Host "sshd_config: marked Match User $SshUser block written (backup: $backup)"
            if (Test-Path $SshdExe) {
                & $SshdExe -t -f $SshdConfig
                if ($LASTEXITCODE -ne 0) {
                    # if the backup fails -t too, the failure
                    # pre-exists our block (missing host keys on a
                    # never-started sshd is the usual cause): keep
                    # the block, warn, and let service start sort
                    # host keys out. only a failure we introduced
                    # restores and throws.
                    & $SshdExe -t -f $backup
                    if ($LASTEXITCODE -ne 0) {
                        Write-Warning "sshd -t fails on the pre-existing config too (host keys?); keeping the Match block. sshd start below is the real test."
                    } else {
                        Copy-Item $backup $SshdConfig -Force
                        throw "sshd -t rejected the updated sshd_config; restored backup $backup"
                    }
                } else {
                    Write-Host "sshd_config validated with sshd -t"
                }
            }
        } else {
            Write-Host "sshd_config: marked Match block already current, unchanged"
        }
        if (($kept -join "`n") -match "(?m)^\s*PubkeyAuthentication\s+no") {
            Write-Warning "sshd_config sets PubkeyAuthentication no; ssh grants cannot authenticate until that changes (left untouched)."
        }
        # autostart explicitly, then verify; start/restart to apply.
        & sc.exe config sshd start= auto | Out-Null
        $sshdStart = Get-StartTypeText "sshd"
        Write-Host "sshd autostart: $sshdStart (want AUTO_START)"
        if ($sshdStart -ne "AUTO_START") {
            Write-Warning "sshd autostart is $sshdStart, not AUTO_START; check the sshd service manually."
        }
        $sshdSvc = Get-Service sshd
        if ($configChanged -and $sshdSvc.Status -eq "Running") {
            Write-Host "restarting sshd to apply sshd_config (existing ssh sessions will drop)..."
            Restart-Service sshd -Force
        } elseif ($sshdSvc.Status -ne "Running") {
            Write-Host "starting sshd..."
            Start-Service sshd
        }
        $sshdSvc = Get-Service sshd
        Write-Host "sshd service: $($sshdSvc.Status), start type $sshdStart"
    }
}
# local-agent autostart is set by sc.exe config above (start=
# auto); verify and say so, same as sshd.
$agentStart = Get-StartTypeText $ServiceName
Write-Host "local-agent autostart: $agentStart (want AUTO_START)"
if ($agentStart -ne "AUTO_START") {
    Write-Warning "local-agent autostart is $agentStart, not AUTO_START; check the service manually."
}

# the virtual service account needs modify on the allow roots: phase 2a
# write tools create/update/delete inside granted scopes there. this is
# the outer wall; the grant gate (verbs, paths, expiry, confirm, audit)
# is what keeps the agent itself from writing without oz issuing a grant.
# inheritance flags only, no recursive rewrite of existing file acls.
foreach ($root in $AllowRoot) {
    & icacls $root /grant "$ServiceAccount`:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "could not grant service modify on $root; writes there will refuse until fixed"
    }
}
Write-Host "note: diagnose disk_suspects locations outside the allow roots may"
Write-Host "under-report sizes until the service account can read them. that is"
Write-Host "the dedicated-account containment working as designed; grant narrowly."
Write-Host "profile-relative suspects now resolve against profile_root in config"
Write-Host "(your profile), not the service account profile."

if ($SkipSsh -and $syncWasRunning -and -not $SkipStart) {
    Start-Service $SyncName
    Write-Host "ssh sync service restarted: $((Get-Service $SyncName).Status)"
}
if (-not $SkipStart) {
    Start-Service $ServiceName
    $healthy = $false
    foreach ($i in 1..20) {
        try {
            $health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/healthz" -TimeoutSec 2
            if ($health.status -eq "ok") { $healthy = $true; break }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if ($healthy) {
        Write-Host "service up: mode $($health.mode), version $($health.version), node $($health.node)"
    } else {
        Write-Warning "service started but healthz did not answer; check: Get-Service $ServiceName; $InstallDir\audit.jsonl"
    }
}

Write-Host ""
Write-Host "=== next steps (manual, in this order) ==="
Write-Host "1. expose tailnet-only https (never funnel; funnel is public):"
Write-Host "     tailscale serve --bg http://127.0.0.1:$Port"
Write-Host "2. give tacitus the token from first install for vault registration:"
Write-Host "     provider: local-agent   host: <node>.<tailnet>.ts.net"
Write-Host "     endpoint: https://<node>.<tailnet>.ts.net/mcp   auth: bearer, Authorization header"
Write-Host "3. verify the audit chain any time:"
Write-Host "     $DestExe audit verify --config $ConfigPath"
Write-Host "4. issue a grant when tacitus needs writes (elevated powershell;"
Write-Host "   the admin token file is administrators-only by acl):"
Write-Host "     $DestExe grant --verbs D --path <scratch-dir> --ttl 5m --reason 'drill'"
Write-Host "     $DestExe grants"
Write-Host "     $DestExe revoke-all"
Write-Host "5. enroll your phone passkey for approvals (elevated powershell):"
Write-Host "     $DestExe approve enroll --name phone"
Write-Host "     $DestExe approve list"
Write-Host "self-update: tacitus proposes a release, you approve version + hashes"
Write-Host "             on the phone; the agent swaps under helper supervision"
Write-Host "             and rolls back if the new binary fails health. manual"
Write-Host "             upgrade via this installer always remains available."
Write-Host "ssh grants: tacitus proposes an ephemeral key + purpose + ttl,"
Write-Host "             you approve the full shell on the phone; the key"
Write-Host "             dies at expiry/revoke and sessions are killed."
Write-Host "             verify any time: service_list name=sshd (start_type"
Write-Host "             automatic), health (ssh_available true)."
Write-Host "kill switch: $DestExe revoke-all  (grants die, agent back to R)"
Write-Host "             Stop-Service $ServiceName  (and: tailscale serve --https=443 off)"
Write-Host "uninstall: Stop-Service $ServiceName; sc.exe delete $ServiceName; sc.exe delete local-agent-ssh-sync; Unregister-ScheduledTask local-agent-vault-prompt; tailscale serve --https=443 off"
Write-Host "           audit log and trash stay in $InstallDir unless you purge them yourself."
