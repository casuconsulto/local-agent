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

param(
    [string]$ExePath = (Join-Path $PSScriptRoot "local-agent.exe"),
    [string]$InstallDir = (Join-Path $env:ProgramData "local-agent"),
    [int]$Port = 47832,
    [string[]]$AllowRoot = @(),
    [switch]$RotateToken,
    [switch]$SkipStart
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

# stop an existing service before replacing the exe
$svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne "Stopped") {
    Write-Host "stopping existing service..."
    Stop-Service $ServiceName -Force
    $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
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
& $DestExe config ensure --config $ConfigPath --profile-root $env:USERPROFILE
if ($LASTEXITCODE -ne 0) { throw "config ensure failed" }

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
Write-Host "kill switch: $DestExe revoke-all  (grants die, agent back to R)"
Write-Host "             Stop-Service $ServiceName  (and: tailscale serve --https=443 off)"
Write-Host "uninstall: Stop-Service $ServiceName; sc.exe delete $ServiceName; tailscale serve --https=443 off"
Write-Host "           audit log and trash stay in $InstallDir unless you purge them yourself."
