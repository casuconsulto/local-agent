# local-agent full system audit - read only, pure ascii
# run via ssh once phase 0 is up: powershell -ExecutionPolicy Bypass -File audit.ps1
# prints sections to stdout; makes no changes.

$ErrorActionPreference = 'SilentlyContinue'

function Section($name) { Write-Output ""; Write-Output "=== $name ===" }
function SizeGB($path) {
  if (-not (Test-Path $path)) { return }
  $s = (Get-ChildItem $path -Recurse -Force -File -ErrorAction SilentlyContinue |
        Measure-Object Length -Sum).Sum
  "{0,9:N2} GB  {1}" -f ($s/1GB), $path
}

Section "system"
Get-CimInstance Win32_OperatingSystem |
  Select-Object Caption, Version, BuildNumber, LastBootUpTime, TotalVisibleMemorySize, FreePhysicalMemory |
  Format-List
Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, TotalPhysicalMemory | Format-List
Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors | Format-List
"user: $env:USERNAME  computer: $env:COMPUTERNAME"

Section "volumes"
Get-Volume | Where-Object DriveLetter |
  Select-Object DriveLetter, FileSystemLabel, FileSystem,
    @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}},
    @{n='FreeGB';e={[math]::Round($_.SizeRemaining/1GB,2)}} | Format-Table -AutoSize
Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus,
  @{n='SizeGB';e={[math]::Round($_.Size/1GB,0)}} | Format-Table -AutoSize

Section "profile top level"
Get-ChildItem $env:USERPROFILE -Force -Directory | ForEach-Object {
  $s = (Get-ChildItem $_.FullName -Recurse -Force -File -ErrorAction SilentlyContinue |
        Measure-Object Length -Sum).Sum
  [pscustomobject]@{ GB = [math]::Round($s/1GB,2); Path = $_.FullName }
} | Sort-Object GB -Descending | Select-Object -First 20 | Format-Table -AutoSize

Section "disk suspects"
@(
  "$env:USERPROFILE\Downloads",
  "$env:USERPROFILE\.ollama",
  "$env:USERPROFILE\.lmstudio",
  "$env:USERPROFILE\.cache",
  "$env:LOCALAPPDATA\Temp",
  "$env:LOCALAPPDATA\Google\DriveFS",
  "$env:LOCALAPPDATA\Docker",
  "$env:LOCALAPPDATA\Packages",
  "C:\Windows\Temp",
  "C:\Windows\SoftwareDistribution\Download",
  "C:\Windows\Logs",
  "C:\`$Recycle.Bin",
  "C:\ProgramData"
) | ForEach-Object { SizeGB $_ }
Get-ChildItem C:\hiberfil.sys,C:\pagefile.sys,C:\swapfile.sys,C:\Windows\MEMORY.DMP -Force |
  Select-Object Name, @{n='GB';e={[math]::Round($_.Length/1GB,2)}} | Format-Table -AutoSize

Section "recent large files (3 days, over 500mb, profile)"
Get-ChildItem $env:USERPROFILE -Recurse -Force -File -ErrorAction SilentlyContinue |
  Where-Object { $_.Length -gt 500MB -and $_.LastWriteTime -gt (Get-Date).AddDays(-3) } |
  Sort-Object Length -Descending | Select-Object -First 20 `
    @{n='GB';e={[math]::Round($_.Length/1GB,2)}}, LastWriteTime, FullName | Format-Table -AutoSize

Section "vhdx images"
Get-ChildItem $env:LOCALAPPDATA -Recurse -Force -File -Filter *.vhdx -ErrorAction SilentlyContinue |
  Sort-Object Length -Descending | Select-Object -First 10 `
    @{n='GB';e={[math]::Round($_.Length/1GB,2)}}, FullName | Format-Table -AutoSize

Section "top processes by memory"
Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 15 `
  ProcessName, Id, @{n='MB';e={[math]::Round($_.WorkingSet64/1MB,0)}},
  @{n='CPU_s';e={[math]::Round($_.CPU,0)}} | Format-Table -AutoSize

Section "startup"
Get-CimInstance Win32_StartupCommand | Select-Object Name, Location, Command | Format-Table -AutoSize

Section "services auto-start running"
Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -eq 'Running' } |
  Select-Object Name, DisplayName | Sort-Object Name | Format-Table -AutoSize

Section "scheduled tasks (non-microsoft, enabled)"
Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' } |
  Select-Object TaskName, TaskPath, State | Format-Table -AutoSize

Section "listening ports"
Get-NetTCPConnection -State Listen |
  Select-Object LocalAddress, LocalPort, OwningProcess,
    @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} |
  Sort-Object LocalPort | Format-Table -AutoSize

Section "installed programs (registry)"
$uninstall = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
Get-ItemProperty $uninstall | Where-Object DisplayName |
  Select-Object DisplayName, DisplayVersion, Publisher,
    @{n='SizeMB';e={if ($_.EstimatedSize) {[math]::Round($_.EstimatedSize/1024,0)}}} |
  Sort-Object DisplayName | Format-Table -AutoSize

Section "windows update"
Get-Service wuauserv, BITS, UsoSvc | Select-Object Name, Status, StartType | Format-Table -AutoSize
$hotfix = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5
$hotfix | Select-Object HotFixID, Description, InstalledOn | Format-Table -AutoSize

Section "defender and firewall"
Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled,
  AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime | Format-List
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction | Format-Table -AutoSize

Section "event log errors (7 days, top sources)"
Get-WinEvent -FilterHashtable @{LogName='System','Application'; Level=1,2;
  StartTime=(Get-Date).AddDays(-7)} -MaxEvents 2000 |
  Group-Object ProviderName | Sort-Object Count -Descending |
  Select-Object -First 15 Count, Name | Format-Table -AutoSize

Section "problem devices"
Get-PnpDevice | Where-Object Status -ne 'OK' |
  Select-Object Status, Class, FriendlyName | Format-Table -AutoSize

Section "battery"
Get-CimInstance Win32_Battery | Select-Object Name, EstimatedChargeRemaining, BatteryStatus | Format-List
powercfg /batteryreport /output "$env:TEMP\battery-report.html" | Out-Null
if (Test-Path "$env:TEMP\battery-report.html") { "battery report: $env:TEMP\battery-report.html" }

Section "network"
Get-NetAdapter | Where-Object Status -eq 'Up' |
  Select-Object Name, InterfaceDescription, LinkSpeed | Format-Table -AutoSize
if (Get-Command tailscale -ErrorAction SilentlyContinue) { tailscale status }

Section "wsl"
if (Get-Command wsl -ErrorAction SilentlyContinue) { wsl --list --verbose }

Section "done"
"audit complete, read only, nothing changed"
