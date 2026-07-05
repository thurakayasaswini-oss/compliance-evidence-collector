<#
.SYNOPSIS
  Compliance Evidence Collector - gathers point-in-time technical evidence from a
  Windows endpoint/server for ISO 27001 / Cyber Essentials audit readiness.
.DESCRIPTION
  Exports timestamped CSV/TXT evidence into an Evidence_<host>_<date> folder and
  writes a SHA256 manifest so integrity of the evidence pack can be demonstrated.
  Read-only: makes no changes to the system.
.NOTES
  Author : Yasaswini Thuraka (CISM) - Cyber Security Compliance & GRC Consultant
  Run as : Administrator recommended for complete results
#>

$ErrorActionPreference = 'Continue'
$stamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
$outDir = Join-Path (Get-Location) "Evidence_$($env:COMPUTERNAME)_$stamp"
New-Item -ItemType Directory -Path $outDir | Out-Null
Write-Host "Collecting evidence into $outDir" -ForegroundColor Cyan

# A.5.15 / A.8.2 - Access control: local users and administrators
Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet |
  Export-Csv "$outDir\local_users.csv" -NoTypeInformation
Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
  Select-Object Name,ObjectClass,PrincipalSource |
  Export-Csv "$outDir\local_administrators.csv" -NoTypeInformation

# A.8.5 - Secure authentication: password / lockout policy
net accounts | Out-File "$outDir\password_policy.txt"

# A.8.8 - Technical vulnerability management: installed updates
Get-HotFix | Select-Object HotFixID,Description,InstalledOn |
  Sort-Object InstalledOn -Descending |
  Export-Csv "$outDir\installed_updates.csv" -NoTypeInformation

# A.8.7 - Malware protection: Defender status (if present)
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  Get-MpComputerStatus |
    Select-Object AMRunningMode,AntivirusEnabled,AntivirusSignatureLastUpdated,RealTimeProtectionEnabled |
    Export-Csv "$outDir\defender_status.csv" -NoTypeInformation
}

# A.8.20/A.8.22 - Network security: firewall profiles and listening ports
Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction |
  Export-Csv "$outDir\firewall_profiles.csv" -NoTypeInformation
Get-NetTCPConnection -State Listen |
  Select-Object LocalAddress,LocalPort,OwningProcess |
  Export-Csv "$outDir\listening_ports.csv" -NoTypeInformation

# A.8.24 - Cryptography: BitLocker status (if present)
if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
  Get-BitLockerVolume | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionMethod |
    Export-Csv "$outDir\bitlocker_status.csv" -NoTypeInformation
}

# A.8.15 - Logging: state of key event logs
Get-WinEvent -ListLog Security,System,Application -ErrorAction SilentlyContinue |
  Select-Object LogName,IsEnabled,FileSize,RecordCount,LastWriteTime |
  Export-Csv "$outDir\event_log_state.csv" -NoTypeInformation

# A.8.19 - Installed software inventory
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
                 'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
  Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate |
  Sort-Object DisplayName -Unique |
  Export-Csv "$outDir\installed_software.csv" -NoTypeInformation

# System context
Get-ComputerInfo -Property CsName,OsName,OsVersion,OsBuildNumber,TimeZone |
  Export-Csv "$outDir\system_info.csv" -NoTypeInformation

# Integrity manifest (chain of custody)
Get-ChildItem $outDir -File | Get-FileHash -Algorithm SHA256 |
  Select-Object @{n='File';e={Split-Path $_.Path -Leaf}},Hash |
  Export-Csv "$outDir\_manifest_sha256.csv" -NoTypeInformation

Write-Host "Done. $((Get-ChildItem $outDir -File).Count) evidence files written." -ForegroundColor Green
