
# =========================================================
# Project: DISA STIG Authentication Remediation
# Author: Jesse Nunez
# Version: 1.0
# Purpose: Apply authentication security settings
# AI Assistance: ChatGPT
# =========================================================

#Requires -RunAsAdministrator

$ErrorActionPreference = "Stop"

# Prevent changes on domain-joined computers
$Computer = Get-CimInstance Win32_ComputerSystem

if ($Computer.PartOfDomain) {
    Write-Host "ERROR: This script is intended for standalone test systems." -ForegroundColor Red
    exit 1
}

# Create working directory
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Folder = Join-Path $PSScriptRoot "Remediation\$Timestamp"

New-Item -Path $Folder -ItemType Directory -Force |
    Out-Null

# Define file locations
$BackupFile = Join-Path $Folder "SecurityPolicy_Backup.inf"
$ConfigFile = Join-Path $Folder "STIG_Authentication.inf"
$Database = Join-Path $Folder "STIG_Security.sdb"
$LogFile = Join-Path $Folder "Remediation.log"
$AfterFile = Join-Path $Folder "SecurityPolicy_After.inf"

Write-Host "====================================" -ForegroundColor Cyan
Write-Host "DISA STIG AUTHENTICATION REMEDIATION"
Write-Host "====================================" -ForegroundColor Cyan
Write-Host "Computer: $env:COMPUTERNAME"
Write-Host "Date: $(Get-Date)"

try {

    # Step 1: Back up existing security policies
    Write-Host "`nBacking up existing security policies..." -ForegroundColor Yellow

    secedit.exe /export /cfg $BackupFile /areas SECURITYPOLICY /quiet

    if ($LASTEXITCODE -ne 0 -or !(Test-Path $BackupFile)) {
        throw "Security policy backup failed."
    }

    Write-Host "Backup completed." -ForegroundColor Green

    # Step 2: Create security configuration template
    Write-Host "`nCreating STIG configuration template..." -ForegroundColor Yellow

    $SecurityTemplate = @'
[Unicode]
Unicode=yes

[Version]
signature="$CHICAGO$"
Revision=1

[System Access]
LockoutDuration = 15
LockoutBadCount = 3
ResetLockoutCount = 15
PasswordHistorySize = 24
MaximumPasswordAge = 60
MinimumPasswordAge = 1
MinimumPasswordLength = 14
PasswordComplexity = 1
ClearTextPassword = 0
'@

    # Save configuration template
    $SecurityTemplate | Set-Content -Path $ConfigFile -Encoding Unicode

    Write-Host "Configuration template created." -ForegroundColor Green

    # Step 3: Apply security configuration
    Write-Host "`nApplying STIG authentication settings..." -ForegroundColor Yellow

    secedit.exe /configure /db $Database /cfg $ConfigFile /overwrite /areas SECURITYPOLICY /log $LogFile /quiet

    if ($LASTEXITCODE -ne 0) {
        throw "Security configuration failed. Review $LogFile"
    }

    # Step 4: Export updated security policies
    Write-Host "`nExporting updated security policies..." -ForegroundColor Yellow

    secedit.exe /export /mergedpolicy /cfg $AfterFile /areas SECURITYPOLICY /quiet

    if ($LASTEXITCODE -ne 0 -or !(Test-Path $AfterFile)) {
        throw "Post-remediation policy export failed."
    }

    # Step 5: Display completion summary
    Write-Host "`n===================================="
    Write-Host "REMEDIATION COMMAND COMPLETED" -ForegroundColor Green
    Write-Host "===================================="

    Write-Host "Backup: $BackupFile"
    Write-Host "Configuration: $ConfigFile"
    Write-Host "Updated policy: $AfterFile"
    Write-Host "Remediation log: $LogFile"

    Write-Host "`nRun the authentication audit script again." -ForegroundColor Cyan

}
catch {

    Write-Host "`nREMEDIATION ERROR" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1

}
