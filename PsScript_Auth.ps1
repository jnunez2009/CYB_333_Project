
# =========================================================
# Project: DISA STIG Authentication GPO Audit
# Author: Jesse Nunez
# Version: 1.0
# Baseline: Windows 11 STIG V2R9
# Purpose: Audit Windows authentication security settings
# AI Assistance: OpenAI ChatGPT
# =========================================================

if ([Environment]::OSVersion.Platform -ne "Win32NT") {
    Write-Host "ERROR: This audit is Windows-only. Run this script in Windows PowerShell or PowerShell 7 on Windows." -ForegroundColor Red
    return
}

# Create report directory
$ReportFolder = Join-Path $PSScriptRoot "Reports"

New-Item -Path $ReportFolder -ItemType Directory -Force |
    Out-Null

$ReportPath = Join-Path $ReportFolder "Authentication_Audit.csv"
$PolicyFile = Join-Path $env:TEMP "STIG_$([guid]::NewGuid()).inf"

$ComputerName = $env:COMPUTERNAME
$AuditDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

Write-Host "Starting DISA STIG Authentication Audit" -ForegroundColor Cyan
Write-Host "Computer: $ComputerName"
Write-Host "Date: $AuditDate"

# Export merged Windows security policies
try {
    secedit.exe /export /mergedpolicy /cfg $PolicyFile /areas SECURITYPOLICY /quiet

    if ($LASTEXITCODE -ne 0 -or !(Test-Path $PolicyFile)) {
        throw "Security policy export failed."
    }

    $Policy = Get-Content $PolicyFile -ErrorAction Stop

}
catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
    return
}
finally {
    Remove-Item $PolicyFile -ErrorAction SilentlyContinue
}

# Function to retrieve individual security policy values
function Get-PolicyValue {
    param (
        [string]$Setting
    )

    $Line = $Policy | Where-Object {
        $_ -match "^\s*$([regex]::Escape($Setting))\s*="
    } | Select-Object -First 1

    if ($Line) {
        $Value = ($Line -split '=', 2)[1].Trim()
        $Number = 0

        if ([int]::TryParse($Value, [ref]$Number)) {
            return $Number
        }
    }

    return $null
}

# Function to evaluate each STIG requirement
function Test-STIGSetting {
    param (
        [string]$STIGID,
        [string]$Description,
        [string]$Setting,
        [string]$Requirement,
        [scriptblock]$Condition
    )

    $ActualValue = Get-PolicyValue -Setting $Setting

    if ($null -eq $ActualValue) {
        $Status = "REVIEW"
        $Color = "Yellow"
    }
    elseif (& $Condition $ActualValue) {
        $Status = "PASS"
        $Color = "Green"
    }
    else {
        $Status = "FAIL"
        $Color = "Red"
    }

    Write-Host "$STIGID - $Description : $Status" `
        -ForegroundColor $Color

    [PSCustomObject]@{
        ComputerName  = $ComputerName
        AuditDate     = $AuditDate
        STIGBaseline  = "Windows 11 V2R9"
        STIGID        = $STIGID
        Description   = $Description
        RequiredValue = $Requirement
        ActualValue   = $ActualValue
        Result        = $Status
    }
}

# =========================================================
# Authentication STIG Checks
# =========================================================

$Results = @(

    # Account lockout duration
    Test-STIGSetting `
        -STIGID "WN11-AC-000005" `
        -Description "Account Lockout Duration" `
        -Setting "LockoutDuration" `
        -Requirement "15 minutes or greater; or admin unlock" `
        -Condition { param($v) $v -ge 15 -or $v -eq -1 }

    # Failed logon attempts
    Test-STIGSetting `
        -STIGID "WN11-AC-000010" `
        -Description "Account Lockout Threshold" `
        -Setting "LockoutBadCount" `
        -Requirement "1-3 attempts" `
        -Condition { param($v) $v -ge 1 -and $v -le 3 }

    # Reset account lockout counter
    Test-STIGSetting `
        -STIGID "WN11-AC-000015" `
        -Description "Reset Lockout Counter" `
        -Setting "ResetLockoutCount" `
        -Requirement "15 minutes" `
        -Condition { param($v) $v -eq 15 }

    # Password history
    Test-STIGSetting `
        -STIGID "WN11-AC-000020" `
        -Description "Password History" `
        -Setting "PasswordHistorySize" `
        -Requirement "24 passwords" `
        -Condition { param($v) $v -ge 24 }

    # Maximum password age
    Test-STIGSetting `
        -STIGID "WN11-AC-000025" `
        -Description "Maximum Password Age" `
        -Setting "MaximumPasswordAge" `
        -Requirement "1-60 days" `
        -Condition { param($v) $v -ge 1 -and $v -le 60 }

    # Minimum password age
    Test-STIGSetting `
        -STIGID "WN11-AC-000030" `
        -Description "Minimum Password Age" `
        -Setting "MinimumPasswordAge" `
        -Requirement "At least 1 day" `
        -Condition { param($v) $v -ge 1 }

    # Minimum password length
    Test-STIGSetting `
        -STIGID "WN11-AC-000035" `
        -Description "Minimum Password Length" `
        -Setting "MinimumPasswordLength" `
        -Requirement "14 or more characters" `
        -Condition { param($v) $v -ge 14 }

    # Password complexity
    Test-STIGSetting `
        -STIGID "WN11-AC-000040" `
        -Description "Password Complexity" `
        -Setting "PasswordComplexity" `
        -Requirement "Enabled (1)" `
        -Condition { param($v) $v -eq 1 }

    # Reversible password encryption
    Test-STIGSetting `
        -STIGID "WN11-AC-000045" `
        -Description "Reversible Encryption" `
        -Setting "ClearTextPassword" `
        -Requirement "Disabled (0)" `
        -Condition { param($v) $v -eq 0 }
)

# Export audit results to CSV
$Results | Export-Csv -Path $ReportPath -NoTypeInformation

# Calculate audit results
$Passed = @($Results | Where-Object Result -eq "PASS").Count
$Failed = @($Results | Where-Object Result -eq "FAIL").Count
$Review = @($Results | Where-Object Result -eq "REVIEW").Count

# Display final audit summary
Write-Host "`n===================================="
Write-Host "DISA STIG AUDIT SUMMARY"
Write-Host "===================================="
Write-Host "Total Checks: $($Results.Count)"
Write-Host "Passed: $Passed" -ForegroundColor Green
Write-Host "Failed: $Failed" -ForegroundColor Red
Write-Host "Review Required: $Review" -ForegroundColor Yellow
Write-Host "Report Saved: $ReportPath" -ForegroundColor Cyan
Write-Host "===================================="
