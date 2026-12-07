
# =========================================================
# Project: DISA STIG Authentication GPO Audit
# Author: Jesse Nunez
# Version: 1.1
# Baseline: Windows 11 STIG V2R9
# Purpose: Audit Windows authentication security settings
# AI Assistance: OpenAI ChatGPT
# =========================================================

#Requires -RunAsAdministrator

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

# Export Windows security policies (local on standalone computers)
$script:PolicyValues = @{}
try {
    $Computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $ExportArgs = @('/export', '/cfg', $PolicyFile, '/areas', 'SECURITYPOLICY')
    if ($Computer.PartOfDomain) { $ExportArgs += '/mergedpolicy' }
    & secedit.exe @ExportArgs | Out-Host
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $PolicyFile)) {
        throw "Security policy export failed (exit code $LASTEXITCODE)."
    }
    $InSystemAccess = $false
    foreach ($Line in (Get-Content -LiteralPath $PolicyFile -ErrorAction Stop)) {
        if ($Line -match '^\s*\[([^\]]+)\]\s*$') {
            $InSystemAccess = ($Matches[1] -eq 'System Access')
            continue
        }
        if ($InSystemAccess -and $Line -match '^\s*([^=]+?)\s*=\s*(.*?)\s*$') {
            $Key = $Matches[1].Trim()
            $RawValue = $Matches[2].Trim()
            $Number = 0
            if ([int]::TryParse($RawValue, [ref]$Number)) {
                $script:PolicyValues[$Key] = $Number
            }
        }
    }
    Write-Host "Numeric account policy values collected: $($script:PolicyValues.Count)"
    if ($script:PolicyValues.Count -eq 0) {
        Write-Warning 'No numeric System Access settings were exported. Inspect the diagnostic INF file.'
    }
    $DiagnosticPath = Join-Path $ReportFolder 'SecurityPolicy_Diagnostic.inf'
    Copy-Item -LiteralPath $PolicyFile -Destination $DiagnosticPath -Force -ErrorAction Stop
    Write-Host "Diagnostic export: $DiagnosticPath"
}
catch {
    Write-Error "Policy collection failed: $_"
    return
}
finally {
    Remove-Item -LiteralPath $PolicyFile -ErrorAction SilentlyContinue
}

# Retrieve individual security policy values from the parsed export
function Get-PolicyValue {
    param ([string]$Setting)
    if ($script:PolicyValues.ContainsKey($Setting)) {
        return $script:PolicyValues[$Setting]
    }
    Write-Warning "Missing or nonnumeric policy setting: $Setting"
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

    Write-Host "$STIGID - $Description : $Status (Actual: $ActualValue)" `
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
