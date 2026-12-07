# Automated DISA STIG Authentication GPO Audit

**Author:** Jesse Nunez  
**Version:** 1.1  
**Status:** Initial development — testing pending  
**Language:** PowerShell

## Project Overview

This project uses PowerShell to automate the assessment of Windows authentication security policies against selected Defense Information Systems Agency (DISA) Security Technical Implementation Guide (STIG) requirements. The project demonstrates how cybersecurity automation can reduce manual assessments, identify security configuration deficiencies, and support continuous monitoring.

The script collects Windows security policy settings, compares them against predefined assessment criteria, and exports the results to a CSV report. GitHub is used for source code management, documentation, and version control.

## Project Objectives

- Automate Windows password and account lockout policy assessments.
- Identify settings that do not meet the selected DISA STIG baseline.
- Generate repeatable PASS, FAIL, and REVIEW assessment results.
- Export security assessment evidence to a CSV file.
- Support NIST SP 800-53 security control assessments and continuous monitoring.

## Tools and Requirements

- Windows 11 test system
- Windows PowerShell 5.1
- Python 3 and Jupyter Notebook (optional, for the walkthrough)
- Visual Studio Code with the Microsoft PowerShell extension (recommended)
- Local administrator privileges
- Git and GitHub for version control

## DISA STIG Security Checks

The initial script uses the following working Windows 11 STIG V2R9 baseline. Validate the criteria against the approved STIG revision before operational use.

| STIG ID | Security setting | Assessment criterion |
|---|---|---|
| WN11-AC-000005 | Account lockout duration | 15 minutes or greater, or administrator unlock (-1 in the script) |
| WN11-AC-000010 | Account lockout threshold | 1–3 invalid attempts |
| WN11-AC-000015 | Reset account lockout counter | 15 minutes |
| WN11-AC-000020 | Password history | At least 24 passwords |
| WN11-AC-000025 | Maximum password age | 1–60 days |
| WN11-AC-000030 | Minimum password age | At least 1 day |
| WN11-AC-000035 | Minimum password length | At least 14 characters |
| WN11-AC-000040 | Password complexity | Enabled |
| WN11-AC-000045 | Reversible password encryption | Disabled |

## NIST SP 800-53 Control Mapping

| Control | Control name |
|---|---|
| AC-7 | Unsuccessful Logon Attempts |
| IA-2 | Identification and Authentication (Organizational Users) |
| IA-5 | Authenticator Management |
| IA-5(1) | Password-Based Authentication |
| CM-6 | Configuration Settings |
| CA-7 | Continuous Monitoring |

These are supporting control relationships, not evidence of complete NIST compliance.

## Project Structure

```text
STIG-Authentication-Audit/
├── PsScript_Audit_v1.1.ps1
├── PsScript_Remediation.ps1
├── CYB333_Authentication_Audit.ipynb
├── README.md
├── .gitignore
├── Reports/                     # Generated audit outputs (gitignored)
└── Remediation/                 # Timestamped backups and logs (gitignored)
```

## Running the Audit

1. Open the project folder in Visual Studio Code.
2. Open a PowerShell terminal with administrator privileges on an authorized Windows test system.
3. Navigate to the project directory.
4. Run the following command:

```powershell
.\PsScript_Audit_v1.1.ps1
```

Audit v1.1 requires an elevated PowerShell session and uses `secedit.exe` to export local policy on standalone computers or merged policy on domain-joined computers. It evaluates the exported values without changing security policies. It writes `Reports/Authentication_Audit.csv` and `Reports/SecurityPolicy_Diagnostic.inf`.

## Optional Remediation

`PsScript_Remediation.ps1` applies the authentication settings from the working baseline. **It changes Windows security policy.** Review the script and get appropriate authorization before use. It requires an elevated PowerShell session and refuses to run on a domain-joined computer; use it only on an authorized, standalone test VM. It backs up the current policy and saves its configuration, log, and post-change export under `Remediation/<timestamp>/`. After remediation, run the audit again and review the new report.

## Notebook Walkthrough

Open `CYB333_Authentication_Audit.ipynb` in Jupyter Notebook or Visual Studio Code with the Jupyter extension. The notebook uses a standard Python 3 kernel to explain audit v1.1, check prerequisites, launch the audit on Windows, and summarize the CSV report. Its separate remediation cell is opt-in and requires typing a confirmation phrase; it does not run remediation automatically.

Audit and remediation cells are intentionally skipped on macOS because the scripts require Windows and `secedit.exe`. On Windows, run Jupyter with the permissions required by the selected script. Review the notebook's baseline limitations and protect generated files before sharing them.

## Reporting

The audit displays assessment results in the terminal and generates `Reports/Authentication_Audit.csv`. Each record contains the computer name, assessment date, STIG baseline, STIG ID, description, required value, actual value, and result. It also retains `Reports/SecurityPolicy_Diagnostic.inf` to help investigate missing or nonnumeric values.

- **PASS:** The retrieved setting meets the scripted assessment criterion.
- **FAIL:** The retrieved setting does not meet the scripted assessment criterion.
- **REVIEW:** The setting could not be retrieved or interpreted and requires manual verification.

Example output (simulated, not actual test results):

```text
Total Checks: 9
Passed: 6
Failed: 3
Review Required: 0
```

## Testing and Validation

Testing will be conducted on an authorized Windows test system. Results will be manually compared with Windows security policy settings using `secpol.msc`. Applied computer GPOs can be reviewed using `gpresult /scope computer /r`.

Planned tests include compliant settings, noncompliant settings, unavailable policy values, CSV generation, and policy export errors. No tests have been completed or verified as part of this README.

## Limitations

Version 1.1 assesses local security policy on standalone computers and merged policy on domain-joined computers. It does not directly enumerate every Active Directory GPO, identify the source GPO for each setting, or evaluate fine-grained domain password policies. The nine checks do not establish full DISA STIG or NIST compliance. The audit, remediation, and working baseline require validation before production use.

Generated reports, diagnostic exports, and remediation backups may reveal internal system information and should not be committed to a public repository. `Reports/` and `Remediation/` are excluded in `.gitignore`.

## Future Improvements

- Direct Active Directory GPO auditing.
- Kerberos, NTLM, and interactive logon security checks.
- Smart card and PKI authentication assessments.
- Additional DISA STIG and NIST control mappings.
- HTML reporting and multi-system assessments.

## Version History

| Version | Description |
|---|---|
| 1.1 | Audits local or merged policy, retains a diagnostic INF export, and includes a separate opt-in remediation script. Validate both scripts and baseline before operational use. |

## AI Usage Statement

ChatGPT was used to assist with initial PowerShell script development, security assessment criteria, and project documentation (OpenAI, 2026). All AI-generated code and assessment criteria will be reviewed, tested, and validated before operational use.

## References

Microsoft. (n.d.). *Secedit export*. Microsoft Learn. https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit-export

National Institute of Standards and Technology. (2020). *Security and privacy controls for information systems and organizations* (NIST Special Publication 800-53, Rev. 5). https://doi.org/10.6028/NIST.SP.800-53r5

OpenAI. (2026). *ChatGPT* [Large language model]. https://chatgpt.com/

Tenable. (n.d.). *DISA Microsoft Windows 11 STIG v2r9*. https://www.tenable.com/audits/DISA_STIG_Microsoft_Windows_11_v2r9
