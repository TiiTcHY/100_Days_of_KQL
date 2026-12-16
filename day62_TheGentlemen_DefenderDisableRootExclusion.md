# Name
- Gentlemen_DefenderDisableRootExclusion

# Description
- Identifies visible PowerShell command text containing both a request to disable real-time monitoring and an Add-MpPreference exclusion for the C-drive root. The two operations must be visible in the same process command line. Acronis documents the component actions. The combined-command form is corroborated by Microsoft's Phase 4 defence-evasion blob and is treated as a supporting-source extension.

# References
- https://www.acronis.com/en/tru/posts/the-gentlemen-a-closer-look-at-a-not-so-gentle-ransomware-as-a-service-operation/
- https://www.microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor/

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- The Gentlemen

# MITRE Techniques
- Defense Impairment
	- T1685 - Disable or Modify Tools

# Data Sources
- DeviceProcessEvents
	- 

# Query
```
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe")
    or ProcessVersionInfoOriginalFileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_all ("DisableRealtimeMonitoring", "ExclusionPath")
| where ProcessCommandLine matches regex @"(?i)(?:^|[\s;|&{""'])Set-MpPreference[ \t]+(?:[^;\r\n|]*[ \t])?-DisableRealtimeMonitoring(?:\s+|:)\s*\$true(?:[\s;""'}]|$)"
| where ProcessCommandLine matches regex @"(?i)(?:^|[\s;|&{""'])Add-MpPreference[ \t]+(?:[^;\r\n|]*[ \t])?-ExclusionPath(?:\s+|:)\s*[""']?C:\\[""']?(?:[\s;,""'}]|$)"
| order by Timestamp desc
| project Timestamp, DeviceId, DeviceName, ReportId,
    AccountDomain, AccountName, AccountSid, FileName, FolderPath,
    ProcessId, ProcessCreationTime, ProcessCommandLine,
    ProcessVersionInfoOriginalFileName, SHA1,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessId, InitiatingProcessCreationTime,
    InitiatingProcessCommandLine, InitiatingProcessParentFileName```