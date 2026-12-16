# Name
- Gentlemen_GPODefenderPolicy

# Description
- Identifies a visible Set-GPRegistryValue statement targeting the Defender policy key with DisableAntiSpyware as a DWORD value of 1. This is a GPO configuration request, not a confirmed local registry change or successfully applied policy. The key, value name, type and value are visible in Acronis's Group Policy screenshot.
 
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
	- T1484.001 - Group Policy Modification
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
| where ProcessCommandLine has_all ("GPRegistryValue", "DisableAntiSpyware")
| extend PolicyStatement = extract(@"(?i)(?:^|[\s;|&{""'])Set-GPRegistryValue(\s+[^;\r\n|]*)", 1, ProcessCommandLine)
| where isnotempty(PolicyStatement)
| where PolicyStatement matches regex @"(?i)(?:^|\s)-Key\s+[""']?(?:HKLM|HKEY_LOCAL_MACHINE)\\Software\\Policies\\Microsoft\\Windows Defender[""']?(?:\s|$)"
| where PolicyStatement matches regex @"(?i)(?:^|\s)-ValueName\s+[""']?DisableAntiSpyware[""']?(?:\s|$)"
| where PolicyStatement matches regex @"(?i)(?:^|\s)-Type\s+[""']?DWord[""']?(?:\s|$)"
| where PolicyStatement matches regex @"(?i)(?:^|\s)-Value\s+[""']?(?:1|0x0*1)[""']?(?:[\s""'}]|$)"
| where not(PolicyStatement matches regex @"(?i)(?:^|\s)-WhatIf(?:\s|:|$)")
| order by Timestamp desc
| project Timestamp, DeviceId, DeviceName, ReportId,
    AccountDomain, AccountName, AccountSid, FileName, FolderPath,
    ProcessId, ProcessCreationTime, ProcessCommandLine, PolicyStatement,
    ProcessVersionInfoOriginalFileName, SHA1,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessId, InitiatingProcessCreationTime,
    InitiatingProcessCommandLine
```