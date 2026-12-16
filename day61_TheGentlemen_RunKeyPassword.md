# Name
- Gentlemen_RunKeyPassword

# Description
- Identifies a Run-value write using the reported hive/value pairing: machine GupdateS or user GupdateU, with a distinct --password argument in the autorun data. This records a persistence configuration change; it does not establish subsequent execution. Acronis explicitly links the Run data to the executable and its original arguments. Microsoft corroborates the value names; the precise password conjunction retains single-source confidence.

# References
- https://www.acronis.com/en/tru/posts/the-gentlemen-a-closer-look-at-a-not-so-gentle-ransomware-as-a-service-operation/

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- The Gentlemen

# MITRE Techniques
- Persistence
	- T1547.001 - Registry Run Keys/Startup Folder

# Data Sources
- DeviceRegistryEvents
	- 

# Query
```
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "RegistryValueSet"
| where RegistryValueName in~ ("GupdateS", "GupdateU")
| where RegistryValueData has "password"
| where RegistryKey endswith @"\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
| where (
    RegistryValueName =~ "GupdateS"
    and RegistryKey matches regex @"(?i)^(?:HKEY_LOCAL_MACHINE|HKLM)\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run$"
    ) or (
    RegistryValueName =~ "GupdateU"
    and RegistryKey matches regex @"(?i)^(?:HKEY_CURRENT_USER|HKCU|(?:HKEY_USERS|HKU)\\S-1-[0-9]+(?:-[0-9]+){1,15})\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run$"
    )
| where RegistryValueData matches regex @"(?i)(?:^|[\s""'])--password(?:\s|=)"
| extend PersistenceScope = iff(RegistryValueName =~ "GupdateS", "Machine", "User")
| order by Timestamp desc
| project Timestamp, DeviceId, DeviceName, ReportId, PersistenceScope,
    RegistryKey, RegistryValueName, RegistryValueType, RegistryValueData,
    PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessCreationTime,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessAccountSid, InitiatingProcessSHA1
```