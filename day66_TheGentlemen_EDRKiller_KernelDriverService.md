# Name
- Gentlemen_EDRKiller_KernelDriverService

# Description
- Correlates a service ImagePath containing one of the two exact reported driver basenames with a Type=1 DWORD write to the same service key and endpoint within two minutes in either order. This is evidence of kernel-service configuration, not proof of driver loading, exploitation or security-process termination. Acronis documents both sample filenames and API-based kernel-service creation. The query does not assume sc.exe execution or generalise an actor-wide filename pattern.
 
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
- Persistence / Privilege Escalation
	- T1543.003 - Windows Service
- Defense Impairment
	- T1685 - Disable or Modify Tools

# Data Sources
- DeviceRegistryEvents
	- 

# Query
```
let Lookback = 7d;
let CorrelationWindow = 2m;
let KernelTypeWrites = DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "RegistryValueSet"
| where RegistryValueName =~ "Type"
| where RegistryValueType =~ "Dword"
| where RegistryValueData in~ ("1", "0x1", "0x00000001")
| where isnotempty(DeviceId)
| where RegistryKey has "Services"
| where RegistryKey matches regex @"(?i)^(?:HKEY_LOCAL_MACHINE|HKLM)\\SYSTEM\\(?:CurrentControlSet|ControlSet[0-9]{3})\\Services\\[^\\]+$"
| extend ServiceKey = tolower(replace_regex(RegistryKey, @"(?i)^(?:HKEY_LOCAL_MACHINE|HKLM)\\", ""))
| project DeviceId, ServiceKey, TypeWriteTime = Timestamp,
    TypeWriteReportId = ReportId, ServiceTypeData = RegistryValueData,
    ServiceTypeValueType = RegistryValueType,
    TypeWriterProcess = InitiatingProcessFileName,
    TypeWriterCommand = InitiatingProcessCommandLine;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "RegistryValueSet"
| where RegistryValueName =~ "ImagePath"
| where RegistryValueData has_any ("FC21F904", "94354C0F")
| where isnotempty(DeviceId)
| where RegistryKey has "Services"
| where RegistryKey matches regex @"(?i)^(?:HKEY_LOCAL_MACHINE|HKLM)\\SYSTEM\\(?:CurrentControlSet|ControlSet[0-9]{3})\\Services\\[^\\]+$"
| extend DriverBasename = extract(@"(?i)(?:^|[\\/])([^\\/]+\.sys)$", 1, trim(@"[\s""']+", RegistryValueData)),
    ServiceKey = tolower(replace_regex(RegistryKey, @"(?i)^(?:HKEY_LOCAL_MACHINE|HKLM)\\", ""))
| where DriverBasename in~ (
    "STProcessMonitorNew_clone_03_FC21F904.sys",
    "PhantomKiller_clone_04_94354C0F.sys"
    )
| join kind=inner (KernelTypeWrites) on DeviceId, ServiceKey
| where TypeWriteTime >= Timestamp - CorrelationWindow
| where TypeWriteTime <= Timestamp + CorrelationWindow
| extend TypeWriteDistance = iff(TypeWriteTime >= Timestamp, TypeWriteTime - Timestamp, Timestamp - TypeWriteTime)
| summarize arg_min(TypeWriteDistance, *) by DeviceId, Timestamp, ReportId
| order by Timestamp desc
| project Timestamp, DeviceId, DeviceName, ReportId,
    RegistryKey, RegistryValueName, RegistryValueData, DriverBasename,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessId, InitiatingProcessCreationTime,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    TypeWriteTime, TypeWriteReportId, TypeWriteDistance, ServiceTypeData, ServiceTypeValueType,
    TypeWriterProcess, TypeWriterCommand
```