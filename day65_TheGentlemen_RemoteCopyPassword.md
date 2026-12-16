# Name
- Gentlemen_RemoteCopyPassword

# Description
- Identifies PsExec or its 64-bit variant with a visible remote computer target, a copy flag and a subsequent --password option associated with the payload command text. This is a remote deployment lead rather than proof of execution on the destination. Acronis describes PsExec propagation. Microsoft's Phase 5.2 documents the copy flag and forwarded payload arguments; those details are a supporting-source extension.
 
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
- Execution
	- T1569.002 - Service Execution
- Lateral Movement
	- T1021.002 - SMB/Windows Admin Shares

# Data Sources
- DeviceProcessEvents
	- 

# Query
```
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName in~ ("psexec.exe", "psexec64.exe")
    or ProcessVersionInfoOriginalFileName in~ ("psexec.exe", "psexec64.exe")
| where ProcessCommandLine has "password"
| extend PsExecPrefix = extract(@"^(.*?)(?:\s)--password(?:\s+|=)", 1, ProcessCommandLine)
| where isnotempty(PsExecPrefix)
| where PsExecPrefix matches regex @"(?i)(?:^|\s)-c(?:\s|$)"
| extend RemoteTarget = extract(@"(?:^|\s)[""']?\\\\([A-Za-z0-9][A-Za-z0-9._-]*|\*)(?:[""']?(?:\s|$))", 1, PsExecPrefix)
| where isnotempty(RemoteTarget)
| order by Timestamp desc
| project Timestamp, DeviceId, DeviceName, ReportId,
    AccountDomain, AccountName, AccountSid, FileName, FolderPath,
    ProcessId, ProcessCreationTime, ProcessCommandLine, RemoteTarget,
    ProcessVersionInfoOriginalFileName, SHA1,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessId, InitiatingProcessCreationTime,
    InitiatingProcessCommandLine, InitiatingProcessParentFileName
```