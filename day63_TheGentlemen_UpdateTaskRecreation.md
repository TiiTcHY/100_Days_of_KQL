# Name
- Gentlemen_UpdateTaskRecreation

# Description
- Identifies local schtasks requests that delete UpdateSystem or UpdateUser and recreate the same task with an ONSTART trigger within five minutes, on the same endpoint under the same account SID. The nearest preceding delete request is retained. Acronis and Microsoft document this sequence. No password requirement is imposed on the task action because the screenshots do not establish one.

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
- Persistence / Execution
	- T1053.005 - Scheduled Task

# Data Sources
- DeviceProcessEvents
	- 

# Query
```
let Lookback = 7d;
let SequenceWindow = 5m;
let TaskActionPattern = @"(?i)(?:^|\s)/tr\s+(""(?:\\.|[^""\\])*""|\S+)(?:\s|$)";
let TaskRequests = materialize(
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName =~ "schtasks.exe" or ProcessVersionInfoOriginalFileName =~ "schtasks.exe"
| where isnotempty(DeviceId) and isnotempty(AccountSid)
| where ProcessCommandLine has_any ("UpdateSystem", "UpdateUser")
| where ProcessCommandLine has_any ("Create", "Delete")
| extend TaskAction = extract(TaskActionPattern, 1, ProcessCommandLine),
    TaskOptions = replace_regex(ProcessCommandLine, TaskActionPattern, " /TR <action> ")
| where not(TaskOptions matches regex @"(?i)(?:^|\s)/s(?:\s|$)")
| extend TaskNameToken = extract(@"(?i)(?:^|\s)/tn\s+(""[^""]+""|\S+)(?:\s|$)", 1, TaskOptions),
    TaskOperation = tolower(extract(@"(?i)(?:^|\s)/(create|delete)(?:\s|$)", 1, TaskOptions)),
    ScheduleToken = extract(@"(?i)(?:^|\s)/sc\s+(""[^""]+""|\S+)(?:\s|$)", 1, TaskOptions)
| extend TaskName = tolower(trim(@"""", TaskNameToken)),
    Schedule = tolower(trim(@"""", ScheduleToken))
| where TaskName in ("updatesystem", "updateuser", @"\updatesystem", @"\updateuser")
| extend TaskName = replace_regex(TaskName, @"^\\", "")
| where TaskOperation == "delete" or (TaskOperation == "create" and Schedule == "onstart" and isnotempty(TaskAction))
| project Timestamp, DeviceId, DeviceName, ReportId, AccountSid, AccountDomain,
    AccountName, FileName, FolderPath, ProcessId, ProcessCreationTime,
    ProcessCommandLine, ProcessVersionInfoOriginalFileName, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessId, InitiatingProcessCreationTime,
    TaskName, TaskOperation, TaskAction, Schedule
);
let DeleteRequests = TaskRequests
| where TaskOperation == "delete"
| project DeviceId, AccountSid, TaskName, DeleteRequestTime = Timestamp,
    DeleteRequestReportId = ReportId, DeleteCommand = ProcessCommandLine,
    DeleteProcessId = ProcessId, DeleteProcessCreationTime = ProcessCreationTime,
    DeleteParentFileName = InitiatingProcessFileName;
TaskRequests
| where TaskOperation == "create"
| join kind=inner (DeleteRequests) on DeviceId, AccountSid, TaskName
| where DeleteRequestTime <= Timestamp
| where Timestamp <= DeleteRequestTime + SequenceWindow
| summarize arg_max(DeleteRequestTime, *) by DeviceId, Timestamp, ReportId, ProcessId
| extend SequenceDelay = Timestamp - DeleteRequestTime
| order by Timestamp desc
| project Timestamp, DeviceId, DeviceName, ReportId, TaskName, Schedule, TaskAction,
    AccountDomain, AccountName, AccountSid, FileName, FolderPath,
    ProcessId, ProcessCreationTime, ProcessCommandLine,
    ProcessVersionInfoOriginalFileName, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessId, InitiatingProcessCreationTime,
    DeleteRequestTime, DeleteRequestReportId, SequenceDelay, DeleteCommand,
    DeleteProcessId, DeleteProcessCreationTime, DeleteParentFileName
```