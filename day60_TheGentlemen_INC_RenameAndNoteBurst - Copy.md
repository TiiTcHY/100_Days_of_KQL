# Name
- TheGentlemen_INC_RenameAndNoteBurst

# Description
- Identifies at least ten distinct renames to .INC and creation of INC-README.txt by the same process instance within a qualifying overlapping ten-minute window. This combination is consistent with INC ransomware artefacts but does not independently verify file-content encryption.

# References
- https://socradar.io/blog/inc-gentlemen-ransomware-ai-infrastructure/

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- The Gentlemen

# MITRE Techniques
- Impact
	- T1486 - Data Encrypted for Impact

# Data Sources
- DeviceFileEvents
	- 

# Query
```
let WindowStep = 5m;
let MinimumRenamedFiles = 10;
DeviceFileEvents
| where ActionType in ("FileRenamed", "FileCreated")
| where (
    ActionType == "FileRenamed"
    and FileName endswith ".INC"
    and isnotempty(PreviousFileName)
    and PreviousFileName !endswith ".INC"
    ) or (ActionType == "FileCreated" and FileName =~ "INC-README.txt")
| where isnotempty(DeviceId)
| where InitiatingProcessId > 0
| where isnotnull(InitiatingProcessCreationTime)
| extend FileIdentity = tolower(strcat(FolderPath, @"\", FileName)),
    WindowStarts = pack_array(bin(Timestamp, WindowStep), bin(Timestamp, WindowStep) - WindowStep)
| mv-expand WindowStart = WindowStarts to typeof(datetime)
| summarize RenamedFiles = dcountif(FileIdentity, ActionType == "FileRenamed"),
    NoteWrites = countif(ActionType == "FileCreated"),
    FirstEvent = min(Timestamp), LastEvent = max(Timestamp),
    ExampleFiles = make_set_if(FileName, ActionType == "FileRenamed", 10),
    NoteFolders = make_set_if(FolderPath, ActionType == "FileCreated", 10),
    (Timestamp, ReportId, DeviceName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName) = arg_max(
    Timestamp, ReportId, DeviceName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName)
    by DeviceId, InitiatingProcessId, InitiatingProcessCreationTime, WindowStart
| where RenamedFiles >= MinimumRenamedFiles
| where NoteWrites >= 1
| summarize arg_max(Timestamp, *) by DeviceId, InitiatingProcessId, InitiatingProcessCreationTime
| extend WindowEnd = WindowStart + WindowStep + WindowStep
| order by Timestamp desc
| project Timestamp, DeviceId, DeviceName, ReportId,
    WindowStart, WindowEnd, FirstEvent, LastEvent, RenamedFiles, NoteWrites,
    InitiatingProcessId, InitiatingProcessCreationTime,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName, ExampleFiles, NoteFolders
```