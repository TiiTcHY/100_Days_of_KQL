# Name
- Gentlemen_RenameNoteBurst

# Description
- Identifies at least ten distinct file destinations renamed by appending a nonempty suffix to their prior filenames, plus creation of README-GENTLEMEN.txt by the same process instance in a qualifying ten-minute window. The extension itself is not hardcoded. The design uses the documented rename-and-note behaviours. The event threshold and correlation windows are engineering choices, not source-reported timing.
 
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
- Impact
	- T1486 - Data Encrypted for Impact

# Data Sources
- DeviceFileEvents
	- 

# Query
```
let Lookback = 7d;
let WindowStep = 5m;
let MinimumRenamedFiles = 10;
let FileSetCap = 1000;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "FileRenamed"
    or (ActionType == "FileCreated" and FileName =~ "README-GENTLEMEN.txt")
| where isnotempty(DeviceId)
| where isnotempty(FolderPath)
| where InitiatingProcessId > 0
| where isnotnull(InitiatingProcessCreationTime)
| extend IsRename = ActionType == "FileRenamed"
    and isnotempty(PreviousFileName)
    and FileName startswith strcat(PreviousFileName, ".")
    and strlen(FileName) > strlen(PreviousFileName) + 1,
    IsNote = ActionType == "FileCreated" and FileName =~ "README-GENTLEMEN.txt"
| where IsRename or IsNote
| extend FileIdentity = tolower(strcat(FolderPath, @"\", FileName)),
    AppendedSuffix = iff(IsRename, substring(FileName, strlen(PreviousFileName)), ""),
    WindowStarts = pack_array(bin(Timestamp, WindowStep), bin(Timestamp, WindowStep) - WindowStep)
| mv-expand WindowStart = WindowStarts to typeof(datetime)
| summarize RenamedFileSet = make_set_if(FileIdentity, IsRename, FileSetCap),
    NoteWrites = countif(IsNote),
    FirstEvent = min(Timestamp), LastEvent = max(Timestamp),
    ExampleFiles = make_set_if(FileName, IsRename, 10),
    ExampleSuffixes = make_set_if(AppendedSuffix, IsRename, 10),
    NoteFolders = make_set_if(FolderPath, IsNote, 10),
    (Timestamp, ReportId, DeviceName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName) = arg_max(
    Timestamp, ReportId, DeviceName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName)
    by DeviceId, InitiatingProcessId, InitiatingProcessCreationTime, WindowStart
| extend RenamedFilesLowerBound = array_length(RenamedFileSet)
| where RenamedFilesLowerBound >= MinimumRenamedFiles
| where NoteWrites >= 1
| project-away RenamedFileSet
| summarize arg_max(Timestamp, *) by DeviceId, InitiatingProcessId, InitiatingProcessCreationTime
| extend WindowEnd = WindowStart + WindowStep + WindowStep
| order by Timestamp desc
| project Timestamp, DeviceId, DeviceName, ReportId,
    WindowStart, WindowEnd, FirstEvent, LastEvent, RenamedFilesLowerBound, NoteWrites,
    InitiatingProcessId, InitiatingProcessCreationTime,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName, ExampleFiles, ExampleSuffixes, NoteFolders
```