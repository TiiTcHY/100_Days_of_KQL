# Name
- Agentic Framework IP Indicator Sweep (Watchlist)

# Description
- Sweeps network, proxy, sign-in and AWS logs for IP addresses reported against agentic frameworks (ARTEX operator infrastructure, proxy pools, exposed consoles). Uses one watchlist so the list can be refreshed without editing the query.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/feeds/sentinel-watchlist.csv

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Agentic attack frameworks with reported operator infrastructure

# MITRE Techniques
- Reconnaissance
	- T1595 Active Scanning

- Command and Control
	- T1071 Application Layer Protocol


# Data Sources
- Sentinel Watchlist (AGENTIC_IOCs)
  - DeviceNetworkEvents
- Common Event Format / proxy (CommonSecurityLog)
- Entra ID (SigninLogs)
- AWS (AWSCloudTrail)

# Notes
- Setup: upload feeds/sentinel-watchlist.csv from the source repository as a Sentinel watchlist with the alias AGENTIC_IOCs and the search key 'value'. Addresses are reassigned, so check the reported and review_by columns before acting on a match.

# Query
```
let IOC = _GetWatchlist('AGENTIC_IOCs')
    | where type in ("ipv4", "ipv6") and confidence in ("high", "medium")
    | project IP=tostring(SearchKey), framework, actor, confidence;
let IPList = toscalar(IOC | summarize make_list(IP));
union isfuzzy=true
    (DeviceNetworkEvents | where Timestamp > ago(30d) and RemoteIP in (IPList)
        | project TimeGenerated=Timestamp, Source="DeviceNetworkEvents", IP=RemoteIP, Detail=strcat(DeviceName, " ", InitiatingProcessFileName)),
    (CommonSecurityLog | where TimeGenerated > ago(30d) and (SourceIP in (IPList) or DestinationIP in (IPList))
        | project TimeGenerated, Source="CommonSecurityLog", IP=iff(SourceIP in (IPList), SourceIP, DestinationIP), Detail=RequestURL),
    (SigninLogs | where TimeGenerated > ago(30d) and IPAddress in (IPList)
        | project TimeGenerated, Source="SigninLogs", IP=IPAddress, Detail=UserPrincipalName),
    (AWSCloudTrail | where TimeGenerated > ago(30d) and SourceIpAddress in (IPList)
        | project TimeGenerated, Source="AWSCloudTrail", IP=SourceIpAddress, Detail=strcat(EventName, " ", UserIdentityArn))
| join kind=leftouter IOC on IP
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Details=make_set(Detail, 10) by Source, IP, framework, actor, confidence
| order by LastSeen desc
```
