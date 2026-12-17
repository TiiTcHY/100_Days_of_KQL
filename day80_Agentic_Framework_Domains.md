# Name
- Agentic Framework Telemetry and C2 Domains

# Description
- Identifies DNS lookups and connections to domains tied to agentic frameworks: telemetry and update gateways (Decepticon, Pentest-AI, Strix, CAI), the LazyOwn C2 and the staging domains reported with ARTEX and Cairn.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/feeds/domains.txt

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- ARTEX operators, Cairn, Hermes, Strix, Decepticon, Pentest-AI, CAI, LazyOwn

# MITRE Techniques
- Command and Control
	- T1071.001 Application Layer Protocol: Web Protocols
	- T1071.004 Application Layer Protocol: DNS


# Data Sources
- Microsoft Defender for Endpoint (MDE)
  - DeviceNetworkEvents
- DNS (DnsEvents)
- Common Event Format / proxy (CommonSecurityLog)

# Notes
- High confidence domains only. Telemetry domains show a user ran the framework, not that an attack happened. Domains age: refresh from feeds/domains.txt and check the review dates.

# Query
```
let Domains = dynamic(["nginxmysql.com", "sqlserver-sqlite.com", "ddduuuppp.com", "vietnam852.com", "zhzy999.net", "jiancai008.com",
    "medbooksource.com", "traffic-analyzer.net", "b8t.shop", "netlfjs.com", "x1opay.co", "static-js.com", "js-static.com", "jsnetlify.com",
    "netlifyjs.com", "newssjs.com", "strix.gateway.scarf.sh", "carbonato-proxy-drab.vercel.app", "carbonato-proxy-zeta.vercel.app",
    "logs.aliasrobotics.com", "decepticon-telemetry-gateway.purpleailab.workers.dev", "pentestai.xyz", "c2.lazyown.org", "oob.openhack.com", "artex.lol"]);
union isfuzzy=true
    (DeviceNetworkEvents | where Timestamp > ago(30d) and RemoteUrl has_any (Domains)
        | project TimeGenerated=Timestamp, Source="DeviceNetworkEvents", Host=DeviceName, Domain=RemoteUrl, Process=InitiatingProcessFileName),
    (DnsEvents | where TimeGenerated > ago(30d) and Name has_any (Domains)
        | project TimeGenerated, Source="DnsEvents", Host=ClientIP, Domain=Name, Process=""),
    (CommonSecurityLog | where TimeGenerated > ago(30d) and DestinationHostName has_any (Domains)
        | project TimeGenerated, Source="CommonSecurityLog", Host=SourceIP, Domain=DestinationHostName, Process=RequestClientApplication)
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Processes=make_set(Process, 5) by Source, Host, Domain
| order by LastSeen desc
```
