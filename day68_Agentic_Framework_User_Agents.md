# Name
- Agentic Offensive Framework User Agents

# Description
- Identifies user agents that name an agentic pentest or attack framework (ARTEX, HexStrike, CyberStrikeAI, RedAmon, Decepticon, Vigilo and others) in web, proxy, sign-in and AWS logs. One merged list replaces the per-framework hunts.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/feeds/user_agents.txt
- https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Agentic attack frameworks (ARTEX, HexStrike, CyberStrikeAI, RedAmon, Decepticon, NeuroSploit and others)

# MITRE Techniques
- Reconnaissance
	- T1595.002 Active Scanning: Vulnerability Scanning

- Initial Access
	- T1190 Exploit Public-Facing Application


# Data Sources
- Common Event Format / proxy (CommonSecurityLog)
- IIS (W3CIISLog)
- Azure App Service (AppServiceHTTPLogs)
- Application Gateway (AGWAccessLogs)
- Entra ID (SigninLogs)
- AWS (AWSCloudTrail)

# Notes
- Several frameworks let the operator change the user agent, so a miss does not clear a source. Review the tokens against your own estate. A match is either an authorised test or an attacker, so check the engagement list.

# Query
```
let Window = 14d;
let AgentUAs = dynamic(["artex", "antifox", "scopeweaver", "spa-api-recon", "CyberStrikeAI", "HexStrike", "RedAmon", "xalgorix",
    "pentestswarm", "Decepticon", "NyxStrike", "NeuroSploit", "Vigilo-Greybox", "Vigilo-Preflight", "PentestCopilot", "pentest-ai",
    "ptai-api-discovery", "LazyOwn", "LAzyOwnRedTeam", "ARIA-X", "Mitsu", "BlitzStrike", "Clearwing", "numasec", "pentest-harness",
    "deepseek-harness", "agentic-bug-hunter", "Bug-Bounty-Research", "waf-response-analyzer", "Cybermes", "pentesterflow", "PensarBot",
    "pensar-apex", "Guardian-CLI", "clpz-", "CLPZ-", "raptor-sca", "raptor-nvd", "RAPTOR Security Scanner", "Intigriti-MCP",
    "HackerX WebRequestFramework", "Nebula-Terminal", "Nebula/3 knowledge-source", "0security", "aiscan", "cyber-harness",
    "Security-HTTP-Framework", "Security-BrowserAgent", "Compatible Exploit", "vibe-pentest", "commonhuman-core", "pentestcode",
    "ReconProbe", "cve-env"]);
union isfuzzy=true
    (CommonSecurityLog
        | where TimeGenerated > ago(Window) and RequestClientApplication has_any (AgentUAs)
        | project TimeGenerated, Source="CommonSecurityLog", SrcIP=SourceIP, Target=DestinationHostName, UserAgent=RequestClientApplication, Detail=RequestURL),
    (W3CIISLog
        | where TimeGenerated > ago(Window)
        | extend UA = replace_string(csUserAgent, "+", " ")
        | where UA has_any (AgentUAs)
        | project TimeGenerated, Source="W3CIISLog", SrcIP=cIP, Target=csHost, UserAgent=UA, Detail=csUriStem),
    (AppServiceHTTPLogs
        | where TimeGenerated > ago(Window) and UserAgent has_any (AgentUAs)
        | project TimeGenerated, Source="AppServiceHTTPLogs", SrcIP=CIp, Target=CsHost, UserAgent, Detail=CsUriStem),
    (AGWAccessLogs
        | where TimeGenerated > ago(Window) and UserAgent has_any (AgentUAs)
        | project TimeGenerated, Source="AGWAccessLogs", SrcIP=ClientIp, Target=Host, UserAgent, Detail=RequestUri),
    (SigninLogs
        | where TimeGenerated > ago(Window) and UserAgent has_any (AgentUAs)
        | project TimeGenerated, Source="SigninLogs", SrcIP=IPAddress, Target=AppDisplayName, UserAgent, Detail=UserPrincipalName),
    (AWSCloudTrail
        | where TimeGenerated > ago(Window) and UserAgent has_any (AgentUAs)
        | project TimeGenerated, Source="AWSCloudTrail", SrcIP=SourceIpAddress, Target=EventSource, UserAgent, Detail=EventName)
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Targets=make_set(Target, 5), Samples=make_set(Detail, 5)
    by Source, SrcIP, UserAgent
| order by Events desc
```
