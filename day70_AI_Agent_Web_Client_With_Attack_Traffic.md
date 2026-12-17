# Name
- AI Coding Agent Page Reader Next to Attack Traffic

# Description
- Identifies a source address that reads your site with an AI agent's own fetch tool (Claude-User, QwenCode, KimiCLI, opencode, codex) and also sends scanner user agents or attack payloads. Either signal alone is common; both from one source is an AI agent attacking the host.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/03-ai-agent-page-reader-next-to-attack-traffic.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- AI agent CLIs (Claude Code, Qwen Code, Kimi CLI, opencode, Codex) driven against a target

# MITRE Techniques
- Reconnaissance
	- T1594 Search Victim-Owned Websites
	- T1595.002 Active Scanning: Vulnerability Scanning

- Initial Access
	- T1190 Exploit Public-Facing Application


# Data Sources
- IIS (W3CIISLog)
- Azure App Service (AppServiceHTTPLogs)
- Common Event Format / proxy (CommonSecurityLog)

# Notes
- Ordinary users of these AI tools send the same user agents, so the requirement for attack traffic from the same source is what makes this a lead.

# Query
```
let Window = 14d;
let AgentReader = @"(Claude-User \(claude-code/|^claude-cli/|^codex_exec/|^codex_cli_rs/|^QwenCode/|^KimiCLI/|^opencode/)";
let Payload = @"(?i)(union(\s|\+|%20)+select|sleep\(|\.\./|%2e%2e|/etc/passwd|<script|%3cscript|\$\{|\{\{|/\.git/|/\.env)";
union isfuzzy=true
    (CommonSecurityLog | where TimeGenerated > ago(Window) and isnotempty(RequestURL)
        | project TimeGenerated, Src=SourceIP, Host=DestinationHostName, Url=RequestURL, UA=RequestClientApplication),
    (W3CIISLog | where TimeGenerated > ago(Window)
        | project TimeGenerated, Src=cIP, Host=csHost, Url=strcat(csUriStem, "?", csUriQuery), UA=replace_string(csUserAgent, "+", " ")),
    (AppServiceHTTPLogs | where TimeGenerated > ago(Window)
        | project TimeGenerated, Src=CIp, Host=CsHost, Url=strcat(CsUriStem, "?", CsUriQuery), UA=UserAgent)
| extend IsAgent = UA matches regex AgentReader
| extend IsAttack = UA has_any ("sqlmap", "nuclei", "Fuzz Faster U Fool", "Nikto", "dirsearch", "WPScan", "katana", "dalfox") or Url matches regex Payload
| summarize AgentRequests=countif(IsAgent), AttackRequests=countif(IsAttack), AgentUAs=make_set_if(UA, IsAgent, 3),
    SampleAttackUrls=make_set_if(Url, IsAttack, 5), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by Src, Host
| where AgentRequests > 0 and AttackRequests > 0
| order by AttackRequests desc
```
