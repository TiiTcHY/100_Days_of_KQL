# Name
- Probes for AI Assistant Files, MCP Servers and Model Endpoints

# Description
- Identifies web requests for files AI coding assistants leave behind (Claude Code OAuth tokens, MCP client configs for Claude, Cursor and VS Code), for MCP server endpoints and for model server listings (/v1/models, /api/tags). One request for an assistant file is enough; MCP and model paths count when one source asks for three or more.

# References
- https://isc.sans.edu/diary/33150
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/10-probes-for-ai-assistant-files-mcp-servers-and-model-endpoints.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Scanners and agentic frameworks (RedAmon, Decepticon) hunting AI tooling credentials and exposed MCP or model servers

# MITRE Techniques
- Reconnaissance
	- T1595.003 Active Scanning: Wordlist Scanning

- Credential Access
	- T1552.001 Unsecured Credentials: Credentials In Files


# Data Sources
- IIS (W3CIISLog)
- Azure App Service (AppServiceHTTPLogs)
- Application Gateway (AGWAccessLogs)

# Notes
- A 200 answer for an assistant file means it was read. Check the size, since some sites answer 200 to everything, then rotate whatever the file held.

# Query
```
let Window = 14d;
let AssistantFiles = dynamic(["/.claude/.credentials.json", "/.config/claude/.credentials.json", "/.claude/settings.json", "/.claude/settings.local.json",
    "/.claude/mcp.json", "/.mcp.json", "/.cursor/mcp.json", "/.cursor/mcp_config.json", "/.vscode/mcp.json", "/.mcp/config.json"]);
let McpPaths = dynamic(["/mcp", "/api/mcp", "/sse", "/mcp/sse"]);
let ModelPaths = dynamic(["/v1/models", "/api/tags"]);
union isfuzzy=true
    (W3CIISLog | where TimeGenerated > ago(Window)
        | project TimeGenerated, Src=cIP, Target=csHost, Path=tolower(csUriStem), Status=toint(scStatus)),
    (AppServiceHTTPLogs | where TimeGenerated > ago(Window)
        | project TimeGenerated, Src=CIp, Target=CsHost, Path=tolower(CsUriStem), Status=toint(ScStatus)),
    (AGWAccessLogs | where TimeGenerated > ago(Window)
        | project TimeGenerated, Src=ClientIp, Target=Host, Path=tolower(RequestUri), Status=toint(HttpStatus))
| where Path in (AssistantFiles) or Path in (McpPaths) or Path in (ModelPaths)
| summarize Requests=count(), AssistantFileHits=countif(Path in (AssistantFiles)), DifferentPaths=dcount(Path),
    Paths=make_set(Path, 20), Answered200=make_set_if(Path, Status == 200, 20), FirstSeen=min(TimeGenerated) by Src, Target
| where AssistantFileHits > 0 or DifferentPaths >= 3
| order by AssistantFileHits desc, DifferentPaths desc
```
