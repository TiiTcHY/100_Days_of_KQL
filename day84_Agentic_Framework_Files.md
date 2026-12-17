# Name
- Agentic Framework Files and Folders on a Host

# Description
- Identifies files and folders that agentic attack frameworks create: session and config folders (.pentestgpt, .pentesterflow, .numasec, .decepticon, .raptor), canary and resource files in /tmp (hexstrike, darkmoon, pentest-agents) and MCP keystores. One merged path list.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/iocs/indicators.csv

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Agentic attack frameworks that leave working folders, session databases and tokens on disk

# MITRE Techniques
- Resource Development
	- T1588.002 Obtain Capabilities: Tool


# Data Sources
- Microsoft Defender for Endpoint (MDE)
  - DeviceFileEvents

# Notes
- Files outlast the process, so this finds a framework that has already finished running. High and medium confidence paths from the source review are used; generic paths were left out.

# Query
```
let Paths = dynamic(["/.pentestgpt/", "/.pentesterflow/", "/.numasec/", "/.decepticon/", "/.raptor/", "/.local/share/raptor/", "/.neurosploit/",
    "/.xalgorix/", "/.pentestswarm/", "/.cybermes/", "/.hermes/loot/", "/.hermes/skills/security/", "/.pentestcode/", "/.mitsu/", "/.config/mitsu/",
    "/.local/share/mitsu/", "/.openhack/", "/.clearwing/", "/.cai/", "/.ares/", "/.redai/", "/.deadend/", "/.mergen/", "/.pensar/", "/.sapper/",
    "/.nyxstrike_data/", "/.burp-ai-agent/", "/.pentest-ai/", "/.tch-agent/", "/.bughunter/", "/.blitzstrike/", "/.guardian/",
    "/.pentest-agents/", "/.config/pentest-agents/", "/.claude/agent-memory/pentest-global/", "/.claude/skills/claude-red/", "/.codex/redteam-mode/",
    "/.cyber/arsenal/", "/.cyber/jev/", "strix_runs/", "/tmp/hexstrike_", "/tmp/mcp_msf_resource.rc", "/tmp/mks_msf_resource.rc",
    "/usr/share/mcp-kali-server/", "/tmp/.dm_proof", "/tmp/darkmoon", "/tmp/zero-engine", "/tmp/ns_browser_prefetch.js", "/tmp/pa_mcp_",
    "/tmp/ares-tickets/", "/tmp/ares_shadowcred_", "/tmp/cairn-pi/", "/tmp/cairn-prompts/", "/tmp/virga/extensions/", "/opt/KaliGPT/",
    "/opt/tch-agent/", "/opt/gh0st/", "/tmp/clpz_tar", "/tmp/art_out", "/tmp/art_read", "/opt/art/exploits/", "/ProgramData/artx5v/",
    "sage_remote_exec.txt", "/tmp/nebula-process-", "/tmp/pentesterflow-update-", "/tmp/guardian_ffuf_wordlist.txt"]);
let PathRegex = strcat("(?i)(", strcat_array(Paths, "|"), ")");
DeviceFileEvents
| where Timestamp > ago(14d)
| extend Path = replace_string(FolderPath, "\\", "/")
| where Path matches regex PathRegex
| summarize Files=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp), Samples=make_set(FolderPath, 5),
    Writers=make_set(InitiatingProcessFileName, 5) by DeviceName
| order by Files desc
```
