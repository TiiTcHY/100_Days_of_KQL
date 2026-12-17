# Name
- Attack Tools Started by an AI Agent CLI

# Description
- Identifies offensive tools (nmap, nuclei, sqlmap, hydra, netexec, kerbrute, chisel and others) whose parent or grandparent is an AI agent CLI, or whose parent is Claude Code's own shell snapshot. What ties the tool to an agent is the process tree.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/01-ai-agent-in-auto-approve-mode-driving-attack-tools.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- AI agent CLIs driving attack tools (Cairn, PentestCode, Mergen, Hermes, Qwen Code, Kimi CLI, Codex, Claude Code)

# MITRE Techniques
- Discovery
	- T1046 Network Service Discovery

- Execution
	- T1059 Command and Scripting Interpreter

- Credential Access
	- T1110 Brute Force


# Data Sources
- Microsoft Defender for Endpoint (MDE)
  - DeviceProcessEvents

# Notes
- Claude Code runs commands through zsh -c source ~/.claude/shell-snapshots/..., so the tool's parent is that shell. Qwen Code, Kimi CLI, Codex and opencode run <shell> -c <command>, so the agent is the grandparent. Tools written in Python or Ruby run as the interpreter and are not seen here, so add their script names if you need them.

# Query
```
let AttackTools = dynamic(["nmap", "naabu", "masscan", "nuclei", "katana", "dalfox", "ffuf", "gobuster", "feroxbuster", "dirsearch", "nikto",
    "sqlmap", "wpscan", "hydra", "medusa", "kerbrute", "netexec", "nxc", "crackmapexec", "bloodyad", "coercer", "chisel", "pwncat", "evil-winrm",
    "responder", "cloudfox", "msfconsole", "searchsploit", "hashcat"]);
let AgentCLIs = dynamic(["claude", "codex", "qwen", "kimi", "opencode", "hermes", "gemini"]);
DeviceProcessEvents
| where Timestamp > ago(14d)
| extend Tool = replace_string(tolower(FileName), ".exe", "")
| where Tool in (AttackTools)
| extend Parent = replace_string(tolower(InitiatingProcessFileName), ".exe", ""), GrandParent = replace_string(tolower(InitiatingProcessParentFileName), ".exe", "")
| where Parent in (AgentCLIs) or GrandParent in (AgentCLIs) or InitiatingProcessCommandLine has_any ("shell-snapshots", "CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT")
| summarize Tools=make_set(Tool, 20), Commands=make_set(substring(ProcessCommandLine, 0, 200), 10), FirstSeen=min(Timestamp), LastSeen=max(Timestamp)
    by DeviceName, AccountName
| order by array_length(Tools) desc
```
