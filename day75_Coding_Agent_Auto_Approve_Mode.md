# Name
- AI Coding Agent Running in Auto-Approve Mode

# Description
- Identifies AI agent CLIs (Claude Code, Codex, Qwen Code, Kimi CLI, opencode, Gemini CLI) started with a flag that skips the human approval step. In this mode the model runs shell commands without asking.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/01-ai-agent-in-auto-approve-mode-driving-attack-tools.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- AI coding agents turned into attack agents (Cairn with DeepSeek behind Claude Code, PentestCode, Mergen, Hermes in attack mode)

# MITRE Techniques
- Execution
	- T1059 Command and Scripting Interpreter

- Resource Development
	- T1588.007 Obtain Capabilities: Artificial Intelligence


# Data Sources
- Microsoft Defender for Endpoint (MDE)
  - DeviceProcessEvents

# Notes
- This flag is common on developer machines, so it is not a finding on its own. It is most useful on servers and on hosts with no developer role, and as a pivot into detection 10.

# Query
```
let Flags = dynamic(["--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox", "--permission-mode bypassPermissions",
    "--yolo", "--auto-approve", "--approval-mode yolo", "--approval-mode=yolo"]);
let Agents = dynamic(["claude", "codex", "qwen", "kimi", "opencode", "gemini", "hermes"]);
DeviceProcessEvents
| where Timestamp > ago(14d)
| where ProcessCommandLine has_any (Flags) and ProcessCommandLine has_any (Agents)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc
```
