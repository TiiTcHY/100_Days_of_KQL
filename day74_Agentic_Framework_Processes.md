# Name
- Agentic Framework Processes on a Host

# Description
- Identifies processes whose command line names an agentic pentest or attack framework (HexStrike and NyxStrike servers, Strix, PentestGPT, Decepticon, CAI, RAPTOR, Shannon, Pensar Apex, BlitzStrike, PentestAgent, Cairn and others). One merged marker list replaces the per-framework on-a-host hunts.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/tree/main/frameworks

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Agentic attack frameworks run on a host you monitor by an authorised tester, an insider or an intruder

# MITRE Techniques
- Resource Development
	- T1588.002 Obtain Capabilities: Tool

- Execution
	- T1059 Command and Scripting Interpreter


# Data Sources
- Microsoft Defender for Endpoint (MDE)
  - DeviceProcessEvents

# Notes
- Markers are taken from each framework's source code. Short words (artex, clearwing, numasec) can be renamed by the operator, so pair this with the file and image detections. Confirm whether the host is on your approved red team list.

# Query
```
let Markers = dynamic(["hexstrike_server.py", "hexstrike_mcp.py", "nyxstrike_server.py", "nyxstrike_mcp.py", "kali-server-mcp", "mcp-kali-server",
    "pentesterflow", "blitzstrike serve", "npx -y blitzstrike", "pensar pentest", "pensar targeted-pentest", "@pensar/apex", "@keygraph/shannon",
    "shannon-worker-", "strix-agent", "usestrix/strix-sandbox", "pentestgpt-agent", "pentestgpt_agent", "You are PentestGPT",
    "You are the Supervisor for an authorized penetration test", "decepticon.cli", "decepticon-sandbox", "cai-framework",
    "cai.continuous_ops.loop_runner", "raptor.py agentic", "raptor.py scan", "libexec/raptor-", "clearwing", "aiscan", "cyber-scan",
    "cybermes", "neurosploit", "virga-server", "virga-mcp-stdio", "vigilo-record", "src.greybox_web.worker", "xalgorix", "redamon",
    "tch-agent", "ptai mcp", "pentest-ai start", "agents/recon_agent.py", "agents/execution_agent.py", "spray_orchestrator.sh",
    "ares-shadow-cred", "/usr/local/bin/ares orchestrator", "kaligpt", "hackingbuddygpt", "pentestcode", "numasec", "artex",
    "cairn-dispatch-", "--provider cairn", "TSEC_AGENT_TOKEN", "pentagi-terminal-", "HERMES_YOLO_MODE"]);
DeviceProcessEvents
| where Timestamp > ago(14d)
| where ProcessCommandLine has_any (Markers)
| summarize Events=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp), Commands=make_set(substring(ProcessCommandLine, 0, 200), 5),
    Parents=make_set(InitiatingProcessFileName, 5) by DeviceName, AccountName
| order by Events desc
```
