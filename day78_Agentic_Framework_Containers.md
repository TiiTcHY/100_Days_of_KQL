# Name
- Agentic Framework Container Images Pulled or Run

# Description
- Identifies docker, podman or nerdctl commands that pull or run the container images agentic frameworks ship (ARTEX, PentAGI, Strix sandbox, Decepticon, Shannon, DarkMoon, Xalgorix, RAPTOR, PentestAgent, Cybermes and others).

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/iocs/indicators.csv

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Agentic frameworks deployed as container stacks

# MITRE Techniques
- Execution
	- T1610 Deploy Container

- Resource Development
	- T1588.002 Obtain Capabilities: Tool


# Data Sources
- Microsoft Defender for Endpoint (MDE)
  - DeviceProcessEvents

# Notes
- Image names are taken from each framework's compose files and release notes. A private mirror or a renamed image will not match.

# Query
```
let Images = dynamic(["tomicdd/artex", "congdonglinux/artex", "antifox-ai/antifox", "oritera/cairn-worker-container", "vxcontrol/pentagi",
    "vxcontrol/kali-linux", "usestrix/strix-sandbox", "agent0ai/agent-zero", "xalgord/xalgorix", "armur-ai/pentestswarm", "keygraph/shannon",
    "gh05tcrew/pentestagent", "ascit/darkmoon", "ascit/opencode-darkmoon", "bittersecurity/decepticon", "h-pentest-kali", "0xsteph/pentest-ai",
    "grisuno/lazyown", "danielcuthbert/raptor", "nebula-kali-headless", "francescostabile/numasec", "0sec-labs/0security", "mythicagents/sage",
    "ipa-lab/hackingbuddygpt", "zyrexnn/cybermes", "xoxruns/sandboxed_kali", "neurosploit-kali", "tch-agent:latest"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("docker", "docker.exe", "podman", "podman.exe", "nerdctl", "docker-compose")
| where ProcessCommandLine has_any (Images)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
| order by Timestamp desc
```
