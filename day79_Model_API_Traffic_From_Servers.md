# Name
- AI Model API Traffic From Servers

# Description
- Identifies hosts calling AI model APIs (DeepSeek, Qwen on DashScope, GLM, Kimi, MiniMax, Doubao, SiliconFlow, OpenRouter and the western providers). Every agentic framework needs a model, so a server or build agent calling one it has no business calling is the lead.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/02-ai-model-api-traffic-from-servers.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Agentic attack frameworks calling their model (CyberStrikeAI with Qwen, Cairn with DeepSeek, PentAGI, ARTEX)

# MITRE Techniques
- Resource Development
	- T1588.007 Obtain Capabilities: Artificial Intelligence

- Command and Control
	- T1071.001 Application Layer Protocol: Web Protocols


# Data Sources
- Microsoft Defender for Endpoint (MDE)
  - DeviceNetworkEvents
- Common Event Format / proxy (CommonSecurityLog)

# Notes
- Developer machines and approved AI gateways call these APIs too, so list them in ApprovedDevices. Chinese model APIs and gateways are listed first because that is what most reported agentic intrusions used. The initiating process (Go, Python, node, claude, codex) is in the output.

# Query
```
let ApprovedDevices = dynamic([]);
let Providers = dynamic(["api.deepseek.com", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "open.bigmodel.cn", "api.z.ai",
    "api.moonshot.cn", "api.moonshot.ai", "api.kimi.com", "api.minimax.io", "api.minimaxi.com", "ark.cn-beijing.volces.com", "api.siliconflow.cn",
    "api.siliconflow.com", "api.stepfun.com", "qianfan.baidubce.com", "api-inference.modelscope.cn", "openrouter.ai", "api.novita.ai",
    "api.together.xyz", "api.groq.com", "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.mistral.ai", "api.x.ai"]);
union isfuzzy=true
    (DeviceNetworkEvents
        | where Timestamp > ago(14d) and isnotempty(RemoteUrl) and RemoteUrl has_any (Providers)
        | where not(DeviceName in~ (ApprovedDevices))
        | project TimeGenerated=Timestamp, Source=DeviceName, Client=InitiatingProcessFileName, Provider=RemoteUrl),
    (CommonSecurityLog
        | where TimeGenerated > ago(14d) and DestinationHostName has_any (Providers)
        | project TimeGenerated, Source=SourceIP, Client=RequestClientApplication, Provider=DestinationHostName)
| summarize Requests=count(), Providers=make_set(Provider, 10), Clients=make_set(Client, 10), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by Source
| order by array_length(Providers) desc, Requests desc
```
