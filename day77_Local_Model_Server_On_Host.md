# Name
- Local Model Server Appearing on a Server

# Description
- Identifies a local LLM server on a host: Ollama, llama.cpp server, llamafile, vLLM, text-generation-inference, model weight files being written, or a listener on Ollama's port 11434. An attacker who does not want prompts logged by a cloud provider runs the model on a host they already control.

# References
- https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/12-model-server-appearing-on-a-server.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Attackers hosting their own model for agentic operations; Virga beacons carrying a local model

# MITRE Techniques
- Resource Development
	- T1588.007 Obtain Capabilities: Artificial Intelligence

- Impact
	- T1496 Resource Hijacking

- Command and Control
	- T1105 Ingress Tool Transfer


# Data Sources
- Microsoft Defender for Endpoint (MDE)
  - DeviceProcessEvents
  - DeviceFileEvents
  - DeviceNetworkEvents

# Notes
- GPU hosts and developer machines run these on purpose, so list them in ModelHosts. On a web, database or domain server any row is worth a look.

# Query
```
let ModelHosts = dynamic([]);
union isfuzzy=true
    (DeviceProcessEvents
        | where Timestamp > ago(14d)
        | where (FileName in~ ("ollama", "ollama.exe") and ProcessCommandLine has " serve")
            or FileName in~ ("llama-server", "llama-server.exe", "llamafile")
            or ProcessCommandLine has_any ("vllm.entrypoints", "vllm serve", "llama_cpp.server", "text-generation-launcher")
        | project Timestamp, DeviceName, Signal="Model server process", Detail=substring(ProcessCommandLine, 0, 200)),
    (DeviceFileEvents
        | where Timestamp > ago(14d) and ActionType in ("FileCreated", "FileModified", "FileRenamed")
        | where FileName endswith ".gguf" or FolderPath has ".ollama"
            or (FileSize >= 1073741824 and FileName endswith_cs ".safetensors")
        | project Timestamp, DeviceName, Signal="Model weights written", Detail=FolderPath),
    (DeviceNetworkEvents
        | where Timestamp > ago(14d) and ActionType == "ListeningConnectionCreated" and LocalPort == 11434
        | project Timestamp, DeviceName, Signal="Listening on Ollama port 11434", Detail=InitiatingProcessFileName)
| where not(DeviceName in~ (ModelHosts))
| summarize Signals=make_set(Signal), FirstSeen=min(Timestamp), Details=make_set(Detail, 5) by DeviceName
| order by array_length(Signals) desc
```
