# Name
- Agentic Framework Probe Markers in Web Requests

# Description
- Identifies the fixed canary paths, parameters and callback host names that agentic frameworks send to test a target (for example /zzz-nonexistent-xyz123, xalgorix-nonexistent-*, /clpz-probe, /numasec_404_check_*). One merged list across frameworks.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/iocs/indicators.csv

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Agentic attack frameworks that probe soft-404 behaviour, WAFs, cache poisoning and SSRF with hard-coded markers

# MITRE Techniques
- Reconnaissance
	- T1595.002 Active Scanning: Vulnerability Scanning
	- T1595.003 Active Scanning: Wordlist Scanning

- Initial Access
	- T1190 Exploit Public-Facing Application


# Data Sources
- IIS (W3CIISLog)
- Azure App Service (AppServiceHTTPLogs)
- Application Gateway (AGWAccessLogs)
- Common Event Format / proxy (CommonSecurityLog)

# Notes
- These markers live in the framework code, so they appear on every run until the code is changed. One hit is enough to investigate.

# Query
```
let Window = 14d;
let Markers = dynamic(["/zzz-nonexistent-xyz123", "zzz_nonexistent_abc", "hexstrikeXSSTest123", "/nrsplt_baseline_404_check_9x7",
    "/api/boaz/", "ptai-canary", "ptai-ssrf-control-404", "/this-path-does-not-exist-raptor-probe", "/raptor-clzero-probe",
    "raptornosuchparam", "/bs-nonexistent-", "/numasec_404_check_", "/clpz-probe", "clpzhost=", "clpzcloak=", "clpz-waf-probe",
    "cachebust=clpztest1", "xalgorix-nonexistent-", "xalgorix-missing-", "xalgorix-xxe-", "xalgorix-oob-ok", "evil.pentestswarm.invalid",
    "vV9x-nonexistent-9271", "nx_nonexistent_zzq", "/get_llm_agent_action", "/stream_llm_agent_logs", "redamon-poc.invalid",
    "rEdAm0n1337XsS", "dm-poison.invalid", "/manifests/darkmoon-proof-", "vigilo-probe-", "vigilo-callback-", "vigilo-control-",
    "/__sapper_graph__/", "shannonPhp2shellProbe", "/vgl-"]);
let MarkerRegex = strcat("(?i)(", strcat_array(Markers, "|"), ")");
union isfuzzy=true
    (W3CIISLog | where TimeGenerated > ago(Window)
        | extend Url = strcat(csUriStem, "?", csUriQuery)
        | where Url matches regex MarkerRegex
        | project TimeGenerated, Source="W3CIISLog", SrcIP=cIP, Target=csHost, Url),
    (AppServiceHTTPLogs | where TimeGenerated > ago(Window)
        | extend Url = strcat(CsUriStem, "?", CsUriQuery)
        | where Url matches regex MarkerRegex
        | project TimeGenerated, Source="AppServiceHTTPLogs", SrcIP=CIp, Target=CsHost, Url),
    (AGWAccessLogs | where TimeGenerated > ago(Window)
        | extend Url = strcat(RequestUri, "?", RequestQuery)
        | where Url matches regex MarkerRegex
        | project TimeGenerated, Source="AGWAccessLogs", SrcIP=ClientIp, Target=Host, Url),
    (CommonSecurityLog | where TimeGenerated > ago(Window)
        | where RequestURL matches regex MarkerRegex
        | project TimeGenerated, Source="CommonSecurityLog", SrcIP=SourceIP, Target=DestinationHostName, Url=RequestURL)
| summarize Requests=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), SampleUrls=make_set(Url, 10) by Source, SrcIP, Target
| order by Requests desc
```
