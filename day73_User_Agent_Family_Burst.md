# Name
- Mixed User Agent Families Burst From One Source

# Description
- Identifies one source address sending three or more unrelated client families (AWS SDK, Python, curl, Go, scanners, browser) at 20 or more requests per minute. Agentic frameworks run several workers per task from the same host.

# References
- https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/04-user-agent-family-burst-from-one-source.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- ARTEX and other multi-worker agentic frameworks

# MITRE Techniques
- Reconnaissance
	- T1595.002 Active Scanning: Vulnerability Scanning


# Data Sources
- Common Event Format / proxy (CommonSecurityLog)
- IIS (W3CIISLog)

# Notes
- Thresholds follow Elastic Security Labs (three families, 20 requests per minute). Point it at the web, WAF or proxy table you collect.

# Query
```
let Family = (ua:string) { case(
    ua startswith "Boto3" or ua startswith "aws-cli" or ua startswith "aws-sdk", "aws",
    ua has_any ("python-requests", "Python-urllib", "aiohttp", "httpx"), "python",
    ua startswith "curl/", "curl",
    ua startswith "Go-http-client", "go",
    ua has_any ("nuclei", "sqlmap", "ffuf", "katana", "gobuster", "nikto"), "scanner",
    ua startswith "Mozilla/5.0", "browser",
    "other") };
union isfuzzy=true
    (CommonSecurityLog | where isnotempty(RequestClientApplication) | project TimeGenerated, Src=SourceIP, UA=RequestClientApplication),
    (W3CIISLog | project TimeGenerated, Src=cIP, UA=csUserAgent)
| where TimeGenerated > ago(14d)
| where not(ipv4_is_private(Src))
| summarize Requests=count(), Families=dcount(Family(UA)), SampleUAs=make_set(UA, 10) by Src, bin(TimeGenerated, 1m)
| where Families >= 3 and Requests >= 20
| order by Requests desc
```
