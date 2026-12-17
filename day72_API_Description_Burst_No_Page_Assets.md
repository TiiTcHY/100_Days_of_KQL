# Name
- API Description Burst With No Page Assets

# Description
- Identifies one client reading robots.txt, sitemap.xml, an OpenAPI or Swagger file and GraphQL within five minutes without loading a single script, style sheet or image. A browser loads assets and a search engine does not read the API description; an AI agent doing recon does this.

# References
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/13-a-web-client-that-reads-the-answers-like-an-ai-agent.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- Agentic recon (ARTEX, HexStrike and other frameworks) that works from the API description rather than the user interface

# MITRE Techniques
- Reconnaissance
	- T1595.003 Active Scanning: Wordlist Scanning
	- T1594 Search Victim-Owned Websites


# Data Sources
- IIS (W3CIISLog)
- Azure App Service (AppServiceHTTPLogs)
- Application Gateway (AGWAccessLogs)

# Notes
- This detection does not rely on a user agent, so it still works when the agent changes its strings. Behind a CDN or reverse proxy the client address is the proxy: use the forwarded address column. Expect some noise from API testing tools; baseline first.

# Query
```
let Window = 14d;
let Assets = @"(?i)\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map)$";
let Discovery = dynamic(["/robots.txt", "/sitemap.xml", "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json",
    "/v2/api-docs", "/v3/api-docs", "/api-docs", "/api/openapi.json", "/api/swagger.json", "/.well-known/openapi.json", "/graphql", "/graphiql", "/api/graphql"]);
union isfuzzy=true
    (W3CIISLog | where TimeGenerated > ago(Window)
        | project TimeGenerated, Client=cIP, Site=csHost, Path=tolower(csUriStem), UserAgent=csUserAgent),
    (AppServiceHTTPLogs | where TimeGenerated > ago(Window)
        | project TimeGenerated, Client=CIp, Site=CsHost, Path=tolower(CsUriStem), UserAgent),
    (AGWAccessLogs | where TimeGenerated > ago(Window)
        | project TimeGenerated, Client=ClientIp, Site=Host, Path=tolower(tostring(split(RequestUri, "?")[0])), UserAgent)
| summarize Found=make_set_if(Path, Path in (Discovery)), AssetRequests=countif(Path matches regex Assets), Requests=count(),
    UserAgents=make_set(UserAgent, 3) by Client, Site, bin(TimeGenerated, 5m)
| where array_length(Found) >= 3 and AssetRequests == 0
| where Found has_any ("openapi", "swagger", "api-docs", "graphql")
| order by TimeGenerated desc
```
