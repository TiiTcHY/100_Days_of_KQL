# Name
- Azure OpenAI / AI Services Keys Listed by an Application Identity

# Description
- Identifies an application identity (service principal) listing the account keys of an Azure OpenAI or AI Services resource. A stolen application secret used to take model access looks like this.

# References
- https://www.sysdig.com/blog/growing-dangers-of-llmjacking
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/11-your-model-access-used-by-someone-else.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- LLMjacking with stolen Azure application credentials

# MITRE Techniques
- Impact
	- T1496.004 Resource Hijacking: Cloud Service Hijacking

- Credential Access
	- T1552 Unsecured Credentials


# Data Sources
- Azure Activity (AzureActivity)

# Notes
- When the Caller is a GUID it is an application, not a person. Automation that rotates keys on purpose will show here; baseline it by application and resource.

# Query
```
AzureActivity
| where TimeGenerated > ago(7d)
| where OperationNameValue =~ "MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION" and ActivityStatusValue != "Start"
| where Caller matches regex @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
| summarize Calls=count(), FirstSeen=min(TimeGenerated), Accounts=make_set(Resource, 10) by Caller, CallerIpAddress
| order by FirstSeen desc
```
