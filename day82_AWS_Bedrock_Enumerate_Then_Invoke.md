# Name
- AWS Bedrock Models Listed Then Invoked by an IAM User Key (LLMjacking)

# Description
- Identifies a long-term IAM user key (AKIA...) that lists Bedrock foundation models or reads the logging settings and then invokes a model within 15 minutes. Stolen keys are used to run agents on your models and send you the bill.

# References
- https://www.sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack
- https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold
- https://github.com/ThreatDefence/agentic-attack-detections/blob/main/behaviors/sentinel/hunting/11-your-model-access-used-by-someone-else.kql

# Author
- TiiTcHY/Daniel Whitcombe

# Socials
- LinkedIn: https://www.linkedin.com/in/daniel-whitcombe-551a5b10b/

# Threats
- LLMjacking with stolen cloud credentials

# MITRE Techniques
- Impact
	- T1496.004 Resource Hijacking: Cloud Service Hijacking

- Discovery
	- T1526 Cloud Service Discovery


# Data Sources
- AWS CloudTrail (AWSCloudTrail)

# Notes
- Bedrock records InvokeModel and Converse as management events, so a trail with default settings sees them. Prompts are not in CloudTrail. Teams that use Bedrock from an IAM user key will need an allow list.

# Query
```
let EnumOps = dynamic(["ListFoundationModels", "GetFoundationModelAvailability", "ListInferenceProfiles", "GetModelInvocationLoggingConfiguration"]);
let InvokeOps = dynamic(["InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream"]);
let Bedrock = AWSCloudTrail
    | where TimeGenerated > ago(1d) and EventSource == "bedrock.amazonaws.com" and UserIdentityAccessKeyId startswith "AKIA";
let Enum = Bedrock
    | where EventName in (EnumOps)
    | project EnumTime=TimeGenerated, UserIdentityAccessKeyId, UserIdentityArn, SourceIpAddress, EnumCall=EventName;
let Invoke = Bedrock
    | where EventName in (InvokeOps) and isempty(ErrorCode)
    | project InvokeTime=TimeGenerated, UserIdentityAccessKeyId, ModelId=tostring(parse_json(RequestParameters).modelId);
Enum
| join kind=inner Invoke on UserIdentityAccessKeyId
| where InvokeTime between (EnumTime .. (EnumTime + 15m))
| summarize FirstSeen=min(EnumTime), EnumCalls=make_set(EnumCall), Models=make_set(ModelId, 10), Invocations=count() by UserIdentityArn, SourceIpAddress
| order by FirstSeen desc
```
