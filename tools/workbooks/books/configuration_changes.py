import data as w
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **Effect on detection**: a change that turns off, deletes or narrows a rule, removes a log source, shortens retention or closes incidents automatically.
- **Outside deployment**: a user changed an object that an application, for example a deployment pipeline, also changes.
- **New account**: first change by the account in the last 90 days. **New IP address**: first change by a known account from the address.
- **Outside working hours**: change by a user before 07:00, after 19:00 or at the weekend, in the selected time zone.
- **Before**: for analytics rules from **SentinelAudit**. For Azure resources from the previous write to the same resource in the last 90 days.
- **Application**: caller without a user principal name, such as a service principal or managed identity.
"""

READS = [
    ("SentinelAudit", "Analytics rules, values before and after", "Sentinel settings, Auditing and health monitoring"),
    ("AzureActivity", "Automation, connectors, watchlists, workspace, role assignments", "Azure Activity connector"),
    ("CloudAppEvents", "Changes in the Defender portal", "Microsoft Defender XDR connector"),
    ("AuditLogs", "Role activations", "Microsoft Entra ID connector"),
    ("SecurityAlert", "Alerts before and after a rule change", "Enable analytics rules"),
]

AREAS = ["Analytics rules", "Automation", "Log sources", "Watchlists", "Workspace", "Access", "Defender portal"]

KINDS = [
    ("microsoft.securityinsights/alertrules", "Analytics rules", "Analytics rule"),
    ("microsoft.securityinsights/automationrules", "Automation", "Automation rule"),
    ("microsoft.logic/workflows", "Automation", "Playbook"),
    ("microsoft.securityinsights/dataconnectors", "Log sources", "Data connector"),
    ("microsoft.insights/diagnosticsettings", "Log sources", "Diagnostic setting"),
    ("microsoft.insights/datacollectionrules", "Log sources", "Data collection rule"),
    ("microsoft.insights/datacollectionruleassociations", "Log sources", "Data collection rule association"),
    ("microsoft.securityinsights/watchlists", "Watchlists", "Watchlist"),
    ("microsoft.securityinsights/watchlists/watchlistitems", "Watchlists", "Watchlist item"),
    ("microsoft.securityinsights/settings", "Workspace", "Sentinel setting"),
    ("microsoft.securityinsights/onboardingstates", "Workspace", "Sentinel onboarding"),
    ("microsoft.securityinsights/sourcecontrols", "Workspace", "Repository connection"),
    ("microsoft.securityinsights/contentpackages", "Workspace", "Content hub solution"),
    ("microsoft.operationalinsights/workspaces", "Workspace", "Workspace"),
    ("microsoft.operationalinsights/workspaces/tables", "Workspace", "Table"),
    ("microsoft.operationalinsights/workspaces/savedsearches", "Workspace", "Saved query"),
    ("microsoft.operationalinsights/workspaces/dataexports", "Workspace", "Data export rule"),
    ("microsoft.operationalinsights/workspaces/purge", "Workspace", "Data purge"),
    ("microsoft.operationalinsights/workspaces/sharedkeys", "Access", "Workspace key"),
    ("microsoft.operationalinsights/workspaces/regeneratesharedkey", "Access", "Workspace key"),
    ("microsoft.authorization/roleassignments", "Access", "Role assignment"),
]

# Operation names of the Microsoft 365 audit log for the Defender portal.
PORTAL = [
    ("CreateCustomDetection", "Created", "Custom detection rule", ""),
    ("EditCustomDetection", "Edited", "Custom detection rule", ""),
    ("DeleteCustomDetection", "Deleted", "Custom detection rule", "Rule deleted"),
    ("ChangeCustomDetectionRuleStatus", "Status changed", "Custom detection rule", ""),
    ("CreateSuppressionRule", "Created", "Suppression rule", "Alerts suppressed"),
    ("EditSuppressionRule", "Edited", "Suppression rule", "Alerts suppressed"),
    ("EnableSuppressionRule", "Turned on", "Suppression rule", "Alerts suppressed"),
    ("DisableSuppressionRule", "Turned off", "Suppression rule", ""),
    ("DeleteSuppressionRule", "Deleted", "Suppression rule", ""),
    ("AddIndicator", "Created", "Indicator", ""),
    ("EditIndicator", "Edited", "Indicator", ""),
    ("DeleteIndicator", "Deleted", "Indicator", ""),
    ("SetAdvancedFeatures", "Edited", "Defender for Endpoint advanced features", ""),
    ("ChangeDataRetention", "Edited", "Defender for Endpoint data retention", ""),
    ("AddRole", "Created", "Defender for Endpoint role", ""),
    ("EditRole", "Edited", "Defender for Endpoint role", ""),
    ("DeleteRole", "Deleted", "Defender for Endpoint role", ""),
    ("ExclusionConfigurationAdded", "Created", "Defender for Identity exclusion", "Exclusion added"),
    ("ExclusionConfigurationUpdated", "Edited", "Defender for Identity exclusion", ""),
    ("ExclusionConfigurationDeleted", "Deleted", "Defender for Identity exclusion", ""),
    ("SensorDeleted", "Deleted", "Defender for Identity sensor", "Log source removed"),
    ("SensorConfigurationUpdated", "Edited", "Defender for Identity sensor", ""),
]

ROLES = [
    ("8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "Owner"),
    ("b24988ac-6180-42a0-ab88-20f7382dd24c", "Contributor"),
    ("acdd72a7-3385-48ef-bd42-f606fba81ae7", "Reader"),
    ("18d7d88d-d35e-4fb5-a5c3-7773c20a72d9", "User Access Administrator"),
    ("f58310d9-a9f6-439a-9e8d-f62e7b41a168", "Role Based Access Control Administrator"),
    ("ab8e14d6-4a74-4a29-9ba8-549422addade", "Microsoft Sentinel Contributor"),
    ("3e150937-b8fe-4cfb-8069-0eaf05ecd056", "Microsoft Sentinel Responder"),
    ("8d289c81-5878-46d4-8554-54e1e3d8b5cb", "Microsoft Sentinel Reader"),
    ("f4c81013-99ee-4d62-a7ee-b3f1f648599a", "Microsoft Sentinel Automation Contributor"),
    ("51d6186e-6489-4900-b93f-92e23144cca5", "Microsoft Sentinel Playbook Operator"),
    ("fb1c8493-542b-48eb-b624-b4c8fea62acd", "Security Admin"),
    ("92aaf0da-9dab-42b6-94a3-d43ce8d16293", "Log Analytics Contributor"),
    ("73c42c96-874c-492b-b04d-ab87d138a893", "Log Analytics Reader"),
    ("749f88d5-cbae-40b8-bcfc-e573ddc772fa", "Monitoring Contributor"),
    ("87a39d53-fc1b-424a-814c-f7e04687dc9e", "Logic App Contributor"),
]


def rows(items):
    return ",\n    ".join(", ".join('"' + str(x) + '"' for x in i) for i in items)


SAMPLE = r"""
let SampleWs = "/subscriptions/0000/resourcegroups/rg-sentinel/providers/microsoft.operationalinsights/workspaces/log-sentinel";
let AzureActivity = materialize(datatable(Hours:real, Caller:string, CallerIpAddress:string, Op:string, Item:string, Body:string)[
    1300.0, "terraform-deploy", "192.0.2.30", "Microsoft.SecurityInsights/automationRules/write", "ws/providers/microsoft.securityinsights/automationrules/ar-1", '{"properties":{"displayName":"Disable account on high risk","order":1,"triggeringLogic":{"isEnabled":true,"triggersOn":"Incidents"},"actions":[{"actionType":"RunPlaybook"}]}}',
    1300.0, "terraform-deploy", "192.0.2.30", "Microsoft.SecurityInsights/automationRules/write", "ws/providers/microsoft.securityinsights/automationrules/ar-2", '{"properties":{"displayName":"Assign phishing to the email team","order":2,"triggeringLogic":{"isEnabled":true},"actions":[{"actionType":"ModifyProperties"}]}}',
    1299.0, "terraform-deploy", "192.0.2.30", "Microsoft.OperationalInsights/workspaces/tables/write", "ws/tables/azurediagnostics", '{"properties":{"plan":"Analytics","retentionInDays":90,"totalRetentionInDays":365}}',
    1299.0, "terraform-deploy", "192.0.2.30", "Microsoft.Insights/diagnosticSettings/write", "/subscriptions/0000/resourcegroups/rg-payments/providers/microsoft.keyvault/vaults/kv-payments/providers/microsoft.insights/diagnosticsettings/to-sentinel", '{"properties":{"logs":[{"categoryGroup":"audit","enabled":true}]}}',
    1298.0, "terraform-deploy", "192.0.2.30", "Microsoft.SecurityInsights/watchlists/write", "ws/providers/microsoft.securityinsights/watchlists/vip-users", '{"properties":{"displayName":"VIP users","itemsSearchKey":"UserPrincipalName","numberOfLinesToSkip":0}}',
    1298.0, "terraform-deploy", "192.0.2.30", "Microsoft.Insights/dataCollectionRules/write", "/subscriptions/0000/resourcegroups/rg-sentinel/providers/microsoft.insights/datacollectionrules/dcr-linux-syslog", '{"properties":{"dataSources":{"syslog":[{"facilityNames":["auth","authpriv"],"logLevels":["Info"]}]}}}',
    960.0, "tom.reyes@example.com", "198.18.202.12", "Microsoft.Logic/workflows/write", "/subscriptions/0000/resourcegroups/rg-sentinel/providers/microsoft.logic/workflows/pb-notify-team", '{"properties":{"state":"Enabled"}}',
    905.0, "noor.malik@example.com", "192.0.2.10", "Microsoft.SecurityInsights/watchlists/watchlistItems/write", "ws/providers/microsoft.securityinsights/watchlists/vip-users/watchlistitems/i-1", '{"properties":{"itemsKeyValue":{"UserPrincipalName":"hana.sato@example.com"}}}',
    820.0, "jonas.berg@example.com", "192.0.2.12", "Microsoft.OperationalInsights/workspaces/savedSearches/write", "ws/savedsearches/failed-rdp", '{"properties":{"displayName":"Failed RDP by address"}}',
    760.0, "diego.luna@example.com", "192.0.2.13", "Microsoft.OperationalInsights/workspaces/savedSearches/write", "ws/savedsearches/new-countries", '{"properties":{"displayName":"Sign-ins from new countries"}}',
    700.0, "amelia.stone@example.com", "192.0.2.11", "Microsoft.SecurityInsights/automationRules/write", "ws/providers/microsoft.securityinsights/automationrules/ar-3", '{"properties":{"displayName":"Tag payroll devices","order":5,"triggeringLogic":{"isEnabled":true},"actions":[{"actionType":"ModifyProperties"}]}}',
    312.0, "terraform-deploy", "192.0.2.30", "Microsoft.Insights/dataCollectionRules/write", "/subscriptions/0000/resourcegroups/rg-sentinel/providers/microsoft.insights/datacollectionrules/dcr-linux-syslog", '{"properties":{"dataSources":{"syslog":[{"facilityNames":["auth","authpriv","daemon"],"logLevels":["Info"]}]}}}',
    287.5, "jonas.berg@example.com", "192.0.2.12", "Microsoft.OperationalInsights/workspaces/tables/write", "ws/tables/azurediagnostics", '{"properties":{"plan":"Analytics","retentionInDays":30,"totalRetentionInDays":365}}',
    215.0, "noor.malik@example.com", "192.0.2.10", "Microsoft.SecurityInsights/watchlists/watchlistItems/write", "ws/providers/microsoft.securityinsights/watchlists/vip-users/watchlistitems/i-2", '{"properties":{"itemsKeyValue":{"UserPrincipalName":"maya.chen@example.com"}}}',
    168.0, "amelia.stone@example.com", "192.0.2.11", "Microsoft.Authorization/roleAssignments/write", "/subscriptions/0000/resourcegroups/rg-sentinel/providers/microsoft.authorization/roleassignments/ra-1", '{"properties":{"roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/3e150937-b8fe-4cfb-8069-0eaf05ecd056","principalId":"11111111-0000-0000-0000-000000000031","principalType":"User"}}',
    122.0, "terraform-deploy", "192.0.2.30", "Microsoft.Logic/workflows/write", "/subscriptions/0000/resourcegroups/rg-sentinel/providers/microsoft.logic/workflows/pb-isolate-device", '{"properties":{"state":"Enabled"}}',
    121.9, "terraform-deploy", "192.0.2.30", "Microsoft.SecurityInsights/watchlists/write", "ws/providers/microsoft.securityinsights/watchlists/vip-users", '{"properties":{"displayName":"VIP users","itemsSearchKey":"UserPrincipalName","numberOfLinesToSkip":0,"description":"Reviewed every month"}}',
    50.0, "diego.luna@example.com", "192.0.2.13", "Microsoft.SecurityInsights/automationRules/write", "ws/providers/microsoft.securityinsights/automationrules/ar-4", '{"properties":{"displayName":"Close known scanner alerts","order":3,"triggeringLogic":{"isEnabled":true,"conditions":[{"propertyName":"IncidentTitle","operator":"Contains","propertyValues":["Port scan"]}]},"actions":[{"actionType":"ModifyProperties","actionConfiguration":{"status":"Closed","classification":"BenignPositive"}}]}}',
    26.0, "amelia.stone@example.com", "192.0.2.11", "Microsoft.SecurityInsights/dataConnectors/write", "ws/providers/microsoft.securityinsights/dataconnectors/aws-cloudtrail", '{"properties":{"dataTypes":{"logs":{"state":"Enabled"}}}}',
    7.6, "tom.reyes@example.com", "203.0.113.77", "Microsoft.OperationalInsights/workspaces/sharedKeys/action", "ws", "",
    7.2, "tom.reyes@example.com", "203.0.113.77", "Microsoft.Insights/diagnosticSettings/delete", "/subscriptions/0000/resourcegroups/rg-payments/providers/microsoft.keyvault/vaults/kv-payments/providers/microsoft.insights/diagnosticsettings/to-sentinel", "",
    6.9, "tom.reyes@example.com", "203.0.113.77", "Microsoft.SecurityInsights/automationRules/delete", "ws/providers/microsoft.securityinsights/automationrules/ar-1", "",
    2.4, "tom.reyes@example.com", "203.0.113.77", "Microsoft.Authorization/roleAssignments/write", "/subscriptions/0000/resourcegroups/rg-sentinel/providers/microsoft.authorization/roleassignments/ra-2", '{"properties":{"roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/ab8e14d6-4a74-4a29-9ba8-549422addade","principalId":"11111111-0000-0000-0000-000000000077","principalType":"ServicePrincipal"}}']
    | extend _ResourceId = replace_regex(Item, @"^ws", SampleWs)
    | project TimeGenerated = T0 - Hours * 1h, Caller, CallerIpAddress, OperationNameValue = toupper(Op), ActivityStatusValue = "Success", ActivitySubstatusValue = "", ResourceGroup = "rg-sentinel", _ResourceId, CorrelationId = strcat(Op, Hours, Item), Properties = "", Properties_d = bag_pack("requestbody", Body));
let CloudAppEvents = datatable(Hours:real, ActionType:string, Who:string, IPAddress:string, ObjectName:string, Raw:string)[
    205.0, "CreateCustomDetection", "terraform-deploy", "192.0.2.30", "Encoded PowerShell from Office", '{"Severity":"Medium","Frequency":"1H"}',
    130.0, "EditCustomDetection", "amelia.stone@example.com", "192.0.2.11", "Encoded PowerShell from Office", '{"Severity":"High","Frequency":"1H"}',
    60.0, "AddIndicator", "noor.malik@example.com", "192.0.2.10", "198.51.100.23", '{"IndicatorType":"IpAddress","IndicatorAction":"Block"}',
    5.1, "CreateSuppressionRule", "tom.reyes@example.com", "203.0.113.77", "Credential dumping on IT-LT-007", '{"Scope":"IT-LT-007","Action":"Hide alert"}']
    | project TimeGenerated = T0 - Hours * 1h, ActionType, AccountId = Who, AccountDisplayName = Who, IPAddress, ObjectName, RawEventData = parse_json(Raw);
let AuditLogs = datatable(Hours:real, Who:string, Role:string)[
    288.0, "jonas.berg@example.com", "Security Administrator", 216.0, "noor.malik@example.com", "Security Operator", 169.0, "amelia.stone@example.com", "Security Administrator", 130.5, "amelia.stone@example.com", "Security Administrator", 121.0, "diego.luna@example.com", "Security Administrator",
    60.4, "noor.malik@example.com", "Security Operator", 54.6, "jonas.berg@example.com", "Security Administrator", 50.7, "diego.luna@example.com", "Security Administrator", 31.5, "amelia.stone@example.com", "Security Administrator", 26.6, "amelia.stone@example.com", "Security Administrator", 9.9, "noor.malik@example.com", "Security Operator", 98.0, "amelia.stone@example.com", "Security Administrator"]
    | project TimeGenerated = T0 - Hours * 1h, OperationName = "Add member to role completed (PIM activation)", Category = "RoleManagement", Result = "success", InitiatedBy = bag_pack("user", bag_pack("userPrincipalName", Who)), TargetResources = pack_array(bag_pack("displayName", Role, "type", "Role"));
let SigninLogs = datatable(TimeGenerated:datetime, UserId:string, UserPrincipalName:string)[datetime(2026-01-01), "11111111-0000-0000-0000-000000000031", "leo.martin@example.com"] | extend TimeGenerated = T0 - 9h;
let AADServicePrincipalSignInLogs = datatable(TimeGenerated:datetime, ServicePrincipalId:string, ServicePrincipalName:string)[datetime(2026-01-01), "11111111-0000-0000-0000-000000000077", "Reporting connector"] | extend TimeGenerated = T0 - 2h;
"""

CORE = (
    PRE
    + r"""
let Since = datetime({TimeRange:startISO});
let Until = datetime({TimeRange:endISO});
let Here = iff(IsSample, "/subscriptions/0000/resourcegroups/rg-sentinel/providers/microsoft.operationalinsights/workspaces/log-sentinel", tolower("{Workspace}"));
let Group = tostring(split(Here, "/providers/")[0]);
let Minutes = (D:string) { iff(D has ":", tolong(totimespan(D) / 1m), coalesce(tolong(extract(@"P(\d+)D", 1, D)), 0) * 1440 + coalesce(tolong(extract(@"T(\d+)H", 1, D)), 0) * 60 + coalesce(tolong(extract(@"(\d+)M$", 1, D)), 0)) };
let Rank = (S:string) { case(S =~ "High", 3, S =~ "Medium", 2, S =~ "Low", 1, 0) };
let Excludes = (Q:string) { countof(Q, @"!(=|~|in|has|contains|startswith|endswith|matches)|\bnot\s*\(|leftanti", "regex") };
let Audit = materialize(SentinelAudit
    | where TimeGenerated > T0 - 90d and Status =~ "Success" and OperationName has "alertRules"
    | extend X = todynamic(ExtendedProperties)
    | extend B = parse_json(tostring(X.OriginalResourceState)).properties, A = parse_json(tostring(X.UpdatedResourceState)).properties
    | extend Action = case(OperationName endswith "Delete", "Deleted", isempty(tostring(B)), "Created", tobool(B.enabled) and not(tobool(A.enabled)), "Turned off", not(tobool(B.enabled)) and tobool(A.enabled), "Turned on", "Edited")
    | extend Why = set_difference(pack_array(
        iff(Action == "Deleted" and tobool(B.enabled), "Rule deleted", ""),
        iff(Action == "Turned off", "Rule turned off", ""),
        iff(tobool(A.suppressionEnabled) and not(coalesce(tobool(B.suppressionEnabled), false)), "Suppression turned on", ""),
        iff(isnotempty(tostring(A.severity)) and Rank(tostring(A.severity)) < Rank(tostring(B.severity)), "Severity lowered", ""),
        iff(Action == "Edited" and tolong(A.triggerThreshold) > coalesce(tolong(B.triggerThreshold), 0), "Alert threshold raised", ""),
        iff(isnotempty(tostring(B.queryFrequency)) and Minutes(tostring(A.queryFrequency)) > Minutes(tostring(B.queryFrequency)), "Runs less often", ""),
        iff(isnotempty(tostring(A.queryPeriod)) and Minutes(tostring(A.queryPeriod)) < Minutes(tostring(B.queryPeriod)), "Lookback shortened", ""),
        iff(isnotempty(tostring(A.query)) and isnotempty(tostring(B.query)) and Excludes(tostring(A.query)) > Excludes(tostring(B.query)), "Exclusion added", "")), dynamic([""]))
    | project Time = TimeGenerated, Area = "Analytics rules", Kind = "Analytics rule", Object = coalesce(SentinelResourceName, tostring(X.ResourceDisplayName)), Action, Who = tostring(X.CallerName), Ip = tostring(X.CallerIpAddress), Why, B, A);
let Audited = toscalar(Audit | take 1 | count) > 0;
let Kinds = datatable(Part:string, Area:string, Kind:string)[
    """
    + rows(KINDS)
    + r"""];
let Playbooks = SentinelHealth | where TimeGenerated > T0 - 30d and SentinelResourceType =~ "Playbook" | distinct Name = tolower(SentinelResourceName);
let Writes = materialize(AzureActivity
    | where TimeGenerated > T0 - 90d
    | where OperationNameValue has_any ("microsoft.securityinsights", "microsoft.operationalinsights", "diagnosticsettings", "datacollectionrules", "datacollectionruleassociations", "microsoft.logic", "roleassignments")
    | extend Op = tolower(OperationNameValue), P = iff(isnotempty(Properties_d), Properties_d, parse_json(Properties))
    | extend Verb = extract(@"/(write|delete|action)$", 1, Op)
    | where isnotempty(Verb)
    | extend Part = substring(Op, 0, strlen(Op) - strlen(Verb) - 1), Id = tolower(coalesce(_ResourceId, tostring(P.entity)))
    | extend Switch = extract(@"microsoft\.logic/workflows/(enable|disable)$", 1, Part)
    | extend Part = iff(isnotempty(Switch), "microsoft.logic/workflows", Part)
    | lookup kind=inner Kinds on Part
    | extend Name = tostring(split(Id, "/")[-1]), Scope = tostring(split(Id, "/providers/microsoft.authorization/")[0])
    | where Id startswith Here or Kind in ("Diagnostic setting", "Data collection rule", "Data collection rule association") or (Kind == "Playbook" and (Id startswith Group or Name in (Playbooks))) or (Kind == "Role assignment" and (Here startswith Scope or Scope startswith Group or Scope has "managementgroups"))
    | summarize Time = min(TimeGenerated), Body = take_anyif(tostring(P.requestbody), isnotempty(tostring(P.requestbody))), Reply = take_anyif(tostring(P.responseBody), isnotempty(tostring(P.responseBody))), Fresh = countif(ActivitySubstatusValue =~ "Created"), Done = countif(ActivityStatusValue in~ ("Success", "Succeeded")), Ip = take_anyif(CallerIpAddress, isnotempty(CallerIpAddress)) by CorrelationId, Verb, Switch, Kind, Area, Id, Name, Who = Caller
    | where Done > 0
    | extend Text = coalesce(Body, Reply)
    | extend A = coalesce(parse_json(Text).properties, parse_json(Text).Properties)
    | sort by Id asc, Time asc
    | extend B = iff(prev(Id) == Id, prev(A), dynamic(null)), Known = prev(Id) == Id);
let Roles = datatable(RoleId:string, Role:string)[
    """
    + rows(ROLES)
    + r"""];
let Titles = Writes | extend Title = tostring(A.displayName) | where isnotempty(Title) | summarize Title = take_any(Title) by Id;
let Azure = Writes
    | where not(Audited and Kind == "Analytics rule")
    | lookup kind=leftouter Titles on Id
    | extend RoleId = iff(Kind == "Role assignment", extract(@'(?i)"roleDefinitionId"\s*:\s*"[^"]*/([0-9a-f-]+)"', 1, Text), "")
    | lookup kind=leftouter Roles on RoleId
    | extend Action = case(Kind == "Workspace key", "Keys read", Switch == "disable", "Turned off", Switch == "enable", "Turned on", Verb == "delete", "Deleted", Known, "Edited", Fresh > 0, "Created", Kind == "Role assignment", "Created", "Saved")
    | extend Why = set_difference(pack_array(
        iff(Kind == "Automation rule" and Verb == "delete", "Automation rule deleted", ""),
        iff(Kind == "Automation rule" and tobool(A.triggeringLogic.isEnabled) == false and coalesce(tobool(B.triggeringLogic.isEnabled), true), "Automation rule turned off", ""),
        iff(Kind == "Automation rule" and tostring(A.actions) has "Closed" and not(tostring(B.actions) has "Closed"), "Closes incidents", ""),
        iff(Kind == "Playbook" and Action in ("Deleted", "Turned off"), strcat("Playbook ", tolower(Action)), ""),
        iff(Area == "Log sources" and Verb == "delete", "Log source removed", ""),
        iff(Kind == "Watchlist" and Verb == "delete", "Watchlist deleted", ""),
        iff(Kind == "Table" and tolong(A.retentionInDays) < tolong(B.retentionInDays), "Retention shortened", ""),
        iff(Kind == "Table" and tostring(A.plan) in~ ("Basic", "Auxiliary") and not(tostring(B.plan) in~ ("Basic", "Auxiliary")), strcat("Plan changed to ", A.plan), ""),
        iff(Kind == "Workspace" and toreal(A.workspaceCapping.dailyQuotaGb) > 0 and coalesce(toreal(B.workspaceCapping.dailyQuotaGb), -1.0) <= 0, "Daily cap set", "")), dynamic([""]))
    | project Time, Area, Kind, Object = case(Kind == "Diagnostic setting", strcat(Name, " on ", split(split(Id, "/providers/microsoft.insights/")[0], "/")[-1]), Kind == "Workspace key", tostring(split(Here, "/")[-1]), Kind == "Role assignment", coalesce(Role, RoleId, Name), coalesce(Title, Name)), Action, Who, Ip, Why, B, A;
let Portal = datatable(ActionType:string, Action:string, Kind:string, Effect:string)[
    """
    + rows(PORTAL)
    + r"""];
let Defender = CloudAppEvents
    | where TimeGenerated > T0 - 90d
    | lookup kind=inner Portal on ActionType
    | extend R = todynamic(RawEventData)
    | extend A = bag_remove_keys(R, dynamic(["CreationTime", "Id", "Operation", "OrganizationId", "RecordType", "UserKey", "UserType", "Version", "Workload", "UserId", "ClientIP", "ResultStatus", "AppAccessContext"]))
    | project Time = TimeGenerated, Area = "Defender portal", Kind, Object = coalesce(ObjectName, tostring(R.RuleName), tostring(R.Name), tostring(R.ObjectId), Kind), Action, Who = coalesce(tostring(R.UserId), AccountId, AccountDisplayName), Ip = IPAddress, Why = iff(isempty(Effect), dynamic([]), pack_array(Effect)), B = dynamic(null), A;
let All = materialize(union Audit, Azure, Defender | extend IsUser = Who has "@");
let First = All | summarize First = min(Time) by Who;
let FirstIp = All | where isnotempty(Ip) | summarize FirstIp = min(Time) by Who, Ip;
let Deployed = All | where not(IsUser) | distinct Area, Object | extend Pipeline = true;
let Oldest = toscalar(All | summarize min(Time));
let Changes = materialize(All
    | where Time between (Since .. Until)
    | lookup kind=leftouter First on Who
    | lookup kind=leftouter FirstIp on Who, Ip
    | lookup kind=leftouter Deployed on Area, Object
    | extend Local = datetime_utc_to_local(Time, Zone)
    | extend Flags = set_difference(pack_array(
        iff(First >= Since and Oldest < Since - 7d, "New account", ""),
        iff(FirstIp >= Since and First < Since, "New IP address", ""),
        iff(IsUser and (hourofday(Local) < 7 or hourofday(Local) >= 19 or dayofweek(Local) in (0d, 6d)), "Outside working hours", ""),
        iff(IsUser and Pipeline == true, "Outside deployment", "")), dynamic([""]))
    | extend Effect = strcat_array(Why, ", "), Key = tostring(hash(strcat(iff(IsSample, tostring((T0 - Time) / 1m), tostring(Time)), Area, Object, Who, Action)))
    | where ("{Callers}" == "all" or ("{Callers}" == "users") == IsUser));
"""
)

SHOWN = """
| where Area in ({Areas})
"""

ACT = wb.icons(
    "Action",
    [("Deleted", "cancelled"), ("Turned off", "disabled"), ("Created", "success"), ("Turned on", "success"), ("Keys read", "2")],
    default="info",
    width="15ch",
)
EFFECT = wb.icons("Effect", [("", "Blank")], default="Important", width="30ch")
NAMES = """
let Label = dynamic({"enabled": "Enabled", "severity": "Severity", "queryFrequency": "Run every", "queryPeriod": "Lookback", "triggerThreshold": "Alert threshold", "triggerOperator": "Alert operator", "suppressionEnabled": "Suppression", "suppressionDuration": "Suppression period", "entityMappings": "Entity mapping", "displayName": "Name",
    "retentionInDays": "Retention, days", "totalRetentionInDays": "Total retention, days", "plan": "Table plan", "principalId": "Principal ID", "principalType": "Principal type", "roleDefinitionId": "Role definition", "triggeringLogic": "Conditions", "actions": "Actions", "order": "Order", "description": "Description"});
"""


def build():
    b = wb.Book("Configuration changes")
    header(
        b,
        "Configuration changes",
        "Changes to analytics rules, automation, log sources, watchlists, the workspace, access and the Defender portal, with values before and after.",
        (14 * D, [D, 7 * D, 14 * D, 30 * D, 60 * D]),
        ABOUT,
        READS,
        live(
            [
                "SentinelAudit",
                "AzureActivity",
                "CloudAppEvents",
                "AuditLogs",
                "SecurityAlert",
                "SecurityIncident",
                "SentinelHealth",
                "SigninLogs",
                "AADServicePrincipalSignInLogs",
            ]
        ),
        sample(w.INCIDENTS, w.HEALTH, w.AUDIT, SAMPLE),
        multi=False,
        extra=[
            wb.p_static(b, "Areas", "Areas", [(a, a) for a in AREAS], ["value::all"], multi=True, quote="'", delimiter=",", kind=2),
            wb.p_static(b, "Callers", "Changed by", [("all", "Users and applications"), ("users", "Users"), ("apps", "Applications")], "all"),
        ],
        after=[wb.p_book(b, "EntityBook", "Entity investigation")],
    )
    b.add(
        summary(
            "summary",
            CORE
            + """
let Open = Changes | where Action in ("Turned off", "Turned on") | summarize arg_max(Time, Action, Who) by Area, Object | where Action == "Turned off";
let Checks = union
    (Changes | summarize N = count(), Users = dcountif(Who, IsUser), Apps = dcountif(Who, not(IsUser))
        | project O = 1, State = "Info", Check = "Changes", Result = Some(N, "change", "changes"), Details = strcat(Some(Users, "user", "users"), ", ", Some(Apps, "application", "applications"))),
    (Changes | where isnotempty(Effect) | order by Time desc | summarize N = count(), Risky = countif(Flags has "New"), L = make_list(strcat(Object, " (", tolower(Effect), ")"), 4)
        | project O = 2, State = case(Risky > 0, "Critical", N > 0, "Warning", "Healthy"), Check = "Effect on detection", Result = iff(N == 0, "None", strcat(N, iff(N == 1, " change reduces", " changes reduce"), " detection")), Details = strcat_array(L, ", ")),
    (Open | order by Time asc | summarize N = count(), L = make_list(strcat(Object, ", ", Took(T0 - Time), ", ", Who), 3)
        | project O = 3, State = iff(N > 0, "Warning", "Healthy"), Check = "Rules and playbooks turned off", Result = iff(N == 0, "None", strcat(N, " still off")), Details = strcat_array(L, ". ")),
    (Changes | where Area == "Log sources" and Action == "Deleted" | order by Time desc | summarize N = count(), L = make_list(strcat(Kind, " ", Object, " by ", Who), 3)
        | project O = 4, State = iff(N > 0, "Critical", "Healthy"), Check = "Log sources removed", Result = iff(N == 0, "None", tostring(N)), Details = strcat_array(L, ". ")),
    (Changes | where Area == "Access" | order by Time desc | summarize Roles = countif(Kind == "Role assignment" and Action == "Created"), Keys = countif(Kind == "Workspace key"), Who = make_set(Who, 3)
        | project O = 5, State = iff(Roles + Keys > 0, "Warning", "Healthy"), Check = "Access", Result = iff(Roles + Keys == 0, "No changes", strcat(Some(Roles, "role assigned", "roles assigned"), iff(Keys > 0, ", workspace keys read", ""))), Details = strcat_array(Who, ", ")),
    (Changes | where Flags has "Outside deployment" | summarize N = dcount(strcat(Area, Object)), L = make_set(Object, 3)
        | project O = 6, State = iff(N > 0, "Warning", "Healthy"), Check = "Outside deployment", Result = iff(N == 0, "None", strcat(Some(N, "object", "objects"), " changed by users")), Details = strcat_array(L, ", ")),
    (Changes | where Flags has "New" | summarize Ips = make_set(Ip, 3), N = count() by Who | summarize N = count(), L = make_list(strcat(Who, " from ", strcat_array(Ips, ", ")), 3)
        | project O = 7, State = iff(N > 0, "Warning", "Healthy"), Check = "New accounts and IP addresses", Result = iff(N == 0, "None", Some(N, "account", "accounts")), Details = strcat_array(L, ". ")),
    (print O = 8, State = "Warning", Check = "Audit data", Result = "No analytics rule audit records", Details = "Turn on Auditing and health monitoring in the Sentinel settings" | where not(Audited));
Checks
""",
        )
    )
    b.add(
        wb.tabs(
            b,
            "tabs",
            "Tab",
            [("changes", "Changes"), ("off", "Turned off"), ("results", "Alerts before and after"), ("access", "Access"), ("accounts", "Accounts")],
        )
    )

    # ---- all changes, with what one of them changed
    picked = wb.when("Change", "", "isNotEqualTo")
    b.add(
        wb.group(
            "changes",
            [
                wb.chart(
                    "changes chart",
                    CORE + SHOWN.join(["Changes", "| summarize Changes = count() by bin(Time, {TimeRange:grain}), Area\n"]),
                    "barchart",
                    title="Changes over time",
                    size=1,
                    unit=17,
                ),
                wb.table(
                    "changes table",
                    CORE
                    + SHOWN.join(
                        [
                            "Changes",
                            """| order by Time desc
| project Time, Action, Object, Kind, Effect, Who, Ip, Flags = strcat_array(Flags, ", "), Key, Query = iff(isnotempty(tostring(A.query)) or isnotempty(tostring(B.query)), "yes", "")
""",
                        ]
                    ),
                    [
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        ACT,
                        wb.fmt("Object", wb.TXT, width="38ch"),
                        wb.fmt("Kind", wb.TXT, width="22ch"),
                        EFFECT,
                        wb.fmt("Who", wb.TXT, width="27ch"),
                        wb.fmt("Ip", wb.TXT, width="15ch"),
                        wb.icons("Flags", [("", "Blank")], default="2"),
                        wb.fmt("Key", wb.HIDDEN),
                        wb.fmt("Query", wb.HIDDEN),
                    ],
                    labels={"Action": "Change", "Object": "Name", "Kind": "Type", "Effect": "Effect on detection", "Who": "Changed by", "Ip": "IP address"},
                    title="Changes. Select a row for the values before and after.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No changes in the selected period.",
                    nodata_style=3,
                    export=[("Key", "Change", ""), ("Object", "ChangeName", ""), ("Who", "Account", ""), ("Query", "HasQuery", "")],
                ),
                wb.group(
                    "change detail",
                    [
                        wb.table(
                            "change values",
                            CORE
                            + NAMES
                            + """
Changes
| where Key == "{Change}"
| take 1
| extend B = iff(isnull(B), dynamic({}), B), A = iff(isnull(A), dynamic({}), A)
| mv-expand Name = set_union(bag_keys(B), bag_keys(A)) to typeof(string)
| extend Before = tostring(B[Name]), After = tostring(A[Name])
| where Before != After and Name !in ("query", "lastModifiedUtc")
| project Property = coalesce(tostring(Label[Name]), Name), Before = substring(Before, 0, 400), After = substring(After, 0, 400)
| order by Property asc
""",
                            [wb.fmt("Property", wb.TXT, width="26ch"), wb.fmt("Before", wb.TXT, width="60ch"), wb.fmt("After", wb.TXT)],
                            title="{ChangeName}: values before and after",
                            size=4,
                            time=90,
                            filter_=False,
                            nodata="No other values recorded for this change.",
                            nodata_style=4,
                        ),
                        wb.table(
                            "change query",
                            CORE
                            + r"""
let One = materialize(Changes | where Key == "{Change}" | take 1 | project Bq = replace_string(tostring(B.query), "\r", ""), Aq = replace_string(tostring(A.query), "\r", ""));
let Old = One | mv-expand with_itemindex = N Line = split(Bq, "\n") to typeof(string) | project N = tolong(N), Line, Bare = trim(@"\s+", Line);
let New = One | mv-expand with_itemindex = N Line = split(Aq, "\n") to typeof(string) | project N = tolong(N), Line, Bare = trim(@"\s+", Line);
let Same = Old | join kind=inner New on Bare | summarize OldN = min(N), NewN = min(N1) by Bare | extend K = 1;
let Dropped = Old | join kind=leftanti New on Bare | extend K = 1
    | join kind=leftouter Same on K | summarize After = max(iff(OldN < N, NewN, -1)) by N, Line
    | project P = After * 1000 + 1 + N, State = "Removed", Line;
let Kept = New | join kind=leftouter (Old | distinct Bare | extend Was = true) on Bare | project P = N * 1000 + iff(Was == true, 0, 500), State = iff(Was == true, "", "Added"), Line;
union Kept, Dropped
| where isnotempty(Line)
| order by P asc
| project State, Line = strcat(strrep("\u00a0", strlen(Line) - strlen(trim_start(@"\s+", Line))), trim_start(@"\s+", Line))
""",
                            [wb.colours("State", [("Added", "green"), ("Removed", "redBright")], width="12ch"), wb.fmt("Line", wb.TXT)],
                            labels={"State": "Change", "Line": "Query"},
                            title="{ChangeName}: query",
                            size=0,
                            time=90,
                            filter_=False,
                            visible=wb.when("HasQuery", "yes"),
                        ),
                        wb.links(
                            b,
                            "change link",
                            [
                                wb.open_book(
                                    "EntityBook",
                                    "Open entity investigation: {Account}",
                                    [("Entity", "Account"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                                )
                            ],
                            visible=[wb.when("EntityBook", "", "isNotEqualTo"), wb.when("Account", "", "isNotEqualTo")],
                        ),
                    ],
                    visible=picked,
                    border=True,
                    margin="8px 0",
                ),
            ],
            visible=wb.when("Tab", "changes"),
        )
    )

    b.add(
        wb.group(
            "off",
            [
                wb.table(
                    "off table",
                    CORE
                    + """
All
| where Action in ("Turned off", "Turned on", "Deleted")
| sort by Area asc, Object asc, Time asc
| extend Ended = iff(next(Object) == Object and next(Area) == Area and next(Action) == "Turned on", next(Time), datetime(null))
| where Action == "Turned off" and (isnull(Ended) or Ended > Since)
| project State = iff(isnull(Ended), "Off", "On again"), Object, Kind, Off = Time, Ended, Length = Took(coalesce(Ended, T0) - Time), Who, Ip
| order by State asc, Off desc
""",
                    [
                        wb.icons("State", [("Off", "disabled"), ("On again", "success")], width="13ch"),
                        wb.fmt("Object", wb.TXT, width="40ch"),
                        wb.fmt("Kind", wb.TXT, width="18ch"),
                        wb.fmt("Off", wb.DATE, width="20ch"),
                        wb.fmt("Ended", wb.DATE, width="20ch"),
                        wb.fmt("Length", wb.TXT, width="14ch"),
                        wb.fmt("Who", wb.TXT, width="28ch"),
                        wb.fmt("Ip", wb.TXT),
                    ],
                    labels={
                        "State": "Status",
                        "Object": "Name",
                        "Kind": "Type",
                        "Off": "Turned off",
                        "Ended": "Turned on",
                        "Length": "Duration",
                        "Who": "Turned off by",
                        "Ip": "IP address",
                    },
                    title="Rules and playbooks turned off",
                    size=0,
                    filter_=False,
                    excel=True,
                    nodata="Nothing was turned off in the selected period.",
                    nodata_style=3,
                ),
                wb.table(
                    "off effect",
                    CORE
                    + """
Changes
| where isnotempty(Effect)
| mv-expand Why to typeof(string)
| join kind=leftouter (All | summarize Last = max(Time) by Area, Object) on Area, Object
| project Effect = Why, Object, Time, Since = Took(T0 - Time), Who, Ip, Again = iff(Last > Time, "Changed again", ""), Flags = strcat_array(Flags, ", ")
| order by Time desc
""",
                    [
                        wb.icons("Effect", [], default="Important", width="30ch"),
                        wb.fmt("Object", wb.TXT, width="42ch"),
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("Since", wb.TXT, width="13ch"),
                        wb.fmt("Who", wb.TXT, width="28ch"),
                        wb.fmt("Ip", wb.TXT, width="15ch"),
                        wb.icons("Again", [("", "Blank")], default="info", width="17ch"),
                        wb.icons("Flags", [("", "Blank")], default="2"),
                    ],
                    labels={
                        "Effect": "Effect on detection",
                        "Object": "Name",
                        "Since": "In place for",
                        "Who": "Changed by",
                        "Ip": "IP address",
                        "Again": "Later",
                    },
                    title="Changes that reduce detection",
                    size=0,
                    excel=True,
                    nodata="No changes that reduce detection.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "off"),
        )
    )

    # ---- what a rule change did to its alerts
    rules = (
        CORE
        + """
let Edits = Changes | where Area == "Analytics rules" and Action != "Deleted" | summarize arg_max(Time, Who, Action, Effect) by Rule = Object;
let Closed = SecurityIncident
    | where TimeGenerated > Since - 14d
    | summarize arg_max(TimeGenerated, Classification, AlertIds) by IncidentNumber
    | mv-expand AlertId = AlertIds to typeof(string)
    | summarize Classification = take_any(Classification) by AlertId;
let Alerts = materialize(SecurityAlert
    | where TimeGenerated > Since - 14d
    | extend Rule = coalesce(tostring(parse_json(ExtendedProperties)["Analytic Rule Name"]), AlertName)
    | where Rule in (Edits)
    | summarize At = min(TimeGenerated) by SystemAlertId, Rule
    | lookup kind=leftouter Closed on $left.SystemAlertId == $right.AlertId);
"""
    )
    b.add(
        wb.group(
            "results",
            [
                wb.table(
                    "results table",
                    rules
                    + """
Edits
| extend Days = min_of((T0 - Time) / 1d, 14.0)
| join kind=leftouter Alerts on Rule
| summarize Was = countif(At between ((Time - 14d) .. Time)), Is = countif(At > Time and At <= Time + 14d), WasFalse = countif(At between ((Time - 14d) .. Time) and Classification == "FalsePositive"), IsFalse = countif(At > Time and Classification == "FalsePositive") by Rule, Time, Who, Effect, Action, Days
| extend Before = Was / 14.0, After = iff(Days >= 1, Is / Days, real(null))
| project State = case(Days < 1, "Less than a day", After < Before * 0.7, "Fewer alerts", After > Before * 1.3, "More alerts", "No clear change"), Rule, Time, Who, Effect = coalesce(Effect, Action), Before = round(Before, 1), After = round(After, 1), FalseBefore = iff(Was > 0, round(100.0 * WasFalse / Was, 0), real(null)), FalseAfter = iff(Is > 0, round(100.0 * IsFalse / Is, 0), real(null))
| order by Time desc
""",
                    [
                        wb.icons(
                            "State", [("Fewer alerts", "trenddown"), ("More alerts", "trendup"), ("Less than a day", "pending")], default="right", width="19ch"
                        ),
                        wb.fmt("Rule", wb.TXT, width="40ch"),
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("Who", wb.TXT, width="27ch"),
                        wb.fmt("Effect", wb.TXT, width="26ch"),
                        wb.fmt("Before", wb.BARUNDER, width="13ch", palette="gray", lo=0),
                        wb.fmt("After", wb.BARUNDER, width="13ch", palette="blue", lo=0),
                        wb.fmt("FalseBefore", wb.HEAT, width="15ch", palette="orange", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("FalseAfter", wb.HEAT, width="15ch", palette="orange", lo=0, hi=100, unit=1, decimals=0),
                    ],
                    labels={
                        "State": "Result",
                        "Time": "Last change",
                        "Who": "Changed by",
                        "Effect": "Change",
                        "Before": "Alerts per day before",
                        "After": "Alerts per day after",
                        "FalseBefore": "False positives before",
                        "FalseAfter": "False positives after",
                    },
                    title="Alerts 14 days before and after the last change to each rule. Select a rule for its history.",
                    size=0,
                    excel=True,
                    nodata="No analytics rule changes in the selected period.",
                    nodata_style=3,
                    export=[("Rule", "Rule", "")],
                ),
                wb.chart(
                    "results chart",
                    rules
                    + """
union
    (Alerts | where Rule == "{Rule:escapejson}" | make-series Value = count() default=0 on At from bin(Since - 14d, 1d) to T0 step 1d | mv-expand At to typeof(datetime), Value to typeof(long) | project Day = At, Series = "Alerts", Value),
    (All | where Object == "{Rule:escapejson}" and Time > Since - 14d | summarize Value = count() by Day = bin(Time, 1d) | extend Series = "Changes to the rule")
""",
                    "barchart",
                    series=[("Alerts", "blue"), ("Changes to the rule", "orange")],
                    title="{Rule}: alerts and changes per day",
                    size=1,
                    unit=17,
                    visible=wb.when("Rule", "", "isNotEqualTo"),
                ),
            ],
            visible=wb.when("Tab", "results"),
        )
    )

    # ---- access
    b.add(
        wb.group(
            "access",
            [
                wb.table(
                    "access roles",
                    CORE
                    + r"""
let Given = materialize(Writes
    | where Kind == "Role assignment" and Time between (Since .. Until)
    | extend RoleId = extract(@'(?i)"roleDefinitionId"\s*:\s*"[^"]*/([0-9a-f-]+)"', 1, Text), PrincipalId = extract(@'(?i)"principalId"\s*:\s*"([0-9a-f-]+)"', 1, Text), Type = extract(@'(?i)"principalType"\s*:\s*"(\w+)"', 1, Text), Scope = tostring(split(Id, "/providers/microsoft.authorization/")[0]));
let Named = union
    (SigninLogs | where TimeGenerated > T0 - 14d and UserId in (Given | project PrincipalId) | summarize Holder = take_any(UserPrincipalName) by PrincipalId = UserId),
    (AADServicePrincipalSignInLogs | where TimeGenerated > T0 - 14d and ServicePrincipalId in (Given | project PrincipalId) | summarize Holder = take_any(ServicePrincipalName) by PrincipalId = ServicePrincipalId);
Given
| lookup kind=leftouter Roles on RoleId
| lookup kind=leftouter Named on PrincipalId
| lookup kind=leftouter (Changes | project Time, Who, Flags) on Time, Who
| project State = iff(Role in ("Owner", "Contributor", "User Access Administrator", "Role Based Access Control Administrator", "Microsoft Sentinel Contributor", "Log Analytics Contributor", "Security Admin"), "Write access", "Limited"), Time, Action = iff(Verb == "delete", "Removed", "Assigned"), Role = coalesce(Role, RoleId), Principal = coalesce(Holder, PrincipalId), Type = case(Type == "ServicePrincipal", "Service principal", Type), Scope = case(Scope has "/providers/", tostring(split(Scope, "/")[-1]), Scope has "/resourcegroups/", strcat("Resource group ", split(Scope, "/")[-1]), Scope has "/subscriptions/", "Subscription", "Management group"), Who, Ip, Flags = strcat_array(Flags, ", ")
| order by Time desc
""",
                    [
                        wb.icons("State", [("Write access", "2")], default="info", width="16ch"),
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("Action", wb.TXT, width="11ch"),
                        wb.fmt("Role", wb.TXT, width="33ch"),
                        wb.fmt("Principal", wb.TXT, width="28ch"),
                        wb.fmt("Type", wb.TXT, width="17ch"),
                        wb.fmt("Scope", wb.TXT, width="28ch"),
                        wb.fmt("Who", wb.TXT, width="27ch"),
                        wb.fmt("Ip", wb.TXT, width="15ch"),
                        wb.icons("Flags", [("", "Blank")], default="2"),
                    ],
                    labels={"State": "Access", "Action": "Change", "Principal": "Assigned to", "Who": "Changed by", "Ip": "IP address"},
                    title="Role assignments that cover the workspace",
                    size=0,
                    excel=True,
                    nodata="No role assignments changed in the selected period.",
                    nodata_style=3,
                ),
                wb.table(
                    "access activations",
                    CORE
                    + """
AuditLogs
| where TimeGenerated between (Since .. Until) and OperationName has "completed (PIM activation)"
| extend Who = tostring(InitiatedBy.user.userPrincipalName), Role = tostring(TargetResources[0].displayName)
| project Start = TimeGenerated, Who, Role
| join kind=leftouter (Changes | project Who, Time, Object, Effect) on Who
| summarize N = countif(Time between (Start .. (Start + 8h))), Names = make_set_if(Object, Time between (Start .. (Start + 8h)), 4), Reduced = countif(isnotempty(Effect) and Time between (Start .. (Start + 8h))) by Start, Who, Role
| order by Start desc
| project Start, Who, Role, N, Reduced, Names = strcat_array(Names, ", ")
""",
                    [
                        wb.fmt("Start", wb.DATE, width="20ch"),
                        wb.fmt("Who", wb.TXT, width="28ch"),
                        wb.fmt("Role", wb.TXT, width="26ch"),
                        wb.fmt("N", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                        wb.fmt("Reduced", wb.HEAT, width="17ch", palette="orange", lo=0),
                        wb.fmt("Names", wb.TXT),
                    ],
                    labels={"Start": "Activated", "Who": "Account", "N": "Changes", "Reduced": "Reduced detection", "Names": "Changed in the next 8 hours"},
                    title="Role activations and the changes that followed",
                    size=0,
                    excel=True,
                    nodata="No role activations in the selected period.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "access"),
        )
    )

    b.add(
        wb.group(
            "accounts",
            [
                wb.table(
                    "accounts table",
                    CORE
                    + """
let Activated = AuditLogs
    | where TimeGenerated > Since - 1d and OperationName has "completed (PIM activation)"
    | project Who = tostring(InitiatedBy.user.userPrincipalName), Start = TimeGenerated;
let Uses = toscalar(Activated | take 1 | count) > 0;
let Covered = Changes | join kind=inner Activated on Who | where Time between (Start .. (Start + 12h)) | distinct Key, Covered = true;
Changes
| lookup kind=leftouter Covered on Key
| summarize N = count(), Reduced = countif(isnotempty(Effect)), Areas = make_set(Area), Ips = make_set(Ip, 5), Outside = countif(Flags has "Outside working hours"), Fresh = countif(Flags has "New"), Bare = countif(not(coalesce(Covered, false))), Last = max(Time) by Who, IsUser
| project State = case(Fresh > 0 and Reduced > 0, "Critical", Reduced > 0 or Fresh > 0, "Warning", "Info"), Who, Kind = iff(IsUser, "User", "Application"), N, Reduced, Areas = strcat_array(Areas, ", "), Ips = strcat_array(Ips, ", "), Outside, Bare = iff(IsUser and Uses, tostring(Bare), ""), Last
| order by case(State == "Critical", 0, State == "Warning", 1, 2) asc, N desc
""",
                    [
                        wb.icons("State", [("Critical", "4"), ("Warning", "2")], default="info", width="13ch"),
                        wb.fmt("Who", wb.TXT, width="28ch"),
                        wb.fmt("Kind", wb.TXT, width="13ch"),
                        wb.fmt("N", wb.BARUNDER, width="11ch", palette="blue", lo=0),
                        wb.fmt("Reduced", wb.HEAT, width="17ch", palette="orange", lo=0),
                        wb.fmt("Areas", wb.TXT, width="42ch"),
                        wb.fmt("Ips", wb.TXT, width="28ch"),
                        wb.fmt("Outside", wb.BARUNDER, width="17ch", palette="purple", lo=0),
                        wb.fmt("Bare", wb.TXT, width="22ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "State": "Status",
                        "Who": "Account",
                        "Kind": "Type",
                        "N": "Changes",
                        "Reduced": "Reduced detection",
                        "Ips": "IP addresses",
                        "Outside": "Outside hours",
                        "Bare": "Without role activation",
                        "Last": "Last change",
                    },
                    title="Accounts that made changes",
                    size=0,
                    excel=True,
                    nodata="No changes in the selected period.",
                    nodata_style=3,
                    export=[("Who", "Account", "")],
                ),
                wb.links(
                    b,
                    "account link",
                    [
                        wb.open_book(
                            "EntityBook",
                            "Open entity investigation: {Account}",
                            [("Entity", "Account"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                        )
                    ],
                    visible=[wb.when("EntityBook", "", "isNotEqualTo"), wb.when("Account", "", "isNotEqualTo")],
                ),
            ],
            visible=wb.when("Tab", "accounts"),
        )
    )
    return b
