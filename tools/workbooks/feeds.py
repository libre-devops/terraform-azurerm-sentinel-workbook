"""What the workbooks on data sources share: which tables arrive, and which rules read them."""

from common import PRE

DELAYED = [
    "SigninLogs",
    "AADNonInteractiveUserSignInLogs",
    "AuditLogs",
    "OfficeActivity",
    "AzureActivity",
    "SecurityEvent",
    "WindowsEvent",
    "Syslog",
    "CommonSecurityLog",
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "DeviceFileEvents",
    "DeviceEvents",
    "DeviceLogonEvents",
    "EmailEvents",
    "UrlClickEvents",
    "CloudAppEvents",
    "IdentityLogonEvents",
    "IdentityDirectoryEvents",
    "AWSCloudTrail",
    "AzureDiagnostics",
]


RULE_TEXT = """
// The query of each rule, from its last alert or its last recorded change.
let RuleText = materialize(union isfuzzy=true
    (SecurityAlert
        | where TimeGenerated > T0 - 90d and ProductName has "Sentinel"
        | extend X = parse_json(ExtendedProperties)
        | where isnotempty(X.Query)
        | project At = TimeGenerated, Rule = coalesce(trim(@'[\\[\\]"\\s]+', tostring(X["Analytic Rule Name"])), AlertName), Query = tostring(X.Query), Tactics = split(replace_string(Tactics, " ", ""), ","), Ids = extract_all(@"(T\\d{4})", Techniques)),
    (SentinelAudit
        | where TimeGenerated > T0 - 90d and OperationName has "alertRules"
        | extend After = parse_json(tostring(todynamic(ExtendedProperties).UpdatedResourceState)).properties
        | where isnotempty(After.query)
        | project At = TimeGenerated, Rule = coalesce(SentinelResourceName, tostring(After.displayName)), Query = tostring(After.query), Tactics = todynamic(After.tactics), Ids = extract_all(@"(T\\d{4})", tostring(After.techniques)))
    | summarize arg_max(At, Query, Tactics, Ids) by Rule);
"""

DELAYS = (
    """
// Ingestion delay over the last six hours, in minutes.
let Delays = union isfuzzy=true
    (datatable(Late:real, Seen:long, Table:string)[]),
    """
    + ",\n    ".join(
        f'({t} | where TimeGenerated > T0 - 6h | summarize Late = percentile((ingestion_time() - TimeGenerated) / 1m, 95), Seen = count() | extend Table = "{t}")'
        for t in DELAYED
    )
    + """;
"""
)

SAMPLE_DELAYS = """
let Delays = datatable(Table:string, Late:real, Seen:long)["SigninLogs", 9.4, 41000, "AADNonInteractiveUserSignInLogs", 11.2, 260000, "AuditLogs", 6.1, 3100, "OfficeActivity", 31.0, 18000, "AzureActivity", 8.3, 900, "SecurityEvent", 2.2, 310000, "Syslog", 1.1, 90000, "DeviceProcessEvents", 6.8, 150000, "DeviceNetworkEvents", 7.9, 120000, "DeviceFileEvents", 7.1, 80000, "EmailEvents", 5.2, 9000, "CloudAppEvents", 12.5, 21000, "IdentityLogonEvents", 6.6, 15000, "AzureDiagnostics", 3.9, 70000];
"""

SAMPLE_RULE_TEXT = """
let RuleText = datatable(Rule:string, Tactics:dynamic, Ids:dynamic, Query:string)[
    "Rare process on a server", dynamic(["Execution"]), dynamic(["T1059"]), "DeviceProcessEvents | join SecurityEvent",
    "Impossible travel", dynamic(["InitialAccess"]), dynamic(["T1078"]), "SigninLogs",
    "Brute force against RDP", dynamic(["CredentialAccess"]), dynamic(["T1110"]), "SecurityEvent",
    "Password spray against many accounts", dynamic(["CredentialAccess"]), dynamic(["T1110"]), "SigninLogs | union AADNonInteractiveUserSignInLogs",
    "Sign-in from a country new to the user", dynamic(["InitialAccess"]), dynamic(["T1078"]), "SigninLogs",
    "Inbox rule hides or forwards mail", dynamic(["Collection", "DefenseEvasion"]), dynamic(["T1114", "T1564"]), "OfficeActivity",
    "Mass download from SharePoint", dynamic(["Exfiltration"]), dynamic(["T1567"]), "OfficeActivity",
    "Connection to a known bad address", dynamic(["CommandAndControl"]), dynamic(["T1071"]), "CommonSecurityLog | union DeviceNetworkEvents | join ThreatIntelIndicators",
    "Privileged role assigned outside PIM", dynamic(["PrivilegeEscalation", "Persistence"]), dynamic(["T1098"]), "AuditLogs",
    "MFA method added after a risky sign-in", dynamic(["Persistence"]), dynamic(["T1556", "T1098"]), "AuditLogs | join SigninLogs",
    "New local administrator on a device", dynamic(["PrivilegeEscalation"]), dynamic(["T1136"]), "DeviceEvents",
    "DNS tunnelling", dynamic(["CommandAndControl"]), dynamic(["T1071"]), "DnsEvents"];
"""

CORE = (
    PRE
    + """
let Areas = (t:string) { case(
    t startswith "Device", "Devices",
    t startswith "Email" or t startswith "UrlClick", "Email",
    t startswith "Identity" or t startswith "AAD" or t in ("SigninLogs", "AuditLogs", "MicrosoftGraphActivityLogs", "BehaviorAnalytics"), "Identity",
    t in ("OfficeActivity", "CloudAppEvents", "CopilotActivity", "PowerBIActivity"), "Microsoft 365",
    t startswith "Security" or t startswith "Sentinel" or t startswith "ThreatIntel" or t startswith "Alert" or t startswith "Behavior", "Sentinel",
    t startswith "Azure" or t startswith "AZFW" or t startswith "Storage" or t startswith "Container" or t startswith "Kube" or t startswith "AKS" or t startswith "App", "Azure",
    t startswith "AWS" or t startswith "GCP" or t startswith "Okta", "Other clouds",
    t in ("SecurityEvent", "WindowsEvent", "Event", "Syslog", "CommonSecurityLog", "DnsEvents", "W3CIISLog", "Heartbeat", "Perf"), "Servers and network",
    t endswith "_CL", "Custom", "Other") };
let ToTime = (h:real) { Took(h * 1h) };
let Hours = materialize(Usage | where TimeGenerated > T0 - 30d | summarize Mb = sum(Quantity) by Table = DataType, Hour = bin(TimeGenerated, 1h));
let Newest = toscalar(Hours | summarize max(Hour));
let Tables = materialize(Hours
    | sort by Table asc, Hour asc
    | extend Gap = iff(prev(Table) == Table, (Hour - prev(Hour)) / 1h - 1.0, 0.0), Back = toint((Newest - Hour) / 1d)
    | summarize Last = max(Hour), UsualGap = percentile(Gap, 99), Today = sumif(Mb, Back == 0), Total = sum(Mb), Days = dcount(Back),
        W1 = sumif(Mb, Back == 7), W2 = sumif(Mb, Back == 14), W3 = sumif(Mb, Back == 21) by Table
    | extend Quiet = (Newest - Last) / 1h
    | extend Weeks = array_sort_asc(set_difference(pack_array(W1, W2, W3), dynamic([0])))
    | extend Usual = coalesce(todouble(Weeks[toint(array_length(Weeks) / 2)]), 0.0)
    | join kind=leftouter (Delays | where Seen > 0) on Table
    | extend State = case(Quiet >= max_of(3.0, 2.0 * UsualGap + 2.0), "Stopped", Usual > 5 and Today < 0.5 * Usual, "Below normal", Usual > 5 and Today > 2.0 * Usual, "Above normal", "Normal")
    | project Table, Area = Areas(Table), State, Last, Quiet, UsualGap, Today, Usual, Total, Days, Late);
let Known = dynamic(["SigninLogs","AADNonInteractiveUserSignInLogs","AADServicePrincipalSignInLogs","AADManagedIdentitySignInLogs","AADUserRiskEvents","AuditLogs","OfficeActivity","AzureActivity","SecurityEvent","WindowsEvent","Event","Syslog","CommonSecurityLog","SecurityAlert","SecurityIncident","DeviceProcessEvents","DeviceNetworkEvents","DeviceFileEvents","DeviceRegistryEvents","DeviceImageLoadEvents","DeviceLogonEvents","DeviceEvents","DeviceInfo","EmailEvents","EmailUrlInfo","EmailAttachmentInfo","EmailPostDeliveryEvents","UrlClickEvents","IdentityInfo","IdentityLogonEvents","IdentityQueryEvents","IdentityDirectoryEvents","CloudAppEvents","BehaviorAnalytics","ThreatIntelligenceIndicator","ThreatIntelIndicators","AzureDiagnostics","StorageBlobLogs","AWSCloudTrail","AWSGuardDuty","GCPAuditLogs","OktaSSO","DnsEvents","W3CIISLog","AZFWApplicationRule","AZFWNetworkRule","AZFWIdpsSignature","AZFWThreatIntel","MicrosoftGraphActivityLogs","CopilotActivity"]);
let Present = toscalar(Tables | summarize make_set(Table, 2000));
let Alive = toscalar(Tables | where State != "Stopped" and Quiet < 72 | summarize make_set(Table, 2000));
let Runs = materialize(SentinelHealth
    | where TimeGenerated > T0 - 30d and SentinelResourceType =~ "Analytics rule"
    | extend Every = totimespan(tostring(ExtendedProperties.QueryFrequency)), Look = totimespan(tostring(ExtendedProperties.QueryPeriod))
    | summarize LastGood = maxif(TimeGenerated, Status =~ "Success"), Failed = countif(Status !~ "Success"), arg_max(TimeGenerated, Status, Description, Reason, Every, Look, SentinelResourceKind) by Rule = SentinelResourceName
    | project-rename LastRun = TimeGenerated);
let Reads = materialize(RuleText
    | extend Words = extract_all(@"\\b([A-Z][A-Za-z0-9_]{3,60})\\b", replace_regex(Query, @"//[^\\n]*", ""))
    | extend Needs = set_intersect(Words, set_union(Known, Present))
    | project Rule, Tactics, Ids, Needs);
let Rules = materialize(Runs
    | join kind=leftouter Reads on Rule
    | extend Needs = iff(coalesce(array_length(Needs), 0) > 0, Needs, dynamic([""]))
    | mv-expand Table = Needs to typeof(string)
    | join kind=leftouter (Tables | project Table, Feed = State, Late) on Table
    | extend Gone = Table != "" and (Feed == "Stopped" or isempty(Feed))
    | summarize take_any(LastRun, LastGood, Failed, Status, Description, Reason, Every, Look, SentinelResourceKind), Silent = make_set_if(Table, Gone), Reading = countif(Table != ""), (Worst, Slow) = arg_max(Late, Table) by Rule
    | extend Overlap = Look - Every
    | extend State = case(
        Status !~ "Success", "Failing",
        LastRun < Newest - max_of(4 * Every, 4h), "Not running",
        Reading > 0 and array_length(Silent) == Reading, "No data",
        array_length(Silent) > 0, "Partial data",
        SentinelResourceKind =~ "Scheduled" and isnotempty(Slow) and Every <= 1d and Worst * 1m > Overlap and (Worst * 1m) / Every > 0.05, "Late data",
        Reading == 0, "Not evaluated",
        "Healthy"));
"""
)
