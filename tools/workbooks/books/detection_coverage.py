import data as w
import wb
from catalogue import CATALOGUE
from common import D, header, live, sample, summary
from feeds import CORE, RULE_TEXT, SAMPLE_RULE_TEXT

ABOUT = """
### Definitions
- **Active**: the analytics rule has run or raised an alert in the selected time range.
- **Available**: a content hub detection that is not active and whose tables are all receiving data.
- **Missing data**: a content hub detection with at least one table or product that is not receiving data.
- **New techniques**: ATT&CK techniques with no active or available detection today that the data source would add.

The comparison covers 336 high and medium severity detections published by Microsoft in the content hub, December 2026. Active rules are matched by name. Techniques of other active rules come from their alerts and from the audit log.

Detections: Microsoft, github.com/Azure/Azure-Sentinel, MIT licence. ATT&CK technique names: © The MITRE Corporation, reproduced with permission.
"""

READS = [
    ("Usage", "Tables that receive data", "Created with the workspace"),
    ("SentinelHealth", "Active analytics rules", "Sentinel settings, Auditing and health monitoring"),
    ("SentinelAudit", "Tactics and techniques of changed rules", "Sentinel settings, Auditing and health monitoring"),
    ("SecurityAlert", "Tactics and techniques of rules with alerts", "Enable analytics rules"),
]

LIVE = (
    "let Delays = datatable(Table:string, Late:real, Seen:long)[];\n"
    + RULE_TEXT
    + """
// Products behind the tables that many services share.
let Products = union isfuzzy=true
    (datatable(Name:string)[]),
    (AzureDiagnostics | where TimeGenerated > T0 - 1d | distinct Category | project Name = strcat("AzureDiagnostics:", Category)),
    (CommonSecurityLog | where TimeGenerated > T0 - 1d | distinct DeviceVendor | project Name = strcat("CommonSecurityLog:", DeviceVendor));
"""
)

SAMPLE = (
    "let Delays = datatable(Table:string, Late:real, Seen:long)[];\n"
    + SAMPLE_RULE_TEXT
    + """
let Products = datatable(Name:string)["AzureDiagnostics:AuditEvent", "AzureDiagnostics:SQLSecurityAuditEvents", "AzureDiagnostics:kube-audit"];
"""
)

TACTICS = [
    ("Reconnaissance", "Reconnaissance"),
    ("ResourceDevelopment", "Resource development"),
    ("InitialAccess", "Initial access"),
    ("Execution", "Execution"),
    ("Persistence", "Persistence"),
    ("PrivilegeEscalation", "Privilege escalation"),
    ("DefenseEvasion", "Defense evasion"),
    ("CredentialAccess", "Credential access"),
    ("Discovery", "Discovery"),
    ("LateralMovement", "Lateral movement"),
    ("Collection", "Collection"),
    ("CommandAndControl", "Command and control"),
    ("Exfiltration", "Exfiltration"),
    ("Impact", "Impact"),
]

COVER = (
    CORE
    + """{Catalogue}
let Receiving = set_union(Alive, toscalar(Products | summarize make_set(Name, 500)));
let Since = datetime({TimeRange:startISO});
let Active = materialize(union (Runs | where LastRun > Since | project Rule), (SecurityAlert | where TimeGenerated > Since and ProductName has "Sentinel" | project Rule = AlertName) | distinct Rule);
let Mine = toscalar(Active | summarize make_set(tolower(Rule), 5000));
let Published = materialize(Catalogue
    | mv-expand Need = Needs to typeof(string)
    | extend Got = array_length(set_intersect(split(Need, "|"), Receiving)) > 0
    | summarize take_any(Severity, Tactic, Tactics, Ids, Reads, Solution), Missing = make_set_if(Need, not(Got)) by Detection
    | extend State = case(set_has_element(Mine, tolower(Detection)), "Active", array_length(Missing) == 0, "Available", "Missing data")
    | project Detection, Severity, Tactic, Tactics = split(Tactics, " "), Ids = split(Ids, " "), Reads, Solution, Missing, State);
let Own = materialize(Active
    | join kind=leftouter (RuleText | project Rule, Tactics, Ids) on Rule
    | join kind=leftouter (Published | project Rule = Detection, T2 = Tactics, I2 = Ids) on Rule
    | project Detection = Rule, Tactics = iff(coalesce(array_length(Tactics), 0) > 0, Tactics, T2), Ids = iff(coalesce(array_length(Ids), 0) > 0, Ids, I2), State = "Active");
// One row per detection, tactic and technique. A technique is shown under the tactics of the detection.
let Pairs = materialize(union Own, (Published | where State != "Active" | project Detection, Tactics, Ids, State)
    | mv-expand Id = Ids to typeof(string)
    | where isnotempty(Id)
    | lookup kind=leftouter Attack on Id
    | extend Both = set_intersect(split(In, " "), Tactics)
    | extend Under = case(isempty(In), Tactics, array_length(Both) > 0, Both, pack_array(split(In, " ")[0]))
    | mv-expand Tactic = Under to typeof(string)
    | extend Technique = coalesce(Technique, Id)
    | project Detection, State, Tactic, Id, Technique);
let Words = (t:string) { iff(t == "CommandAndControl", "Command and control", strcat(substring(t, 0, 1), tolower(replace_regex(substring(t, 1), @"([a-z])([A-Z])", @"\\1 \\2")))) };
let Order = (t:string) { indexof("Reconnaissance,ResourceDevelopment,InitialAccess,Execution,Persistence,PrivilegeEscalation,DefenseEvasion,CredentialAccess,Discovery,LateralMovement,Collection,CommandAndControl,Exfiltration,Impact", t) };
let Source = (s:string) { replace_string(replace_string(replace_regex(s, @"(\\w+):([^|;]+)", @"\\1 (\\2)"), "|", " or "), ";", " and ") };
"""
)

CONNECT = """
let Sources = datatable(Table:string, Connector:string, Price:string)[
    "AzureDiagnostics:SQLSecurityAuditEvents", "Azure SQL Database, auditing to Log Analytics", "Billed", "AzureDiagnostics:FrontDoorWebApplicationFirewallLog", "Azure Front Door, diagnostic settings", "Billed", "AzureDiagnostics:DDoSMitigationFlowLogs", "Azure DDoS Protection, diagnostic settings", "Billed", "AzureDiagnostics:AuditEvent", "Azure Key Vault, diagnostic settings", "Billed",
    "AzureDiagnostics:AzureFirewallNetworkRule", "Azure Firewall, diagnostic settings", "Billed", "AzureDiagnostics:AzureFirewallThreatIntelLog", "Azure Firewall, diagnostic settings", "Billed", "CommonSecurityLog:Palo Alto Networks", "Palo Alto Networks via Common Event Format", "Billed", "CommonSecurityLog:Trend Micro", "Trend Micro via Common Event Format", "Billed",
    "VMConnection", "VM insights", "Billed", "ADOAuditLogs", "Azure DevOps audit streams", "Billed", "AzureDevOpsAuditing", "Azure DevOps audit streams", "Billed", "CoreAzureBackup", "Azure Backup, diagnostic settings", "Billed", "AppServiceHTTPLogs", "Azure App Service, diagnostic settings", "Billed", "GitHubAudit", "GitHub", "Billed", "DuoSecurityAuthentication_CL", "Cisco Duo", "Billed", 
    "SigninLogs", "Microsoft Entra ID", "Microsoft 365 E5 data grant", "AuditLogs", "Microsoft Entra ID", "Microsoft 365 E5 data grant", "AADNonInteractiveUserSignInLogs", "Microsoft Entra ID", "Microsoft 365 E5 data grant",
    "AADServicePrincipalSignInLogs", "Microsoft Entra ID", "Microsoft 365 E5 data grant", "OfficeActivity", "Microsoft 365", "Free", "AzureActivity", "Azure Activity", "Free", "SecurityAlert", "Microsoft Defender XDR", "Free",
    "SecurityEvent", "Windows Security Events via AMA", "Billed", "WindowsEvent", "Windows Forwarded Events", "Billed", "Event", "Azure Monitor Agent, Windows event logs", "Billed", "Syslog", "Syslog via AMA", "Billed", "CommonSecurityLog", "Common Event Format via AMA", "Billed",
    "DeviceProcessEvents", "Microsoft Defender XDR, device events", "Microsoft 365 E5 data grant", "DeviceNetworkEvents", "Microsoft Defender XDR, device events", "Microsoft 365 E5 data grant", "DeviceFileEvents", "Microsoft Defender XDR, device events", "Microsoft 365 E5 data grant",
    "DeviceRegistryEvents", "Microsoft Defender XDR, device events", "Microsoft 365 E5 data grant", "DeviceImageLoadEvents", "Microsoft Defender XDR, device events", "Microsoft 365 E5 data grant", "DeviceLogonEvents", "Microsoft Defender XDR, device events", "Microsoft 365 E5 data grant",
    "DeviceEvents", "Microsoft Defender XDR, device events", "Microsoft 365 E5 data grant", "DeviceInfo", "Microsoft Defender XDR, device events", "Microsoft 365 E5 data grant", "EmailEvents", "Microsoft Defender XDR, email events", "Microsoft 365 E5 data grant",
    "EmailUrlInfo", "Microsoft Defender XDR, email events", "Microsoft 365 E5 data grant", "UrlClickEvents", "Microsoft Defender XDR, email events", "Microsoft 365 E5 data grant", "CloudAppEvents", "Microsoft Defender XDR, cloud app events", "Microsoft 365 E5 data grant",
    "IdentityLogonEvents", "Microsoft Defender XDR, identity events", "Microsoft 365 E5 data grant", "IdentityInfo", "UEBA", "Billed", "BehaviorAnalytics", "UEBA", "Billed",
    "ThreatIntelIndicators", "Microsoft Defender Threat Intelligence", "Free", "AzureDiagnostics", "Diagnostic settings of the Azure service", "Billed", "AZFWApplicationRule", "Azure Firewall", "Billed", "AZFWNetworkRule", "Azure Firewall", "Billed", "AZFWIdpsSignature", "Azure Firewall", "Billed", "AZFWThreatIntel", "Azure Firewall", "Billed",
    "AWSCloudTrail", "Amazon Web Services S3", "Billed", "AWSGuardDuty", "Amazon Web Services S3", "Billed", "GCPAuditLogs", "Google Cloud Platform Audit Logs", "Billed", "OktaSSO", "Okta Single Sign-On", "Billed", "DnsEvents", "Windows DNS Events via AMA", "Billed", "W3CIISLog", "Azure Monitor Agent, IIS logs", "Billed", "CopilotActivity", "Microsoft Copilot", "Billed", "StorageBlobLogs", "Diagnostic settings of the storage account", "Billed"];
"""


def build():
    b = wb.Book("Detection coverage")
    header(
        b,
        "Detection coverage",
        "Analytics rules by ATT&CK technique, content hub detections for connected data, and missing data sources.",
        (30 * D, [7 * D, 14 * D, 30 * D]),
        ABOUT,
        READS,
        live(["Usage", "SentinelHealth", "SentinelAudit", "SecurityAlert"], LIVE),
        sample(w.INCIDENTS, w.USAGE, w.HEALTH, w.AUDIT, SAMPLE),
        time_label="Active rules, last",
        multi=False,
        after=[wb.p_criteria(b, "Catalogue", [], CATALOGUE.strip())],
    )
    b.add(
        summary(
            "summary",
            COVER
            + CONNECT
            + """
let Covered = toscalar(Pairs | where State == "Active" | summarize make_set(Tactic));
let All = dynamic(["InitialAccess", "Execution", "Persistence", "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement", "Collection", "CommandAndControl", "Exfiltration", "Impact"]);
let Have = toscalar(Pairs | where State != "Missing data" | summarize make_set(Id, 500));
let Checks = union
    (Active | summarize N = count() | project O = 1, State = iff(N == 0, "Warning", "Info"), Check = "Active analytics rules", Result = tostring(N), Details = strcat(toscalar(Pairs | where State == "Active" | summarize dcount(Id)), " ATT&CK techniques")),
    (print Gaps = set_difference(All, Covered) | mv-expand Gaps to typeof(string) | summarize L = make_list_if(Words(Gaps), isnotempty(Gaps)) | extend N = array_length(L)
        | project O = 2, State = case(N == 0, "Healthy", N > 5, "Critical", "Warning"), Check = "Tactics without an active rule", Result = strcat(N, " of 12"), Details = strcat_array(L, ", ")),
    (Published | where State == "Available" | summarize N = count(), High = countif(Severity == "High"), S = dcount(Solution)
        | project O = 3, State = "Info", Check = "Available detections", Result = strcat(N, ", ", High, " high severity"), Details = strcat(Some(S, "content hub solution", "content hub solutions"), ". No additional data required")),
    (Published | where State == "Available" | summarize N = count(), High = countif(Severity == "High") by Solution | top 1 by N desc
        | project O = 4, State = "Info", Check = "Largest solution", Result = Solution, Details = strcat(Some(N, "available detection", "available detections"), ", ", High, " high severity")),
    (Published | where State == "Missing data" and array_length(Missing) == 1 | extend Need = tostring(Missing[0]) | mv-expand Need = split(Need, "|") to typeof(string) | summarize N = count(), High = countif(Severity == "High") by Need | top 1 by N desc | join kind=leftouter (Sources | project Need = Table, Connector) on Need
        | project O = 5, State = "Info", Check = "Most useful missing source", Result = Source(Need), Details = strcat(Some(N, "detection", "detections"), ", ", High, " high severity. Connector: ", coalesce(Connector, "not listed")));
Checks
""",
        )
    )

    b.add(wb.tabs(b, "tabs", "Tab", [("attack", "ATT&CK coverage"), ("available", "Available detections"), ("missing", "Missing data sources")]))

    b.add(
        wb.group(
            "attack",
            [
                wb.table(
                    "matrix",
                    COVER
                    + """
Pairs
| summarize Active = dcountif(Detection, State == "Active"), Available = dcountif(Detection, State == "Available"), Missing = dcountif(Detection, State == "Missing data") by Tactic, Technique
| extend Cell = strcat(Technique, " · ", case(Active > 0, strcat(Active, " active"), Available > 0, strcat(Available, " available"), strcat(Missing, " missing data")))
| extend Rank = case(Active > 0, 1, Available > 0, 2, 3)
| sort by Tactic asc, Rank asc, Active desc, Available desc, Missing desc, Technique asc
| extend Row = row_number(1, prev(Tactic) != Tactic)
| summarize Cells = make_bag(bag_pack(Tactic, Cell)) by Row
| order by Row asc
| project """
                    + ", ".join(f'["{label}"] = tostring(Cells.{t})' for t, label in TACTICS)
                    + """
""",
                    [
                        wb.colours(
                            label,
                            [("contains", " active", "green"), ("contains", " available", "yellow"), ("contains", " missing data", "gray")],
                            width="20ch",
                            text="{0}",
                        )
                        for _, label in TACTICS
                    ],
                    title="Techniques by tactic. Green: active rule. Yellow: detection available. Grey: data source missing.",
                    size=0,
                    time=90,
                    rows=60,
                    filter_=False,
                    excel=True,
                ),
                wb.table(
                    "tactics",
                    COVER
                    + """
Pairs
| summarize Active = dcountif(Detection, State == "Active"), Available = dcountif(Detection, State == "Available"), Missing = dcountif(Detection, State == "Missing data"), Seen = dcountif(Id, State == "Active"), Of = dcount(Id) by Tactic
| order by Order(Tactic) asc
| project Tactic, Name = Words(Tactic), Techniques = strcat(Seen, " of ", Of), Active, Available, Missing
""",
                    [
                        wb.fmt("Tactic", wb.HIDDEN),
                        wb.fmt("Name", wb.TXT, width="24ch"),
                        wb.fmt("Techniques", wb.TXT, width="13ch"),
                        wb.fmt("Active", wb.HEAT, width="11ch", palette="redGreen", lo=0, hi=5),
                        wb.fmt("Available", wb.BAR, width="15ch", palette="yellow", lo=0),
                        wb.fmt("Missing", wb.BAR, width="15ch", palette="gray", lo=0),
                    ],
                    labels={"Name": "Tactic", "Techniques": "Covered", "Missing": "Missing data"},
                    title="Coverage by tactic",
                    size=0,
                    time=90,
                    width=38,
                    filter_=False,
                    export=[("Tactic", "Tactic", "")],
                ),
                wb.table(
                    "techniques",
                    COVER
                    + """
Pairs
| where "{Tactic}" == "" or Tactic == "{Tactic}"
| summarize Active = make_set_if(Detection, State == "Active", 10), Available = make_set_if(Detection, State == "Available", 50), Missing = dcountif(Detection, State == "Missing data") by Id, Technique
| extend State = case(array_length(Active) > 0, "Active", array_length(Available) > 0, "Available", "Missing data")
| extend Rank = case(State == "Available", 1, State == "Missing data", 2, 3)
| order by Rank asc, array_length(Available) desc, Missing desc
| project State, Technique, Id, Rules = strcat_array(Active, ", "), Count = array_length(Available), Available = strcat_array(array_slice(Available, 0, 4), ", "), Missing
""",
                    [
                        wb.icons("State", [("Active", "success"), ("Available", "Important")], default="disabled", width="16ch"),
                        wb.fmt("Technique", wb.TXT, width="36ch"),
                        wb.fmt("Id", wb.TXT, width="8ch"),
                        wb.fmt("Rules", wb.TXT, width="40ch"),
                        wb.fmt("Count", wb.BARUNDER, width="12ch", palette="yellow", lo=0),
                        wb.fmt("Available", wb.TXT, width="60ch"),
                        wb.fmt("Missing", wb.TXT),
                    ],
                    labels={
                        "State": "Status",
                        "Id": "ID",
                        "Rules": "Active rules",
                        "Count": "Available",
                        "Available": "Available detections",
                        "Missing": "Missing data",
                    },
                    title="Techniques, gaps first",
                    size=0,
                    time=90,
                    width=62,
                    excel=True,
                ),
            ],
            visible=wb.when("Tab", "attack"),
        )
    )

    b.add(
        wb.group(
            "available",
            [
                wb.table(
                    "solutions",
                    COVER
                    + """
let Have = toscalar(Pairs | where State == "Active" | summarize make_set(Id, 500));
Published
| where State == "Available"
| mv-expand Id = Ids to typeof(string)
| summarize Detections = dcount(Detection), High = dcountif(Detection, Severity == "High"), New = dcountif(Id, not(set_has_element(Have, Id)) and isnotempty(Id)) by Solution
| order by High desc, Detections desc
""",
                    [
                        wb.fmt("Solution", wb.TXT, width="42ch"),
                        wb.fmt("Detections", wb.BARUNDER, width="13ch", palette="blue", lo=0),
                        wb.fmt("High", wb.HEAT, width="14ch", palette="orange", lo=0),
                        wb.fmt("New", wb.TXT),
                    ],
                    labels={"High": "High severity", "New": "New techniques"},
                    title="Content hub solutions",
                    size=0,
                    time=90,
                    width=38,
                    filter_=False,
                    export=[("Solution", "Solution", "")],
                ),
                wb.table(
                    "available table",
                    COVER
                    + """
Published
| where State == "Available" and ("{Solution}" == "" or Solution == "{Solution}")
| extend Rank = iff(Severity == "High", 1, 2)
| order by Rank asc, Solution asc, Detection asc
| project Severity, Detection, Tactic = Words(Tactic), Techniques = strcat_array(Ids, ", "), Reads = Source(Reads), Solution
""",
                    [
                        wb.severity(),
                        wb.fmt("Detection", wb.TXT, width="62ch"),
                        wb.fmt("Tactic", wb.TXT, width="20ch"),
                        wb.fmt("Techniques", wb.TXT, width="18ch"),
                        wb.fmt("Reads", wb.TXT, width="40ch"),
                        wb.fmt("Solution", wb.TXT),
                    ],
                    labels={"Reads": "Tables", "Solution": "Content hub solution"},
                    title="Detections for connected data",
                    size=0,
                    time=90,
                    width=62,
                    excel=True,
                    rows=500,
                    nodata="All detections for connected data are active.",
                    nodata_style=3,
                ),
                wb.text(
                    "available how",
                    "To enable a detection: install the solution from **Content hub**, then open **Analytics**, **Rule templates** and select **Create rule**. Review the query and thresholds first.",
                    style="info",
                ),
            ],
            visible=wb.when("Tab", "available"),
        )
    )

    b.add(
        wb.group(
            "missing",
            [
                wb.table(
                    "missing table",
                    COVER
                    + CONNECT
                    + """
let Have = toscalar(Pairs | where State != "Missing data" | summarize make_set(Id, 500));
Published
| where State == "Missing data"
| mv-expand Need = Missing to typeof(string)
| mv-expand Table = split(Need, "|") to typeof(string)
| mv-expand Id = Ids to typeof(string)
| summarize Alone = dcountif(Detection, array_length(Missing) == 1), High = dcountif(Detection, array_length(Missing) == 1 and Severity == "High"), Together = dcount(Detection), New = make_set_if(Id, array_length(Missing) == 1 and isnotempty(Id) and not(set_has_element(Have, Id))), Examples = make_set(Detection, 3) by Table
| join kind=leftouter Sources on Table
| join kind=leftouter (Tables | project Table, State, Quiet) on Table
| extend Status = iff(isempty(State), "Not connected", strcat("Stopped, ", ToTime(Quiet)))
| order by Alone desc, Together desc
| project Table = Source(Table), Status, Alone, High, New = array_length(New), Together, Price = coalesce(Price, ""), Connector = coalesce(Connector, ""), Examples = strcat_array(Examples, ", ")
""",
                    [
                        wb.fmt("Table", wb.TXT, width="44ch"),
                        wb.icons("Status", [("startsWith", "Stopped", "4")], default="disabled", width="20ch"),
                        wb.fmt("Alone", wb.BARUNDER, width="13ch", palette="green", lo=0),
                        wb.fmt("High", wb.HEAT, width="14ch", palette="orange", lo=0),
                        wb.fmt("New", wb.TXT, width="16ch"),
                        wb.fmt("Together", wb.TXT, width="22ch"),
                        wb.fmt("Price", wb.TXT, width="28ch"),
                        wb.fmt("Connector", wb.TXT, width="44ch"),
                        wb.fmt("Examples", wb.TXT),
                    ],
                    labels={
                        "Table": "Data source",
                        "Alone": "Detections",
                        "High": "High severity",
                        "New": "New techniques",
                        "Together": "With other sources",
                        "Price": "Ingestion cost",
                    },
                    title="Data sources by number of detections they enable",
                    size=0,
                    time=90,
                    excel=True,
                    nodata="All data sources are receiving data.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "missing"),
        )
    )
    return b
