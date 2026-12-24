import data as w
import sightings as sg
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **Entity**: full or partial name. `maya.chen` matches the account, its mailbox and its device sessions.
- **Tables**: the logs to search. Clear large tables, and tables on the Basic or data lake plan.
- **New**: not seen for this entity in the 30 days before the time range.
- **Relationships**: a line means both names are in the same record. Select a node to list the records.

Tables that do not exist in the workspace are skipped.
"""

READS = [
    ("SigninLogs", "Sign-ins", "Microsoft Entra ID connector"),
    ("AuditLogs", "Directory changes", "Microsoft Entra ID connector"),
    ("OfficeActivity", "Inbox rules and files", "Microsoft 365 connector"),
    ("SecurityAlert", "Alerts", "Enable analytics rules or the Microsoft Defender XDR connector"),
    ("SecurityIncident", "Incidents and classification", "Connect Microsoft Sentinel to the workspace"),
    ("DeviceProcessEvents", "Processes", "Microsoft Defender XDR connector, device events"),
    ("DeviceNetworkEvents", "Device connections", "Microsoft Defender XDR connector, device events"),
    ("EmailEvents", "Email", "Microsoft Defender XDR connector, email events"),
    ("CloudAppEvents", "Cloud app activity", "Microsoft Defender XDR connector, cloud app events"),
    ("IdentityLogonEvents", "Active Directory", "Microsoft Defender XDR connector, identity events"),
    ("CommonSecurityLog", "Firewalls and proxies", "Common Event Format connector"),
]

START = (
    """
let Q = trim(@"\\s+", "{Entity:escapejson}");
let Short = tostring(split(Q, "@")[0]);
let Start = datetime({TimeRange:startISO});
let End = datetime({TimeRange:endISO});
"""
    + sg.functions()
    + """
let Seen = (From:datetime, To:datetime) { union isfuzzy=true {Tables} };
let S = materialize(Seen(Start, End));
"""
)

# The 30 days before the range. A log that had nothing about the entity then cannot say what is new.
BEFORE = """
let B = materialize(Seen(Start - 30d, Start));
let Origin = dynamic(["Sign-ins", "Entra ID changes", "Microsoft 365 audit", "Cloud apps", "Azure activity"]);
let OldSources = toscalar(B | summarize make_set(Source));
let OldPlaces = toscalar(B | where Source in (Origin) | summarize make_set(Address, 10000));
let Fresh = array_length(OldSources) == 0;
"""

ALERTS = """
let Mentions = materialize(SecurityAlert
    | where TimeGenerated > ago(90d) and Entities has Short
    | summarize arg_max(TimeGenerated, *) by SystemAlertId);
let Cases = materialize(SecurityIncident
    | where TimeGenerated > ago(90d)
    | summarize arg_max(LastModifiedTime, *) by IncidentName
    | mv-expand Alert = AlertIds to typeof(string)
    | join kind=inner (Mentions | project SystemAlertId, Tactics, ProductName) on $left.Alert == $right.SystemAlertId
    | summarize arg_max(LastModifiedTime, *) by IncidentName
    | extend Verdict = case(Status != "Closed", "Open", Classification == "TruePositive", "True positive", Classification == "BenignPositive", "Benign positive", Classification == "FalsePositive", "False positive", "Undetermined"));
"""

FACTS = (
    PRE
    + START
    + BEFORE
    + ALERTS
    + """
let Votes = toscalar(S | summarize P = countif(Who has Short), D = countif(Device has Q), O = countif(Object has Q) | project pack_array(P, D, O));
let Kind = case(
    Q matches regex @"^\\d+\\.\\d+\\.\\d+\\.\\d+$" or (Q contains ":" and Q matches regex @"^[0-9a-fA-F:]+$"), "IP address",
    strlen(Q) in (32, 40, 64) and Q matches regex @"^[0-9a-fA-F]+$", "File hash",
    Q startswith "http", "URL",
    tolong(Votes[1]) > 0 and tolong(Votes[1]) >= tolong(Votes[0]) and Q !has "@", "Device",
    tolong(Votes[0]) > 0 or Q has "@", "Account",
    Q contains ".", "Domain or file",
    "Unknown type");
let Person = IdentityInfo
    | where TimeGenerated > ago(21d) and AccountUPN has Short
    | summarize arg_max(TimeGenerated, *) by AccountUPN
    | take 1
    | project A = strcat(coalesce(JobTitle, "No job title"), ", ", coalesce(Department, "no department"), iff(IsAccountEnabled, "", ", disabled")), B = strcat(iff(array_length(AssignedRoles) > 0, strcat("Entra roles: ", strcat_array(AssignedRoles, ", "), ". "), ""), iff(array_length(GroupMembership) > 0, strcat("Groups: ", strcat_array(array_slice(GroupMembership, 0, 5), ", ")), ""));
let Machine = DeviceInfo
    | where TimeGenerated > ago(30d) and DeviceName has Q
    | summarize arg_max(TimeGenerated, *) by DeviceId
    | take 1
    | project A = strcat(OSPlatform, " ", tolower(DeviceType), iff(isempty(MachineGroup), "", strcat(", ", MachineGroup))), B = strcat("Sensor ", tolower(coalesce(SensorHealthState, "unknown")), ", exposure ", tolower(coalesce(ExposureLevel, "unknown")), iff(IsInternetFacing, ", internet facing", ""), ". Users: ", coalesce(strcat_array(extract_all(@'"UserName":\\s*"([^"]+)"', tostring(LoggedOnUsers)), ", "), "none recorded"));
let Where = print G = geo_info_from_ip_address(Q)
    | project A = strcat(iff(ipv4_is_private(Q), "Private", "Public"), iff(isnotempty(G.country), strcat(", ", G.city, iff(isnotempty(G.city), ", ", ""), G.country), "")), B = "";
let NewPlaces = materialize(S
    | where Kind == "Account" and array_length(OldPlaces) > 0 and Source in (Origin) and isnotempty(Address) and Result == "Success"
    | where not(set_has_element(OldPlaces, Address)) and not(ipv4_is_private(Address))
    | summarize First = min(TimeGenerated) by Address
    | top 5 by First asc);
let Company = SigninLogs
    | where TimeGenerated between (Start - 14d .. End) and IPAddress in (NewPlaces | project Address)
    | summarize Tried = dcount(UserPrincipalName), Location = take_any(Location) by Address = IPAddress;
let Doors = SigninLogs
    | where Kind == "IP address" and TimeGenerated between (Start - 14d .. End) and IPAddress == Q
    | summarize Tried = dcount(UserPrincipalName), In = make_set_if(UserPrincipalName, ResultType == "0", 5)
    | where Tried > 0;
let Rare = S
    | where Kind == "Device" and Source == "Device processes"
    | summarize First = min(TimeGenerated) by Object
    | join kind=inner (DeviceProcessEvents | where TimeGenerated between (Start .. End) | summarize Devices = dcount(DeviceId) by Object = FileName) on Object
    | where Devices == 1
    | top 6 by First asc
    | summarize Parts = make_list(Object)
    | where array_length(Parts) > 0;
let Checks = union
    (union (Person | where Kind == "Account" | extend P = 1), (Machine | where Kind == "Device" | extend P = 1), (Where | where Kind == "IP address" | extend P = 1), (print A = "No directory details", B = "", P = 2) | top 1 by P asc | project O = 1, State = "Info", Check = Kind, Result = A, Details = B),
    (S | summarize N = count(), F = min(TimeGenerated), L = max(TimeGenerated), Sources = dcount(Source)
        | project O = 2, State = iff(N > 0 and Fresh, "Warning", "Info"), Check = "Activity", Result = iff(N == 0, "No records", strcat(Some(N, "record", "records"), ", ", Some(Sources, "source", "sources"))), Details = iff(N == 0, "", strcat(Day(F), " ", Clock(F), " to ", Day(L), " ", Clock(L), iff(Fresh, ". No records in the previous 30 days", "")))),
    (Cases | summarize N = count(), Real = countif(Verdict == "True positive"), Open = countif(Verdict == "Open"), Other = countif(Verdict !in ("True positive", "Open")), T = dcount(Tactics)
        | project O = 3, State = case(Open > 0 or Real > 0, "Critical", N > 0, "Info", "Healthy"), Check = "Incidents, 90 days", Result = iff(N == 0, "None", strcat(N, ": ", Open, " open, ", Real, " true positive")), Details = iff(N == 0, "", strcat(Other, " other classifications. ", Some(T, "tactic", "tactics")))),
    (ThreatIntelIndicators
        | where TimeGenerated > ago(30d) and ObservableValue =~ Q
        | summarize arg_max(TimeGenerated, *) by ObservableValue
        | project O = 4, State = "Critical", Check = "Threat intelligence", Result = strcat("Match, confidence ", Confidence), Details = SourceSystem),
    (NewPlaces
        | join kind=leftouter Company on Address
        | order by First asc
        | summarize N = count(), Parts = make_list(strcat(Address, iff(isempty(Location), "", strcat(" (", Location, ")")), " from ", Day(First), " ", Clock(First), iff(Tried > 1, strcat(", ", Tried, " accounts attempted"), "")))
        | where N > 0
        | project O = 5, State = "Warning", Check = "New IP addresses", Result = tostring(N), Details = strcat_array(Parts, "; ")),
    (Doors | project O = 5, State = case(Tried > 5 and array_length(In) > 0, "Critical", Tried > 5, "Warning", "Info"), Check = "Sign-in attempts", Result = strcat(Some(Tried, "account", "accounts"), ", ", array_length(In), " succeeded"), Details = strcat_array(In, ", ")),
    (Rare | project O = 6, State = "Warning", Check = "Processes on no other device", Result = tostring(array_length(Parts)), Details = strcat_array(Parts, ", ")),
    (S | summarize Bad = countif(Result == "Failure"), All = count() | where Bad > 20 | project O = 7, State = "Warning", Check = "Failed attempts", Result = strcat(Bad, " of ", All, " records"), Details = "");
Checks
"""
)

GRAPH = (
    PRE
    + START.replace("let S = materialize(Seen(Start, End));", "let S = Seen(Start, End);")
    + """
// Each result is packed into one value before the next step starts, which keeps a wide search quick to plan.
let PairList = toscalar(S
    | extend W = tolower(Who), Dv = tolower(Device), O = tolower(Object)
    | mv-expand L = pack_array(
        iff(isnotempty(W) and isnotempty(Address), pack_array(W, "Account", Address, "IP address"), dynamic(null)),
        iff(isnotempty(W) and isnotempty(Dv), pack_array(W, "Account", Dv, "Device"), dynamic(null)),
        iff(isnotempty(Dv) and isnotempty(Address), pack_array(Dv, "Device", Address, "IP address"), dynamic(null)),
        iff(Source == "URL clicks" and isnotempty(O), pack_array(W, "Account", tostring(parse_url(Object).Host), "Domain"), dynamic(null)),
        iff(Source == "Active Directory" and isnotempty(O) and Action !has "query", pack_array(coalesce(Dv, W), iff(isempty(Dv), "Account", "Device"), O, iff(O has "@", "Account", "Device")), dynamic(null)),
        iff(Source == "Email" and isnotempty(O) and Note has_any ("Phish", "Malware"), pack_array(W, "Account", O, "Sender"), dynamic(null)))
    | where isnotnull(L)
    | summarize Records = count(), Bad = countif(Result == "Failure") by A = tostring(L[0]), AK = tostring(L[1]), B = tostring(L[2]), BK = tostring(L[3])
    | where A != B
    | top 200 by iff(A has Short or B has Q, 1000000, 0) + Records desc
    | summarize make_list(bag_pack("A", A, "AK", AK, "B", B, "BK", BK, "Records", Records, "Bad", Bad)));
let Pairs = print P = PairList | mv-expand P | project A = tostring(P.A), AK = tostring(P.AK), B = tostring(P.B), BK = tostring(P.BK), Records = tolong(P.Records), Bad = tolong(P.Bad);
let Named = toscalar(Pairs | mv-expand Name = pack_array(A, B) to typeof(string) | summarize make_set(Name));
let WarnList = toscalar(SecurityAlert
    | where TimeGenerated > ago(30d)
    | mv-expand E = todynamic(Entities)
    | extend Entity = tolower(coalesce(iff(isnotempty(E.UPNSuffix), strcat(E.Name, "@", E.UPNSuffix), ""), tostring(E.Address), tostring(E.HostName)))
    | where Entity in (Named)
    | summarize Alerts = dcount(SystemAlertId) by Entity, DisplayName
    | as T
    | join kind=inner (T | summarize Hot = sum(Alerts) by Entity) on Entity
    | summarize make_list(bag_pack("Entity", Entity, "DisplayName", DisplayName, "Alerts", Alerts, "Hot", Hot)));
let Warned = print P = WarnList | mv-expand P | project Entity = tostring(P.Entity), DisplayName = tostring(P.DisplayName), Alerts = tolong(P.Alerts), Hot = tolong(P.Hot);
let HotNames = toscalar(Warned | summarize make_set(Entity));
let Close = materialize(Pairs
    | extend Weight = iff(A has Short or B has Q, 1000, 0) + iff(set_has_element(HotNames, A) and set_has_element(HotNames, B), 200, 0) + log2(Records + 1)
    | top 26 by Weight desc);
let Nodes = materialize(Close
    | mv-expand Side = pack_array(pack_array(A, AK), pack_array(B, BK))
    | summarize Records = sum(Records), Kind = take_any(tostring(Side[1])) by Name = tostring(Side[0]));
// Alerts on entities with constant alert volume are left out of the graph.
let Flags = materialize(Warned
    | where Entity in (Nodes | project Name) and (Entity has Short or Hot <= 12)
    | order by iff(Entity has Short, 1, 0) desc, Alerts asc
    | take 14);
let Fit = (s:string) { iff(strlen(s) > 26, strcat(substring(s, 0, 25), "…"), s) };
union
    (Nodes | project Id = Name, Name = Fit(Name), Kind, Detail = Some(Records, "record", "records"), State = iff(Name has Short or Name has Q, "Selected", Kind), Size = iff(Name has Short or Name has Q, 100, 60)),
    (Flags | summarize Alerts = sum(Alerts) by DisplayName | project Id = strcat("alert ", DisplayName), Name = Fit(DisplayName), Kind = "Alert", Detail = Some(Alerts, "alert", "alerts"), State = "Alert", Size = 70),
    (Close | project Source = A, Target = B, Records, Label = iff(Bad == Records, strcat(Records, " failed"), tostring(Records))),
    (Flags | project Source = strcat("alert ", DisplayName), Target = Entity, Records = Alerts, Label = "")
"""
)

STORY = (
    PRE
    + START
    + BEFORE
    + """
let OldDevices = toscalar(B | where isnotempty(Device) | summarize make_set(tolower(Device), 10000));
let OldActions = toscalar(B | summarize make_set(strcat(Source, Action), 10000));
let OldTargets = toscalar(B | where Source in ("Device network", "Firewalls and proxies") | summarize make_set(Address, 10000));
let Story = S
| summarize Start = min(TimeGenerated), Times = count(), Things = make_set_if(Object, isnotempty(Object), 3), Note = take_any(Note) by Source, Action, Who, Device, Address, Result, bin(TimeGenerated, 1h)
| extend Judge = set_has_element(OldSources, Source)
| extend NewBits = set_difference(pack_array(
    iff(array_length(OldPlaces) > 0 and Source in (Origin) and isnotempty(Address) and not(set_has_element(OldPlaces, Address)) and not(ipv4_is_private(Address)), "address", ""),
    iff(Judge and Source in ("Device network", "Firewalls and proxies") and isnotempty(Address) and not(set_has_element(OldTargets, Address)), "destination", ""),
    iff(Judge and isnotempty(Device) and not(set_has_element(OldDevices, tolower(Device))), "device", ""),
    iff(Judge and not(set_has_element(OldActions, strcat(Source, Action))), "action", ""),
    iff(Fresh, "entity", "")), dynamic([""]))
| project Start, New = strcat_array(NewBits, ", "), Source, Action = iff(Times > 1, strcat(Action, " × ", Times), Action), Result, Who, Device, Address, ["What"] = strcat_array(Things, ", "), Note;
"""
)


def build():
    b = wb.Book("Entity investigation")
    header(
        b,
        "Entity investigation",
        "Activity, incidents and relationships for an account, device, IP address, file, URL or domain.",
        (14 * D, [D, 3 * D, 7 * D, 14 * D, 30 * D]),
        ABOUT,
        READS,
        live(sg.TABLES + ["SecurityIncident", "SecurityAlert", "ThreatIntelIndicators", "DeviceInfo", "IdentityInfo"]),
        sample(
            w.INCIDENTS,
            w.PEOPLE,
            w.SIGNINS,
            w.DIRECTORY,
            w.OFFICE,
            w.DEVICES,
            w.ENDPOINT,
            w.LOGONS,
            w.MAIL,
            w.IDENTITY,
            w.CLOUDAPPS,
            "let ThreatIntelIndicators = datatable(TimeGenerated:datetime, ObservableKey:string, ObservableValue:string, Confidence:int, IsActive:bool, SourceSystem:string)[];",
            "let AzureActivity = datatable(TimeGenerated:datetime, Caller:string, CallerIpAddress:string, OperationNameValue:string, ActivityStatusValue:string, ResourceGroup:string, _ResourceId:string)[];",
            "let CommonSecurityLog = datatable(TimeGenerated:datetime, DeviceProduct:string, DeviceName:string, Computer:string, SourceIP:string, DestinationIP:string, SourceUserName:string, DestinationHostName:string, DeviceAction:string, Activity:string, RequestURL:string)[];",
        ),
        extra=[
            wb.p_static(b, "Tables", "Tables", sg.OPTIONS, ["value::all"], kind=2, multi=True, desc="Logs to search. Clear large tables for faster queries.")
        ],
        after=[wb.p_book(b, "SelfBook", "Entity investigation")],
    )
    b.add(
        wb.params(
            "search",
            [wb.p_text(b, "Entity", "Entity", desc="Account, device, IP address, file, hash, URL or domain. Partial names match.", is_global=True)],
            style="above",
        )
    )

    empty, given = wb.when("Entity", ""), wb.when("Entity", "", "isNotEqualTo")
    b.add(
        wb.group(
            "start",
            [
                wb.text("start text", "Enter an entity above or select one below."),
                wb.table(
                    "start list",
                    PRE
                    + """
let Start = datetime({TimeRange:startISO});
"""
                    + w.ENTITIES
                    + """
SecurityAlert
| where TimeGenerated > Start
| project SystemAlertId, Entities
| invoke EntityRows()
| where Kind in ("account", "host", "ip")
| join kind=inner (SecurityIncident | where TimeGenerated > Start | summarize arg_max(LastModifiedTime, *) by IncidentName | mv-expand Alert = AlertIds to typeof(string) | extend Tactic = tostring(AdditionalData.tactics[0])) on $left.SystemAlertId == $right.Alert
| summarize Incidents = dcount(IncidentName), Open = dcountif(IncidentName, Status != "Closed"), Real = dcountif(IncidentName, Classification == "TruePositive"), Kinds = dcount(Title), Tactics = make_set(Tactic, 8), Last = max(CreatedTime) by Kind, Entity
| extend Type = case(Kind == "account", "Account", Kind == "host", "Device", "IP address")
| order by Kinds desc, Open desc, Incidents desc
| take 30
| project Type, Entity, ["Incident types"] = Kinds, Incidents, Open, ["True positive"] = Real, Tactics = replace_regex(strcat_array(Tactics, ", "), @"([a-z])([A-Z])", @"\\1 \\2"), Last
""",
                    [
                        wb.icons("Type", [("Account", "info"), ("Device", "Normal"), ("IP address", "Globe")], width="14ch"),
                        wb.fmt("Entity", wb.TXT, width="36ch"),
                        wb.fmt("Incident types", wb.HEAT, width="16ch", palette="orange", lo=0),
                        wb.fmt("Incidents", wb.BARUNDER, width="13ch", palette="blue", lo=0),
                        wb.fmt("Open", wb.BARUNDER, width="10ch", palette="orange", lo=0),
                        wb.fmt("True positive", wb.BARUNDER, width="14ch", palette="redBright", lo=0),
                        wb.fmt("Tactics", wb.TXT, width="60ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={"Last": "Last incident"},
                    title="Entities by number of incident types",
                    size=0,
                    time=90,
                    export=[("Entity", "Entity", "")],
                    nodata="No incidents with an account, device or IP address in the selected time range.",
                    nodata_style=4,
                ),
            ],
            visible=empty,
        )
    )

    b.add(
        wb.group(
            "entity",
            [
                summary("facts", FACTS, title="{Entity}"),
                wb.graph(
                    "graph",
                    GRAPH,
                    colour="State",
                    colour_kind="thresholds",
                    cases=[
                        ("Selected", "blueDark"),
                        ("Alert", "redBright"),
                        ("Account", "blue"),
                        ("IP address", "purple"),
                        ("Device", "turquoise"),
                        ("Domain", "orange"),
                        ("Sender", "orange"),
                    ],
                    edge_size="Records",
                    edge_label="Label",
                    node_size="Size",
                    bottom="Detail",
                    title="Relationships",
                    size=0,
                    time=90,
                    width=60,
                    export=[("Id", "Picked", "")],
                    nodata="No relationships in the selected tables.",
                    nodata_style=4,
                ),
                wb.chart(
                    "rhythm",
                    PRE + START + "S\n| summarize Records = count() by bin(TimeGenerated, {TimeRange:grain}), Source",
                    "barchart",
                    title="Activity",
                    size=0,
                    time=90,
                    unit=17,
                    width=40,
                ),
                wb.group(
                    "picked",
                    [
                        wb.table(
                            "picked table",
                            PRE
                            + START
                            + """
let P = "{Picked:escapejson}";
S
| where Who has P or Device has P or Address == P or Object has P
| summarize First = min(TimeGenerated), Last = max(TimeGenerated), Records = count(), Failed = countif(Result == "Failure") by Source, Action, Address, Device
| top 12 by Last desc
| project Source, Action, Records, Failed, First, Last, Device, Address
""",
                            [
                                wb.fmt("Source", wb.TXT, width="22ch"),
                                wb.fmt("Action", wb.TXT, width="40ch"),
                                wb.fmt("Records", wb.TXT, width="11ch"),
                                wb.fmt("Failed", wb.TXT, width="10ch"),
                                wb.fmt("First", wb.DATE, width="20ch"),
                                wb.fmt("Last", wb.DATE, width="20ch"),
                                wb.fmt("Device", wb.TXT, width="18ch"),
                                wb.fmt("Address", wb.TXT),
                            ],
                            title="{Entity} and {Picked}",
                            size=1,
                            time=90,
                            filter_=False,
                            nodata="No direct records. The link comes from an alert.",
                            nodata_style=4,
                        ),
                        wb.links(
                            b,
                            "picked link",
                            [
                                wb.open_book(
                                    "SelfBook",
                                    "Open {Picked}",
                                    [("Entity", "Picked"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                                )
                            ],
                            visible=[wb.when("SelfBook", "", "isNotEqualTo")],
                        ),
                    ],
                    visible=[wb.when("Picked", "", "isNotEqualTo")],
                    border=True,
                    margin="8px 0",
                ),
                wb.tabs(b, "tabs", "Tab", [("story", "Timeline"), ("incidents", "Incidents"), ("path", "Path to another entity"), ("hunt", "Queries")]),
                wb.group(
                    "story",
                    [
                        wb.params("story settings", [wb.p_static(b, "Only", "Show", [("all", "All activity"), ("new", "New only")], "all")]),
                        wb.table(
                            "story table",
                            STORY + 'Story\n| where "{Only}" == "all" or isnotempty(New)\n| order by Start desc\n| take 1000',
                            [
                                wb.fmt("Start", wb.DATE, width="20ch"),
                                wb.icons("New", [("is Empty", "", "Blank")], default="Important", width="16ch"),
                                wb.fmt("Source", wb.TXT, width="20ch"),
                                wb.fmt("Action", wb.TXT, width="38ch"),
                                wb.icons("Result", [("Success", "success"), ("Failure", "failed")], width="12ch"),
                                wb.fmt("Who", wb.TXT, width="26ch"),
                                wb.fmt("Device", wb.TXT, width="16ch"),
                                wb.fmt("Address", wb.TXT, width="17ch"),
                                wb.fmt("What", wb.TXT, width="34ch"),
                                wb.fmt("Note", wb.TXT),
                            ],
                            labels={"Start": "Time", "What": "Object"},
                            title="Timeline, grouped by hour",
                            size=2,
                            time=90,
                            excel=True,
                            rows=1000,
                            nodata="No activity in the selected time range.",
                            nodata_style=4,
                        ),
                    ],
                    visible=wb.when("Tab", "story"),
                ),
                wb.group(
                    "incidents",
                    [
                        wb.table(
                            "incidents table",
                            PRE
                            + START.split("let Seen")[0].replace(sg.functions(), "")
                            + ALERTS
                            + """
Cases
| project Created = CreatedTime, Incident = strcat("#", IncidentNumber, "  ", Title), Severity, Verdict, Tactics = replace_regex(Tactics, @"([a-z])([A-Z])", @"\\1 \\2"), Owner = OwnerOf(Owner), ["Closing comment"] = ClassificationComment, Product = ProductName
| order by Created desc
""",
                            [
                                wb.fmt("Created", wb.DATE, width="20ch"),
                                wb.fmt("Incident", wb.TXT, width="44ch"),
                                wb.severity(),
                                wb.icons(
                                    "Verdict",
                                    [("True positive", "4"), ("Open", "pending"), ("Benign positive", "success"), ("False positive", "disabled")],
                                    default="unknown",
                                    width="18ch",
                                ),
                                wb.fmt("Tactics", wb.TXT, width="24ch"),
                                wb.fmt("Owner", wb.TXT, width="16ch"),
                                wb.fmt("Closing comment", wb.TXT, width="44ch"),
                                wb.fmt("Product", wb.TXT),
                            ],
                            labels={"Verdict": "Classification"},
                            title="Incidents, 90 days",
                            size=0,
                            time=90,
                            excel=True,
                            nodata="No incidents in the last 90 days.",
                            nodata_style=3,
                        ),
                    ],
                    visible=wb.when("Tab", "incidents"),
                ),
                wb.group(
                    "path",
                    [
                        wb.params("path search", [wb.p_text(b, "Other", "Target entity", desc="Account, device or IP address. Full name.")]),
                        wb.table(
                            "path table",
                            PRE
                            + START.split("let Seen")[0].replace(sg.functions(), "")
                            + """
let Other = tolower(trim(@"\\s+", "{Other:escapejson}"));
let Plain = (s:string) { tolower(tostring(split(s, "@")[0])) };
let Edges = materialize(union isfuzzy=true
    (SigninLogs | where TimeGenerated between (Start .. End) and ResultType == "0" | project A = Plain(UserPrincipalName), B = IPAddress, How = "signed in from"),
    (SigninLogs | where TimeGenerated between (Start .. End) and ResultType != "0" | project A = Plain(UserPrincipalName), B = IPAddress, How = "was tried from"),
    (DeviceLogonEvents | where TimeGenerated between (Start .. End) and ActionType == "LogonSuccess" | project A = tolower(AccountName), B = tolower(DeviceName), How = "signed in to"),
    (DeviceNetworkEvents | where TimeGenerated between (Start .. End) and RemoteIPType == "Public" | project A = tolower(DeviceName), B = RemoteIP, How = "connected to"),
    (OfficeActivity | where TimeGenerated between (Start .. End) | project A = Plain(UserId), B = ClientIP, How = "worked from"),
    (AuditLogs | where TimeGenerated between (Start .. End) | project A = Plain(tostring(InitiatedBy.user.userPrincipalName)), B = Plain(tostring(TargetResources[0].userPrincipalName)), How = "changed")
    | where isnotempty(A) and isnotempty(B) and A != B
    | summarize Times = count(), How = take_any(How) by A, B);
// Entities linked to more than 60 others, such as an office IP address, are left out.
let Shared = materialize(union (Edges | summarize Links = dcount(A) by Name = B), (Edges | summarize Links = dcount(B) by Name = A) | where Links > 60 and Name !in (tolower(Short), Other) | project Name);
let Steps = Edges | where A !in (Shared) and B !in (Shared);
let Links = union (Steps | project From = A, To = B, How, Times, Way = "forward"), (Steps | project From = B, To = A, How, Times, Way = "back");
let Found = Links
    | make-graph From --> To with_node_id = Name
    | graph-shortest-paths (s)-[p*1..5]->(t) where s.Name == tolower(Short) and t.Name == tostring(split(Other, "@")[0]) project Names = array_concat(pack_array(s.Name), map(p, To)), Hows = map(p, How), Ways = map(p, Way), Counts = map(p, Times)
    | take 1
    | mv-expand with_itemindex = I How = Hows to typeof(string), Way = Ways to typeof(string), Count = Counts to typeof(long)
    | project Step = I + 1, From = tostring(iff(Way == "forward", Names[I], Names[I + 1])), Relation = How, To = tostring(iff(Way == "forward", Names[I + 1], Names[I])), Records = Count
    | order by Step asc;
Found
""",
                            [
                                wb.fmt("Step", wb.TXT, width="7ch"),
                                wb.fmt("From", wb.TXT, width="36ch"),
                                wb.fmt("Relation", wb.TXT, width="22ch"),
                                wb.fmt("To", wb.TXT, width="36ch"),
                                wb.fmt("Records", wb.TXT),
                            ],
                            title="Shortest path from {Entity} to {Other}",
                            size=1,
                            time=90,
                            filter_=False,
                            nodata="No path within five steps. Entities linked to more than 60 others are excluded.",
                            nodata_style=4,
                            visible=wb.when("Other", "", "isNotEqualTo"),
                        ),
                    ],
                    visible=wb.when("Tab", "path"),
                ),
                wb.group(
                    "hunt",
                    [
                        wb.card(
                            "hunt text",
                            PRE
                            + """
let Q = trim(@"\\s+", "{Entity:escapejson}");
print Text = strcat(
"// Records per table.\\nsearch in (SigninLogs, AADNonInteractiveUserSignInLogs, AuditLogs, OfficeActivity, CloudAppEvents, DeviceProcessEvents, DeviceNetworkEvents, DeviceLogonEvents, EmailEvents, CommonSecurityLog) \\"", Q, "\\"\\n| where TimeGenerated > ago(14d)\\n| summarize Records = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by $table\\n| order by Records desc\\n\\n",
"// Other accounts on the same IP addresses. Addresses with 50 or more accounts are excluded.\\nlet Its = SigninLogs | where TimeGenerated > ago(14d) and UserPrincipalName has \\"", Q, "\\" and ResultType == \\"0\\" | distinct IPAddress;\\nSigninLogs\\n| where TimeGenerated > ago(14d) and IPAddress in (Its)\\n| summarize Accounts = dcount(UserPrincipalName), Names = make_set(UserPrincipalName, 20), Failures = countif(ResultType != \\"0\\") by IPAddress\\n| where Accounts < 50\\n| order by Accounts desc\\n\\n",
"// Non-interactive sign-ins.\\nAADNonInteractiveUserSignInLogs\\n| where TimeGenerated > ago(14d) and (UserPrincipalName has \\"", Q, "\\" or IPAddress == \\"", Q, "\\")\\n| summarize Sessions = count(), Apps = make_set(AppDisplayName, 10) by IPAddress, Location, ResultType, bin(TimeGenerated, 1d)\\n| order by TimeGenerated desc")
""",
                            style="editor",
                            title="Queries for Logs or advanced hunting",
                            time=1,
                            size=0,
                        ),
                    ],
                    visible=wb.when("Tab", "hunt"),
                ),
            ],
            visible=given,
        )
    )
    return b
