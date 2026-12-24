import data as w
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **Privileged account**: member of a privileged Active Directory group in **IdentityInfo**, or an account with administrator logons on a domain controller in the last 14 days.
- **Exposed logon**: interactive, remote desktop, service or batch logon of a privileged account on a device that is not a domain controller. Its credentials can be read by administrators of the device.
- **Path**: chain of administrator rights and exposed logons that ends at a domain controller. Based on logons in the last 14 days, up to five steps.
- **Cleartext LDAP**: LDAP simple bind without TLS. The password is readable on the network.
- **New source**: account and device without directory queries in the previous period of the same length.
- **Password spray**: failed logons for 15 or more accounts from one device with fewer than 5 attempts per account.
- **Service account**: account name that matches the pattern in the settings.
"""

READS = [
    ("IdentityLogonEvents", "Active Directory logons, protocols, failures", "Microsoft Defender XDR connector"),
    ("IdentityDirectoryEvents", "Changes in Active Directory", "Microsoft Defender XDR connector"),
    ("IdentityQueryEvents", "LDAP, SAMR and DNS queries", "Microsoft Defender XDR connector"),
    ("DeviceLogonEvents", "Administrator rights and logons on devices", "Microsoft Defender XDR connector"),
    ("IdentityInfo", "Groups and roles", "Sentinel settings, UEBA"),
]

GROUPS = [
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Account Operators",
    "Backup Operators",
    "Server Operators",
    "Print Operators",
    "DnsAdmins",
    "Group Policy Creator Owners",
    "Key Admins",
    "Enterprise Key Admins",
    "Domain Controllers",
]

# activity (lower case), level, what it means, technique. Group membership and delegation get their level from the new value.
ACTIONS = [
    ("directory services replication", "High", "Directory replication", "T1003.006"),
    ("directory service replication", "High", "Directory replication", "T1003.006"),
    ("private data retrieval", "High", "Private data retrieval", "T1003.004"),
    ("sid-history changed", "High", "SID-History changed", "T1134.005"),
    ("sensitive dacl changed", "High", "Permissions of a sensitive object changed", "T1222.001"),
    ("gmsa password read", "Medium", "gMSA password read", "T1555"),
    ("kerberos preauthentication flag changed", "High", "Kerberos preauthentication changed", "T1558.004"),
    ("account password not required changed", "High", "Password not required", "T1098"),
    ("account password never expires changed", "Medium", "Password never expires", "T1098"),
    ("account supported encryption types changed", "Medium", "Kerberos encryption types changed", "T1558.003"),
    ("account smartcard required changed", "Medium", "Smart card requirement changed", "T1556"),
    ("account delegation changed", "Medium", "Delegation changed", "T1098"),
    ("account constrained delegation spns changed", "Medium", "Constrained delegation changed", "T1098"),
    ("account constrained delegation state changed", "Medium", "Constrained delegation changed", "T1098"),
    ("adcs certificate issuance", "Low", "Certificate issued", "T1649"),
    ("group membership changed", "Low", "Group membership changed", "T1098.007"),
    ("service creation", "Medium", "Service created", "T1543.003"),
    ("powershell execution", "Medium", "PowerShell on a domain controller", "T1059.001"),
    ("wmi execution", "Medium", "WMI on a domain controller", "T1047"),
    ("user account created", "Low", "User account created", "T1136.002"),
    ("security principal created", "Low", "Account or group created", "T1136.002"),
    ("device account created", "Low", "Computer account created", "T1136.002"),
    ("computer account created", "Low", "Computer account created", "T1136.002"),
    ("useraccountaddedtolocalgroup", "Medium", "Account added to a local group", "T1098.007"),
    ("security principal deleted changed", "Low", "Account or group deleted", "T1531"),
    ("account disabled changed", "Low", "Account enabled or disabled", "T1098"),
]

CORE = (
    PRE
    + r"""
let Since = datetime({TimeRange:startISO});
let Until = datetime({TimeRange:endISO});
let Length = Until - Since;
let Watched = dynamic(["""
    + ", ".join(f'"{g.lower()}"' for g in GROUPS)
    + r"""]);
let Host = (Name:string) { tolower(tostring(split(Name, ".")[0])) };
let Domain = IdentityLogonEvents | where Application =~ "Active Directory" | extend Account = tolower(coalesce(AccountName, tostring(split(AccountUpn, "@")[0]))), Device = Host(DeviceName), Server = Host(coalesce(TargetDeviceName, DestinationDeviceName));
let Controllers = materialize(union
    (IdentityLogonEvents | where TimeGenerated > T0 - 14d and Application =~ "Active Directory" and isnotempty(DestinationDeviceName) | summarize N = count() by Name = Host(DestinationDeviceName)),
    (IdentityQueryEvents | where TimeGenerated > T0 - 14d and isnotempty(DestinationDeviceName) | summarize N = count() by Name = Host(DestinationDeviceName))
    | distinct Name);
let People = materialize(IdentityInfo
    | where TimeGenerated > T0 - 14d
    | summarize arg_max(TimeGenerated, AccountDisplayName, Department, JobTitle, AssignedRoles, GroupMembership) by Account = tolower(tostring(split(AccountUPN, "@")[0]))
    | mv-apply Group = GroupMembership to typeof(string) on (summarize Groups = make_set_if(Group, tolower(Group) in (Watched))));
"""
)

LOGONS = r"""
let Logons = materialize(DeviceLogonEvents
    | where TimeGenerated > T0 - 14d and ActionType == "LogonSuccess" and isnotempty(AccountName)
    | where not(AccountName endswith "$") and AccountName !in~ ("system", "local service", "network service", "anonymous logon") and AccountName !startswith "dwm-" and AccountName !startswith "umfd-"
    | summarize Last = max(TimeGenerated), Admin = max(toint(IsLocalAdmin)), Types = make_set(LogonType) by Account = tolower(AccountName), Device = Host(DeviceName));
let Top = materialize(union
    (People | where array_length(Groups) > 0 | project Account, Why = strcat_array(Groups, ", ")),
    (Logons | where Admin == 1 and Device in (Controllers) | project Account, Why = "Administrator of a domain controller")
    | summarize Why = strcat_array(make_set(Why), ", ") by Account);
let Session = materialize(Logons | where tostring(Types) has_any ("Interactive", "RemoteInteractive", "CachedInteractive", "CachedRemoteInteractive", "Service", "Batch"));
let Exposed = materialize(Session
    | where Account in (Top) and Device !in (Controllers)
    | project Privileged = Account, Device, Types, Last
    | join kind=leftouter (Logons | where Admin == 1 | project Admin = Account, Device) on Device
    | summarize Admins = make_set_if(Admin, isnotempty(Admin) and Admin != Privileged and Admin !in (Top), 50) by Privileged, Device, Types = tostring(Types), Last);
"""

PATHS = r"""
let Edges = materialize(union
    (Logons | where Admin == 1 | project Source = strcat("a:", Account), Target = strcat("d:", Device)),
    (Session | where Device !in (Controllers) | project Source = strcat("d:", Device), Target = strcat("a:", Account)));
let Points = union (Edges | project Id = Source), (Edges | project Id = Target) | distinct Id | extend Name = substring(Id, 2) | extend Dc = Id startswith "d:" and Name in (Controllers), Priv = Id startswith "a:" and Name in (Top);
let Paths = materialize(Edges
    | make-graph Source --> Target with Points on Id
    | graph-shortest-paths (s)-[e*1..5]->(t) where s.Id startswith "a:" and s.Priv == false and t.Dc == true project Start = s.Name, End = t.Name, Route = map(e, Target)
    | extend Steps = array_length(Route)
    | summarize arg_min(Steps, Route, End) by Start
    | extend Holder = substring(tostring(Route[-2]), 2), On = substring(tostring(Route[-3]), 2));
"""

CHANGES = (
    r"""
let Known = datatable(Activity:string, Level:string, What:string, Technique:string)[
    """
    + ",\n    ".join(", ".join(f'"{x}"' for x in a) for a in ACTIONS)
    + r"""];
let Edits = materialize(IdentityDirectoryEvents
    | where TimeGenerated between (Since .. Until)
    | extend Activity = tolower(ActionType)
    | lookup kind=inner Known on Activity
    | extend X = todynamic(AdditionalFields)
    | extend Group = coalesce(tostring(X["TO.GROUP"]), tostring(X["FROM.GROUP"]))
    | mv-apply K = iff(array_length(bag_keys(X)) > 0, bag_keys(X), dynamic([""])) to typeof(string) on (summarize Values = make_list_if(tostring(X[K]), K startswith "TO " or K in ("TO.GROUP", "ServiceName"), 4))
    | extend Value = strcat_array(Values, ", "), Device = Host(DeviceName), Account = tolower(AccountName)
    | extend Away = What == "Directory replication" and Device !in (Controllers)
    | extend Level = case(Away, "Critical", What == "Directory replication", "Low", What startswith "Group membership" and tolower(Group) in (Watched), "High", What == "Delegation changed" and Value has "Unconstrained", "High", Level)
    | extend Rank = case(Level == "Critical", 0, Level == "High", 1, Level == "Medium", 2, 3)
    | project Time = TimeGenerated, Level, Rank, What, Technique, Value, Target = coalesce(TargetAccountDisplayName, TargetDeviceName, TargetAccountUpn, iff(What == "Directory replication", DestinationDeviceName, "")), Account, Device, Note = iff(Away, "Source is not a domain controller", ""));
"""
)

SPRAY = r"""
let Tried = materialize(Domain
    | where TimeGenerated between (Since .. Until) and isnotempty(Device)
    | summarize Failed = countif(ActionType == "LogonFailed"), Good = countif(ActionType == "LogonSuccess" and LogonType =~ "Credentials validation"), First = minif(TimeGenerated, ActionType == "LogonFailed"), Last = maxif(TimeGenerated, ActionType == "LogonFailed"), Reason = take_anyif(FailureReason, isnotempty(FailureReason)) by Device, Account
    | summarize Failures = sum(Failed), Accounts = countif(Failed > 0), Passed = make_set_if(Account, Good > 0, 20), First = min(First), Last = max(Last), Reasons = make_set_if(Reason, isnotempty(Reason), 4), Most = max(Failed) by Device
    | where Failures > 0
    | extend Each = 1.0 * Failures / max_of(Accounts, 1)
    | extend Kind = case(Accounts >= 15 and Each < 5, "Password spray", Most >= 50, "Brute force", "Failed logons"));
"""

QUERIES = r"""
let Asked = materialize(IdentityQueryEvents
    | where TimeGenerated > Since - Length and TimeGenerated <= Until
    | extend Account = tolower(AccountName), Device = Host(DeviceName)
    | summarize N = countif(TimeGenerated >= Since), Before = countif(TimeGenerated < Since), Groups = make_set_if(QueryTarget, tolower(QueryTarget) in (Watched), 12), Kinds = make_set(ActionType), Targets = dcount(QueryTarget), First = minif(TimeGenerated, TimeGenerated >= Since), Last = max(TimeGenerated) by Account, Device
    | where N > 0
    | extend Level = case(Before == 0 and array_length(Groups) > 0, "High", Before == 0, "Medium", array_length(Groups) > 0, "Low", "Info"), State = case(Before == 0, "New source", N > 5 * Before, "Increase", "As before"));
"""


def level_icons(width="12ch"):
    return wb.icons("Level", [("Critical", "4"), ("High", "Sev0"), ("Medium", "Sev1"), ("Low", "Sev2")], default="info", width=width)


def build():
    b = wb.Book("Microsoft Defender for Identity")
    header(
        b,
        "Microsoft Defender for Identity",
        "Sensitive changes in Active Directory, paths to domain controllers, legacy protocols, reconnaissance, failed logons and service accounts.",
        (7 * D, [D, 3 * D, 7 * D, 14 * D, 30 * D]),
        ABOUT,
        READS,
        live(["IdentityLogonEvents", "IdentityDirectoryEvents", "IdentityQueryEvents", "DeviceLogonEvents", "IdentityInfo"]),
        sample(w.NAMES, w.PEOPLE, w.DEVICES, w.LOGONS, w.IDENTITY),
        multi=False,
        extra=[
            wb.p_text(
                b, "ServiceNames", "Service account names", "^svc[-_.]", desc="Regular expression that service account names match, for example ^svc[-_.]"
            )
        ],
        after=[wb.p_book(b, "EntityBook", "Entity investigation")],
    )

    def entity(name, param):
        return wb.links(
            b,
            name,
            [
                wb.open_book(
                    "EntityBook",
                    "Open entity investigation: {" + param + "}",
                    [("Entity", param), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                )
            ],
            visible=[wb.when("EntityBook", "", "isNotEqualTo"), wb.when(param, "", "isNotEqualTo")],
        )

    b.add(
        summary(
            "summary",
            CORE
            + LOGONS
            + PATHS
            + CHANGES
            + SPRAY
            + QUERIES
            + """
let Volume = toscalar(Domain | where TimeGenerated between (Since .. Until) and ActionType == "LogonSuccess" | summarize bag_pack("N", count(), "Ntlm", countif(Protocol =~ "Ntlm"), "Clear", dcountif(Account, LogonType =~ "LDAP cleartext"), "Names", make_set_if(Account, LogonType =~ "LDAP cleartext", 4)));
let Checks = union
    (print O = 1, State = "Info", Check = "Active Directory logons", Result = Thousands(tolong(Volume.N)), Details = strcat(Some(toscalar(Controllers | count), "domain controller", "domain controllers"), " with a sensor")),
    (Edits | where Rank <= 1 | order by Rank asc, Time desc | summarize N = count(), Worst = min(Rank), L = make_list(strcat(What, iff(isempty(Value), "", strcat(": ", Value)), " by ", Account), 3)
        | project O = 2, State = case(N == 0, "Healthy", Worst == 0, "Critical", "Warning"), Check = "Sensitive changes", Result = iff(N == 0, "None", Some(N, "change", "changes")), Details = strcat_array(L, ". ")),
    (Paths | order by Steps asc | summarize N = count(), L = make_list(strcat(Start, " through ", On, " and ", Holder), 2)
        | project O = 3, State = iff(N > 0, "Critical", "Healthy"), Check = "Paths to domain controllers", Result = iff(N == 0, "None", strcat(Some(N, "account", "accounts"), " can reach a domain controller")), Details = strcat_array(L, ". ")),
    (Tried | where Kind != "Failed logons" | order by Accounts desc | summarize N = count(), Good = sum(array_length(Passed)), L = make_list(strcat(Kind, " from ", Device, ": ", Accounts, " accounts, ", array_length(Passed), " valid passwords"), 2)
        | project O = 4, State = case(N == 0, "Healthy", Good > 0, "Critical", "Warning"), Check = "Password attacks", Result = iff(N == 0, "None", Some(N, "source device", "source devices")), Details = strcat_array(L, ". ")),
    (Asked | where Level == "High" | summarize N = count(), L = make_list(strcat(Account, " on ", Device, ": ", strcat_array(Groups, ", ")), 2)
        | project O = 5, State = iff(N > 0, "Warning", "Healthy"), Check = "Reconnaissance", Result = iff(N == 0, "None", strcat(Some(N, "new source", "new sources"), " for privileged groups")), Details = strcat_array(L, ". ")),
    (print Clear = tolong(Volume.Clear) | project O = 6, State = iff(Clear > 0, "Warning", "Healthy"), Check = "Cleartext LDAP", Result = iff(Clear > 0, Some(Clear, "account", "accounts"), "None"), Details = strcat_array(Volume.Names, ", ")),
    (print Share = round(100.0 * tolong(Volume.Ntlm) / max_of(tolong(Volume.N), 1), 1) | project O = 7, State = iff(Share > 5, "Warning", "Info"), Check = "NTLM", Result = strcat(Share, "% of logons"), Details = strcat(Thousands(tolong(Volume.Ntlm)), " logons"));
Checks
""",
        )
    )
    b.add(
        wb.tabs(
            b,
            "tabs",
            "Tab",
            [
                ("changes", "Changes"),
                ("paths", "Paths to domain controllers"),
                ("legacy", "Legacy protocols"),
                ("recon", "Reconnaissance"),
                ("failed", "Failed logons"),
                ("service", "Service accounts"),
            ],
        )
    )

    b.add(
        wb.group(
            "changes",
            [
                wb.table(
                    "changes table",
                    CORE
                    + CHANGES
                    + """
Edits
| lookup kind=leftouter (People | project Account, JobTitle) on Account
| order by Rank asc, Time desc
| project Level, Time, What, Value, Target, Account, JobTitle, Device, Note, Technique, Url = strcat("https://attack.mitre.org/techniques/", replace_string(Technique, ".", "/"))
""",
                    [
                        level_icons(),
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("What", wb.TXT, width="38ch"),
                        wb.fmt("Value", wb.TXT, width="26ch"),
                        wb.fmt("Target", wb.TXT, width="22ch"),
                        wb.fmt("Account", wb.TXT, width="20ch"),
                        wb.fmt("JobTitle", wb.TXT, width="18ch"),
                        wb.fmt("Device", wb.TXT, width="16ch"),
                        wb.icons("Note", [("", "Blank")], default="4", width="36ch"),
                        wb.fmt("Technique", wb.LINK, link="Url"),
                        wb.fmt("Url", wb.HIDDEN),
                    ],
                    labels={
                        "What": "Change",
                        "Value": "New value",
                        "Target": "Changed object",
                        "Account": "Changed by",
                        "JobTitle": "Job title",
                        "Device": "From device",
                        "Note": "Remark",
                    },
                    title="Changes in Active Directory. Select one to open the account.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No sensitive changes in the selected period.",
                    nodata_style=3,
                    export=[("Account", "Actor", "")],
                ),
                entity("change link", "Actor"),
                wb.chart(
                    "changes chart",
                    CORE
                    + CHANGES
                    + """
Edits | summarize Changes = count() by bin(Time, {TimeRange:grain}), Level
""",
                    "barchart",
                    series=[("Critical", "redDark"), ("High", "redBright"), ("Medium", "orange"), ("Low", "gray")],
                    title="Changes over time",
                    size=1,
                    unit=17,
                ),
            ],
            visible=wb.when("Tab", "changes"),
        )
    )

    b.add(
        wb.group(
            "paths",
            [
                wb.graph(
                    "paths graph",
                    CORE
                    + LOGONS
                    + PATHS
                    + """
let Shown = materialize(Paths | where "{Start:escapejson}" == "" or Start == "{Start:escapejson}" | top 15 by Steps asc);
let Lines = Shown
    | extend Full = array_concat(pack_array(strcat("a:", Start)), Route)
    | mv-expand with_itemindex = N Id = Full to typeof(string)
    | sort by Start asc, N asc
    | extend Next = iff(next(Start) == Start, next(Id), "")
    | where isnotempty(Next)
    | distinct Source = Id, Target = Next;
let Dots = union (Lines | project Id = Source), (Lines | project Id = Target) | distinct Id
    | extend Name = substring(Id, 2)
    | extend State = case(Name in (Controllers), "Controller", Id startswith "d:", "Device", Name in (Top), "Privileged", "Start")
    | project Id, Name, Kind = case(State == "Controller", "Domain controller", State == "Device", "Device", State == "Privileged", "Privileged account", "Account"), State;
union Dots, (Lines | extend Label = iff(Source startswith "a:", "administrator of", "logon of"))
""",
                    colour="State",
                    colour_kind="thresholds",
                    cases=[("Controller", "redDark"), ("Privileged", "redBright"), ("Device", "blue"), ("Start", "yellow")],
                    edge_label="Label",
                    static=100,
                    orientation=3,
                    title="Shortest paths to domain controllers",
                    size=0,
                    width=50,
                    nodata="No paths to domain controllers.",
                    nodata_style=3,
                ),
                wb.table(
                    "paths exposed",
                    CORE
                    + LOGONS
                    + """
Exposed
| lookup kind=leftouter (Top | project Privileged = Account, Why) on Privileged
| extend N = array_length(Admins)
| order by N desc, Last desc
| project State = iff(N > 0, "Remove", "Exposed"), Privileged, Why, Device, Types = replace_string(replace_regex(Types, @'[\\[\\]"]', ""), ",", ", "), Last, N, Admins = strcat_array(Admins, ", ")
""",
                    [
                        wb.icons("State", [("Remove", "4")], default="2", width="13ch"),
                        wb.fmt("Privileged", wb.TXT, width="19ch"),
                        wb.fmt("Why", wb.TXT, width="38ch"),
                        wb.fmt("Device", wb.TXT, width="16ch"),
                        wb.fmt("Types", wb.TXT, width="24ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("N", wb.HEAT, width="13ch", palette="orange", lo=0),
                        wb.fmt("Admins", wb.TXT),
                    ],
                    labels={
                        "State": "Status",
                        "Privileged": "Privileged account",
                        "Why": "Access",
                        "Types": "Logon types",
                        "Last": "Last logon",
                        "N": "Accounts with access",
                        "Admins": "Other administrators of the device",
                    },
                    title="Privileged logons outside domain controllers",
                    size=0,
                    width=50,
                    excel=True,
                    nodata="No privileged logons outside domain controllers.",
                    nodata_style=3,
                ),
                wb.table(
                    "paths table",
                    CORE
                    + LOGONS
                    + PATHS
                    + """
Paths
| lookup kind=leftouter (People | project Start = Account, JobTitle, Department) on Start
| mv-apply R = Route to typeof(string) on (summarize Text = make_list(substring(R, 2)))
| order by Steps asc, Start asc
| project Start, JobTitle, Department, Text = strcat(Start, " > ", strcat_array(Text, " > ")), Steps, End, Fix = strcat("Stop logons of ", Holder, " on ", On)
""",
                    [
                        wb.fmt("Start", wb.TXT, width="20ch"),
                        wb.fmt("JobTitle", wb.TXT, width="20ch"),
                        wb.fmt("Department", wb.TXT, width="14ch"),
                        wb.fmt("Text", wb.TXT, width="60ch"),
                        wb.fmt("Steps", wb.TXT, width="9ch"),
                        wb.fmt("End", wb.TXT, width="20ch"),
                        wb.fmt("Fix", wb.TXT),
                    ],
                    labels={"Start": "Account", "JobTitle": "Job title", "Text": "Path", "End": "Domain controller", "Fix": "Next step"},
                    title="Accounts with a path to a domain controller. Select one to show its path.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No paths to domain controllers.",
                    nodata_style=3,
                    export=[("Start", "Start", "")],
                ),
                entity("path link", "Start"),
            ],
            visible=wb.when("Tab", "paths"),
        )
    )

    b.add(
        wb.group(
            "legacy",
            [
                wb.table(
                    "legacy clear",
                    CORE
                    + """
Domain
| where TimeGenerated between (Since .. Until) and LogonType =~ "LDAP cleartext" and ActionType == "LogonSuccess"
| summarize N = count(), Last = max(TimeGenerated), Servers = make_set(Host(DestinationDeviceName), 5) by Account, Device
| lookup kind=leftouter (People | project Account, Groups) on Account
| order by N desc
| project Account, Device, Servers = strcat_array(Servers, ", "), N, Last, Groups = strcat_array(Groups, ", "), Next = "Change the client to LDAPS or LDAP with signing, then change the password"
""",
                    [
                        wb.fmt("Account", wb.TXT, width="20ch"),
                        wb.fmt("Device", wb.TXT, width="18ch"),
                        wb.fmt("Servers", wb.TXT, width="20ch"),
                        wb.fmt("N", wb.BARUNDER, width="11ch", palette="redBright", lo=0),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.icons("Groups", [("", "Blank")], default="Important", width="24ch"),
                        wb.fmt("Next", wb.TXT),
                    ],
                    labels={
                        "Device": "Source device",
                        "Servers": "Domain controllers",
                        "N": "Logons",
                        "Last": "Last logon",
                        "Groups": "Privileged groups",
                        "Next": "Next step",
                    },
                    title="Passwords sent in cleartext over LDAP",
                    size=1,
                    excel=True,
                    nodata="No cleartext LDAP logons.",
                    nodata_style=3,
                ),
                wb.table(
                    "legacy ntlm",
                    CORE
                    + """
let All = materialize(Domain | where TimeGenerated between (Since .. Until) and ActionType == "LogonSuccess" | summarize Ntlm = countif(Protocol =~ "Ntlm"), N = count(), Last = maxif(TimeGenerated, Protocol =~ "Ntlm"), Servers = make_set_if(Server, Protocol =~ "Ntlm" and isnotempty(Server), 6) by Account, Device);
All
| where Ntlm > 0
| lookup kind=leftouter (People | project Account, Groups) on Account
| order by Ntlm desc
| project Account, Device, Ntlm, Share = round(100.0 * Ntlm / N, 0), Servers = strcat_array(Servers, ", "), Last, Groups = strcat_array(Groups, ", ")
""",
                    [
                        wb.fmt("Account", wb.TXT, width="20ch"),
                        wb.fmt("Device", wb.TXT, width="18ch"),
                        wb.fmt("Ntlm", wb.BARUNDER, width="13ch", palette="orange", lo=0),
                        wb.fmt("Share", wb.HEAT, width="16ch", palette="orange", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Servers", wb.TXT, width="38ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.icons("Groups", [("", "Blank")], default="Important"),
                    ],
                    labels={
                        "Device": "Source device",
                        "Ntlm": "NTLM logons",
                        "Share": "Of its logons",
                        "Servers": "Target servers",
                        "Last": "Last NTLM logon",
                        "Groups": "Privileged groups",
                    },
                    title="NTLM by account and source device",
                    size=0,
                    width=60,
                    excel=True,
                    rows=1000,
                    nodata="No NTLM logons.",
                    nodata_style=3,
                ),
                wb.chart(
                    "legacy chart",
                    CORE
                    + """
Domain
| where TimeGenerated between (Since .. Until) and ActionType == "LogonSuccess"
| summarize Logons = count() by bin(TimeGenerated, {TimeRange:grain}), Protocol = case(LogonType =~ "LDAP cleartext", "LDAP cleartext", Protocol =~ "Ntlm", "NTLM", Protocol =~ "Kerberos", "Kerberos", "Other")
""",
                    "barchart",
                    series=[("Kerberos", "green"), ("NTLM", "orange"), ("LDAP cleartext", "redBright"), ("Other", "gray")],
                    title="Logons by protocol",
                    size=0,
                    unit=17,
                    width=40,
                ),
            ],
            visible=wb.when("Tab", "legacy"),
        )
    )

    b.add(
        wb.group(
            "recon",
            [
                wb.table(
                    "recon table",
                    CORE
                    + QUERIES
                    + """
Asked
| lookup kind=leftouter (People | project Account, JobTitle) on Account
| order by case(Level == "High", 0, Level == "Medium", 1, Level == "Low", 2, 3) asc, N desc
| project Level, State, Account, JobTitle, Device, N, Before, Groups = strcat_array(Groups, ", "), Targets, Kinds = strcat_array(Kinds, ", "), First, Last
""",
                    [
                        level_icons("11ch"),
                        wb.icons("State", [("New source", "Important"), ("Increase", "trendup")], width="15ch"),
                        wb.fmt("Account", wb.TXT, width="19ch"),
                        wb.fmt("JobTitle", wb.TXT, width="18ch"),
                        wb.fmt("Device", wb.TXT, width="16ch"),
                        wb.fmt("N", wb.BARUNDER, width="11ch", palette="orange", lo=0),
                        wb.fmt("Before", wb.TXT, width="16ch"),
                        wb.fmt("Groups", wb.TXT, width="44ch"),
                        wb.fmt("Targets", wb.TXT, width="9ch"),
                        wb.fmt("Kinds", wb.TXT, width="24ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "State": "Status",
                        "JobTitle": "Job title",
                        "N": "Queries",
                        "Before": "Previous period",
                        "Groups": "Privileged groups queried",
                        "Kinds": "Query types",
                        "First": "First query",
                        "Last": "Last query",
                    },
                    title="Directory queries by account and device. Select one for its queries.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No directory queries.",
                    nodata_style=3,
                    export=[("Account", "Asker", ""), ("Device", "AskerDevice", "")],
                ),
                wb.table(
                    "recon queries",
                    CORE
                    + """
IdentityQueryEvents
| where TimeGenerated between (Since .. Until) and tolower(AccountName) == "{Asker:escapejson}" and Host(DeviceName) == "{AskerDevice:escapejson}"
| summarize N = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by ActionType, QueryType, QueryTarget, Query
| order by N desc
| project ActionType, QueryType, QueryTarget, Query, N, First, Last
""",
                    [
                        wb.fmt("ActionType", wb.TXT, width="14ch"),
                        wb.fmt("QueryType", wb.TXT, width="18ch"),
                        wb.fmt("QueryTarget", wb.TXT, width="26ch"),
                        wb.fmt("Query", wb.TXT, width="50ch"),
                        wb.fmt("N", wb.BARUNDER, width="11ch", palette="blue", lo=0),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "ActionType": "Query type",
                        "QueryType": "Operation",
                        "QueryTarget": "Target",
                        "N": "Queries",
                        "First": "First query",
                        "Last": "Last query",
                    },
                    title="{Asker} on {AskerDevice}: queries",
                    size=0,
                    excel=True,
                    visible=wb.when("Asker", "", "isNotEqualTo"),
                ),
                entity("recon link", "Asker"),
            ],
            visible=wb.when("Tab", "recon"),
        )
    )

    b.add(
        wb.group(
            "failed",
            [
                wb.table(
                    "failed table",
                    CORE
                    + SPRAY
                    + """
Tried
| order by case(Kind == "Password spray", 0, Kind == "Brute force", 1, 2) asc, Failures desc
| project Kind, Device, Failures, Accounts, Each = round(Each, 1), Good = array_length(Passed), Passed = strcat_array(Passed, ", "), Reasons = strcat_array(Reasons, ", "), First, Last, Length = Took(Last - First)
""",
                    [
                        wb.icons("Kind", [("Password spray", "4"), ("Brute force", "4")], default="info", width="18ch"),
                        wb.fmt("Device", wb.TXT, width="18ch"),
                        wb.fmt("Failures", wb.BARUNDER, width="12ch", palette="orange", lo=0),
                        wb.fmt("Accounts", wb.TXT, width="11ch"),
                        wb.fmt("Each", wb.TXT, width="15ch"),
                        wb.fmt("Good", wb.HEAT, width="16ch", palette="redBright", lo=0),
                        wb.fmt("Passed", wb.TXT, width="48ch"),
                        wb.fmt("Reasons", wb.TXT, width="24ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Length", wb.TXT),
                    ],
                    labels={
                        "Kind": "Pattern",
                        "Device": "Source device",
                        "Each": "Per account",
                        "Good": "Valid passwords",
                        "Passed": "Accounts with a valid password",
                        "Reasons": "Failure reasons",
                        "First": "First failure",
                        "Last": "Last failure",
                        "Length": "Duration",
                    },
                    title="Failed logons by source device",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No failed logons.",
                    nodata_style=3,
                    export=[("Device", "FailedDevice", "")],
                ),
                entity("failed link", "FailedDevice"),
                wb.chart(
                    "failed chart",
                    CORE
                    + """
Domain
| where TimeGenerated between (Since .. Until) and ActionType == "LogonFailed"
| summarize Failures = count() by bin(TimeGenerated, {TimeRange:grain}), Reason = coalesce(replace_regex(FailureReason, "([a-z])([A-Z])", @"\\1 \\2"), "Not recorded")
""",
                    "barchart",
                    title="Failed logons over time by reason",
                    size=1,
                    unit=17,
                ),
            ],
            visible=wb.when("Tab", "failed"),
        )
    )

    b.add(
        wb.group(
            "service",
            [
                wb.table(
                    "service table",
                    CORE
                    + LOGONS
                    + r"""
let Pattern = "{ServiceNames:escapejson}";
let Used = Domain
    | where TimeGenerated > Since - Length and TimeGenerated <= Until and ActionType == "LogonSuccess" and Account matches regex @"{ServiceNames}"
    | summarize Now = countif(TimeGenerated >= Since), Before = countif(TimeGenerated < Since), Ntlm = countif(Protocol =~ "Ntlm" and TimeGenerated >= Since), Clear = countif(LogonType =~ "LDAP cleartext" and TimeGenerated >= Since), Desk = countif(LogonType in~ ("Interactive", "Remote desktop") and TimeGenerated >= Since) by Account, Device;
Used
| summarize Devices = make_set_if(Device, Now > 0, 8), Fresh = make_set_if(Device, Now > 0 and Before == 0, 5), Logons = sum(Now), Ntlm = sum(Ntlm), Clear = sum(Clear), Desk = sum(Desk), Older = sum(Before) by Account
| join kind=leftouter (Logons | where Account matches regex @"{ServiceNames}" | summarize Admin = dcountif(Device, Admin == 1), Sat = make_set_if(Device, tostring(Types) has_any ("Interactive", "RemoteInteractive"), 5) by Account) on Account
| lookup kind=leftouter (People | project Account, Groups) on Account
| extend Remarks = set_difference(pack_array(iff(Clear > 0, "Cleartext LDAP", ""), iff(Desk > 0 or array_length(Sat) > 0, "Interactive logon", ""), iff(array_length(Fresh) > 0 and Older > 0, strcat("New device: ", strcat_array(Fresh, ", ")), ""), iff(Ntlm > 0.5 * Logons, "Mostly NTLM", ""), iff(array_length(Groups) > 0, strcat("Member of ", strcat_array(Groups, ", ")), ""), iff(Admin >= 10, strcat("Administrator of ", Admin, " devices"), "")), dynamic([""]))
| extend Count = array_length(Remarks)
| order by Count desc, Logons desc
| project State = case(Clear > 0 or Count >= 3, "Critical", Count > 0, "Warning", "Healthy"), Account, Remarks = strcat_array(Remarks, ", "), Devices = strcat_array(Devices, ", "), Logons, Ntlm, Admin = coalesce(Admin, 0)
""",
                    [
                        wb.icons("State", [("Critical", "4"), ("Warning", "2"), ("Healthy", "success")], width="13ch"),
                        wb.fmt("Account", wb.TXT, width="19ch"),
                        wb.fmt("Remarks", wb.TXT, width="72ch"),
                        wb.fmt("Devices", wb.TXT, width="36ch"),
                        wb.fmt("Logons", wb.BARUNDER, width="11ch", palette="blue", lo=0),
                        wb.fmt("Ntlm", wb.TXT, width="9ch"),
                        wb.fmt("Admin", wb.HEAT, palette="orange", lo=0),
                    ],
                    labels={"State": "Status", "Devices": "Source devices", "Ntlm": "NTLM", "Admin": "Administrator of, devices"},
                    title="Service accounts. Select one to open it.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No accounts match the pattern in the settings.",
                    nodata_style=4,
                    export=[("Account", "ServiceAccount", "")],
                ),
                entity("service link", "ServiceAccount"),
            ],
            visible=wb.when("Tab", "service"),
        )
    )
    return b
