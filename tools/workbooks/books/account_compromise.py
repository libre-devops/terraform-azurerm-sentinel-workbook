import data as w
import wb
from common import PRE, D, header, live, sample

ABOUT = """
### Stages
1. **Credential access**: password spray, or a phishing URL opened by the user.
2. **Valid password**: correct password from a new IP address, stopped by multifactor authentication or Conditional Access.
3. **Initial access**: successful sign-in from an IP address not used by the account in the previous 30 days, with the number of indicators set in **Minimum indicators**.
4. **Persistence**: authentication method, device, password or app consent added from the same IP address.
5. **Defense evasion**: inbox rule that deletes, moves or forwards mail.
6. **Collection**: 20 or more downloads in a day, or mailbox access.
7. **Lateral movement**: first logon to a device, or first logon with administrator rights, within ten days. Directory role, credential and Azure changes.

**Indicators**: country new to the account, IP address with failed sign-ins for ten or more accounts, medium or high sign-in risk, three or more denied MFA prompts.

IP addresses with many successful accounts, such as an office or VPN, are not treated as a password spray source.
"""

READS = [
    ("SigninLogs", "Sign-ins, MFA and risk", "Microsoft Entra ID connector"),
    ("AuditLogs", "Authentication methods, devices, consent, roles", "Microsoft Entra ID connector"),
    ("OfficeActivity", "Inbox rules and downloads", "Microsoft 365 connector"),
    ("UrlClickEvents", "Phishing URL clicks", "Microsoft Defender XDR connector, email events"),
    ("DeviceLogonEvents", "Device logons", "Microsoft Defender XDR connector, device events"),
    ("AzureActivity", "Azure changes", "Azure Activity connector"),
]

CORE = (
    PRE
    + """
let Start = datetime({TimeRange:startISO});
let End = datetime({TimeRange:endISO});
let Address = (s:string) { coalesce(extract(@"(\\d+\\.\\d+\\.\\d+\\.\\d+)", 1, s), s) };
let Good = SigninLogs | where TimeGenerated > Start - 30d and ResultType == "0" | project TimeGenerated, User = tolower(UserPrincipalName), IPAddress, Location;
let Known = materialize(Good | where TimeGenerated < Start | distinct User, IPAddress, Location);
let Tried = materialize(SigninLogs
    | where TimeGenerated between (Start .. End)
    | project TimeGenerated, User = tolower(UserPrincipalName), IPAddress, Location, ResultType, App = AppDisplayName, Risk = RiskLevelDuringSignIn);
// IP addresses with failed sign-ins for ten or more accounts. Shared addresses (office, VPN) also have many successful accounts and are left out.
let Sprayers = materialize(Tried
    | summarize Accounts = dcountif(User, ResultType in ("50126", "50053", "50055", "50056", "50034")), In = dcountif(User, ResultType == "0") by IPAddress
    | where Accounts >= 10 and In * 4 < Accounts);
let Refused = Tried | where ResultType == "500121" | summarize Refusals = count() by User, IPAddress;
let Doors = materialize(Tried
    | where ResultType == "0" or ResultType in ("500121", "50074", "50076", "50079", "50072", "53003", "530032", "50158")
    | summarize First = min(TimeGenerated), FirstIn = minif(TimeGenerated, ResultType == "0"), LastIn = maxif(TimeGenerated, ResultType == "0"), Times = countif(ResultType == "0"), Blocked = make_set_if(ResultType, ResultType != "0"), Location = take_any(Location), Risky = countif(Risk in ("medium", "high")) > 0, Apps = make_set_if(App, ResultType == "0", 4) by User, IPAddress
    | join kind=leftanti (Known | distinct User, IPAddress) on User, IPAddress
    | join kind=inner (Known | summarize Homes = make_set(Location, 40) by User) on User
    | lookup kind=leftouter Sprayers on IPAddress
    | join kind=leftouter Refused on User, IPAddress
    | extend Signs = set_difference(pack_array(
        iff(isnotempty(Location) and not(set_has_element(Homes, Location)), strcat("new country ", Location), ""),
        iff(isnotnull(Accounts), strcat("password spray, ", Accounts, " accounts"), ""),
        iff(Risky, "medium or high risk", ""),
        iff(coalesce(Refusals, 0) >= 3, strcat(Refusals, " denied MFA prompts"), "")), dynamic([""]))
    | where array_length(Signs) >= toint("{Signs}")
    | project User, IPAddress, First, FirstIn, LastIn, Times, Location, Signs, Apps, Blocked);
let Ins = materialize(Doors | where isnotnull(FirstIn));
let Since = materialize(Ins | summarize From = min(FirstIn) by User);
let Clicked = materialize(UrlClickEvents | where TimeGenerated between (Start .. End) and (ActionType == "ClickAllowed" or IsClickedThrough) | project TimeGenerated, User = tolower(AccountUpn), Url);
let Events = materialize(union
    (Tried | where IPAddress in ((Sprayers | project IPAddress)) and ResultType != "0" | summarize At = min(TimeGenerated), N = count() by User, IPAddress | project User, Stage = 1, At, IPAddress, What = strcat("Password spray, ", Some(N, "attempt", "attempts")), Thing = ""),
    (Clicked | join kind=inner (Doors | distinct User) on User | project User, Stage = 1, At = TimeGenerated, IPAddress = "", What = strcat("URL click: ", tostring(parse_url(Url).Host)), Thing = Url),
    (Doors | where array_length(Blocked) > 0 | project User, Stage = 2, At = First, IPAddress, What = strcat("Correct password, blocked by ", iff(set_has_element(Blocked, "53003"), "Conditional Access", "multifactor authentication"), " (", Location, ")"), Thing = ""),
    (Ins | project User, Stage = 3, At = FirstIn, IPAddress, What = strcat("Sign-in to ", strcat_array(Apps, ", "), ". Indicators: ", strcat_array(Signs, ", ")), Thing = ""),
    (AuditLogs
        | where TimeGenerated between (Start .. End)
        | extend User = tolower(tostring(InitiatedBy.user.userPrincipalName)), IPAddress = tostring(InitiatedBy.user.ipAddress), Thing = coalesce(tostring(TargetResources[0].userPrincipalName), tostring(TargetResources[0].displayName)), Extra = tostring(AdditionalDetails[0].value)
        | join kind=inner Ins on User, IPAddress
        | where TimeGenerated >= FirstIn
        | extend Stage = case(OperationName has_any ("security info", "Register device", "password", "Consent to application", "strong authentication"), 4, OperationName has_any ("role", "credentials", "owner", "conditional access", "Add application", "Add service principal"), 7, 0)
        | where Stage > 0
        | project User, Stage, At = TimeGenerated, IPAddress, What = strcat(OperationName, ": ", Thing, iff(isempty(Extra), "", strcat(" (", Extra, ")"))), Thing),
    (OfficeActivity
        | where TimeGenerated between (Start .. End) and Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
        | extend User = tolower(UserId), IPAddress = Address(ClientIP)
        | join kind=inner Ins on User, IPAddress
        | extend Name = extract(@'"Name":"Name","Value":"([^"]*)"', 1, Parameters), Does = case(Parameters has "DeleteMessage", "deletes mail", Parameters has "Forward" or Parameters has "Redirect", "forwards mail", Parameters has "MoveToFolder", "moves mail", "changes mail"), About = extract(@'"Name":"(?:Subject|Body|From)[A-Za-z]*","Value":"([^"]*)"', 1, Parameters)
        | project User, Stage = 5, At = TimeGenerated, IPAddress, What = strcat("Inbox rule \\"", Name, "\\" ", Does, iff(isempty(About), "", strcat(", filter: ", About))), Thing = Name),
    (OfficeActivity
        | where TimeGenerated between (Start .. End) and Operation in ("FileDownloaded", "FileSyncDownloadedFull", "MailItemsAccessed")
        | extend User = tolower(UserId), IPAddress = Address(ClientIP)
        | join kind=inner Ins on User, IPAddress
        | summarize At = min(TimeGenerated), N = count(), Files = make_set_if(SourceFileName, isnotempty(SourceFileName), 3) by User, IPAddress, Mail = Operation == "MailItemsAccessed", Day = bin(TimeGenerated, 1d)
        | where N >= 20 or Mail
        | project User, Stage = 6, At, IPAddress, What = strcat(iff(Mail, strcat("Mailbox access, ", N, " events"), strcat(N, " files downloaded, including ", strcat_array(Files, ", ")))), Thing = tostring(N)),
    (DeviceLogonEvents
        | where TimeGenerated between (Start - 14d .. End) and ActionType == "LogonSuccess"
        | extend Short = tolower(AccountName), Device = tolower(DeviceName)
        | join kind=inner (Since | extend Short = tostring(split(User, "@")[0])) on Short
        | summarize At = min(TimeGenerated), AdminAt = minif(TimeGenerated, IsLocalAdmin), From = min(From) by User, Device
        | extend Moment = case(At between (From .. 10d), At, AdminAt between (From .. 10d), AdminAt, datetime(null))
        | where isnotnull(Moment)
        | project User, Stage = 7, At = Moment, IPAddress = "", What = strcat("First logon to ", Device, iff(AdminAt == Moment, " with administrator rights", "")), Thing = Device),
    (AzureActivity
        | where TimeGenerated between (Start .. End) and OperationNameValue has_any ("write", "delete", "action")
        | extend User = tolower(Caller), IPAddress = CallerIpAddress
        | join kind=inner Ins on User, IPAddress
        | summarize At = min(TimeGenerated), N = count() by User, IPAddress, OperationNameValue
        | project User, Stage = 7, At, IPAddress, What = strcat("Azure: ", OperationNameValue, " × ", N), Thing = OperationNameValue));
let Names = dynamic(["", "Credential access", "Valid password", "Initial access", "Persistence", "Defense evasion", "Collection", "Lateral movement"]);
"""
)

PATHS = """
let Paths = Events
    | summarize Stages = make_set(Stage), Furthest = max(Stage), At = minif(At, Stage >= 2), Last = max(At), Addresses = make_set_if(IPAddress, isnotempty(IPAddress) and Stage >= 2, 3) by User
    | where Furthest >= 2
    | extend Steps = array_length(Stages);
"""


def build():
    b = wb.Book("Account compromise")
    header(
        b,
        "Account compromise",
        "Accounts with indicators of compromise, by attack stage, with remediation steps.",
        (14 * D, [3 * D, 7 * D, 14 * D, 30 * D]),
        ABOUT,
        READS,
        live(["SigninLogs", "AuditLogs", "OfficeActivity", "UrlClickEvents", "DeviceLogonEvents", "AzureActivity"]),
        sample(
            w.NAMES,
            w.PEOPLE,
            w.SIGNINS,
            w.DIRECTORY,
            w.OFFICE,
            w.DEVICES,
            w.LOGONS,
            w.MAIL,
            "let AzureActivity = datatable(TimeGenerated:datetime, Caller:string, CallerIpAddress:string, OperationNameValue:string, ActivityStatusValue:string, ResourceGroup:string, _ResourceId:string)[];",
        ),
        extra=[
            wb.p_static(
                b,
                "Signs",
                "Minimum indicators",
                [("1", "1"), ("2", "2"), ("3", "3")],
                "2",
                desc="Indicators required on a sign-in from a new IP address. 1 returns more false positives.",
            )
        ],
        after=[wb.p_book(b, "EntityBook", "Entity investigation")],
    )

    b.add(
        wb.tiles(
            "funnel",
            CORE
            + PATHS
            + """
let Counts = union (Events | where Stage == 1 | summarize N = dcount(User) | extend Stage = 1), (Events | where Stage >= 2 | summarize N = dcount(User) by Stage);
range Stage from 1 to 7 step 1
| join kind=leftouter Counts on Stage
| project Order = Stage, Title = strcat(Stage, ". ", Names[Stage]), Value = coalesce(N, 0), Note = iff(coalesce(N, 0) == 1, "account", "accounts")
""",
            time=90,
            border=True,
            size=3,
            value_fmt=wb.fmt("Value", wb.BIG, palette="coldHot", lo=0, hi=5, unit=17, decimals=0),
        )
    )

    icon = [("Yes", "4"), ("No", "Blank")]
    b.add(
        wb.table(
            "paths",
            CORE
            + PATHS
            + """
let Has = (s:dynamic, n:long) { iff(set_has_element(s, n), "Yes", "No") };
Paths
| join kind=leftouter (Ins | mv-expand Sign = Signs to typeof(string) | summarize Why = strcat_array(make_set(Sign), ", ") by User) on User
| order by Furthest desc, Steps desc, Last desc
| project Verdict = case(Furthest >= 4, "Likely compromised", Furthest == 3, "Suspicious sign-in", "Password exposed"), User, T1 = Has(Stages, 1), T2 = Has(Stages, 2), T3 = Has(Stages, 3), T4 = Has(Stages, 4), T5 = Has(Stages, 5), T6 = Has(Stages, 6), T7 = Has(Stages, 7), Since = At, Last, Addresses = strcat_array(Addresses, ", "), Why = coalesce(Why, "")
""",
            [
                wb.icons("Verdict", [("Likely compromised", "4"), ("Suspicious sign-in", "2"), ("Password exposed", "Important")], width="22ch"),
                wb.fmt("User", wb.TXT, width="32ch"),
                *[wb.icons(f"T{i}", icon, width="11ch", text="{1}") for i in range(1, 8)],
                wb.fmt("Since", wb.DATE, width="20ch"),
                wb.fmt("Last", wb.DATE, width="20ch"),
                wb.fmt("Addresses", wb.TXT, width="24ch"),
                wb.fmt("Why", wb.TXT),
            ],
            labels={
                "Verdict": "Assessment",
                "User": "Account",
                "T1": "1 Credential access",
                "T2": "2 Valid password",
                "T3": "3 Initial access",
                "T4": "4 Persistence",
                "T5": "5 Defense evasion",
                "T6": "6 Collection",
                "T7": "7 Lateral movement",
                "Since": "First event",
                "Last": "Last event",
                "Addresses": "IP addresses",
                "Why": "Indicators",
            },
            title="Accounts by stage reached",
            size=1,
            time=90,
            excel=True,
            export=[("User", "User", ""), ("Addresses", "UserAddresses", "")],
            nodata="No accounts with the selected number of indicators.",
            nodata_style=3,
        )
    )

    b.add(
        wb.group(
            "account",
            [
                wb.table(
                    "account story",
                    CORE
                    + """
Events
| where User == "{User}"
| summarize arg_min(At, *) by Stage, What
| order by At asc
| project Time = At, Step = strcat(Stage, ". ", Names[Stage]), Event = What, ["IP address"] = IPAddress, Level = Stage
""",
                    [
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.icons(
                            "Step", [("startsWith", "1", "info"), ("startsWith", "2", "2"), ("startsWith", "3", "3"), ("regex", "^[4-7]", "4")], width="24ch"
                        ),
                        wb.fmt("Event", wb.TXT, width="80ch"),
                        wb.fmt("IP address", wb.TXT, width="18ch"),
                        wb.fmt("Level", wb.HIDDEN),
                    ],
                    labels={"Step": "Stage"},
                    title="Timeline",
                    size=0,
                    time=90,
                    filter_=False,
                ),
                wb.table(
                    "account todo",
                    CORE
                    + """
let List = toscalar(Events | where User == "{User}" | summarize make_list(bag_pack("Stage", Stage, "At", At, "IP", IPAddress, "What", What, "Thing", Thing), 500));
let Mine = print E = List | mv-expand E | project Stage = toint(E.Stage), At = todatetime(E.At), IPAddress = tostring(E.IP), What = tostring(E.What), Thing = tostring(E.Thing);
let When = (t:datetime) { strcat(Day(t), " ", Clock(t)) };
union
    (Mine | where Stage >= 2 | summarize First = min(At) | project O = 1, Action = "Revoke sessions and reset password", Target = "{User}", Evidence = strcat("First event ", When(First), ". Confirm identity by phone or in person")),
    (Mine | where Stage == 4 and What has_any ("security info", "strong authentication") | project O = 2, Action = "Remove authentication method", Target = coalesce(extract(@"\\(([^)]*)\\)$", 1, What), Thing), Evidence = strcat("Registered ", When(At), " from ", IPAddress)),
    (Mine | where Stage == 4 and What has "Register device" | project O = 2, Action = "Remove registered device", Target = Thing, Evidence = strcat("Registered ", When(At), " from ", IPAddress)),
    (Mine | where Stage == 4 and What has "Consent" | project O = 3, Action = "Revoke app consent", Target = Thing, Evidence = strcat(coalesce(extract(@"\\(([^)]*)\\)$", 1, What), What), ". Not removed by a password reset")),
    (Mine | where Stage == 5 | project O = 4, Action = "Delete inbox rule", Target = Thing, Evidence = strcat(What, ", created ", When(At))),
    (Mine | where Stage == 6 | project O = 5, Action = "Notify data owner", Target = strcat(Thing, " events"), Evidence = strcat(What, ", from ", When(At))),
    (Mine | where Stage == 7 and What startswith "First logon" | project O = 6, Action = "Investigate or isolate device", Target = Thing, Evidence = strcat(What, ", ", When(At))),
    (Mine | where Stage == 7 and What !startswith "First logon" | project O = 7, Action = "Review and revert change", Target = Thing, Evidence = strcat(What, ", ", When(At))),
    (Mine
        | where Stage >= 2 and isnotempty(IPAddress)
        | distinct IPAddress
        | join kind=leftouter (Tried | where User != "{User}" | summarize Others = dcount(User), In = dcountif(User, ResultType == "0") by IPAddress) on IPAddress
        | project O = 8, Action = "Block IP address", Target = IPAddress, Evidence = strcat(coalesce(Others, 0), " other accounts attempted, ", coalesce(In, 0), " succeeded")),
    (Mine | where Stage >= 3 | summarize First = min(At) | where isnotnull(First) | project O = 9, Action = "Review sent mail", Target = "{User}", Evidence = strcat("Since ", When(First)))
| order by O asc
| project Step = row_number(), Action, Target, Evidence
""",
                    [
                        wb.fmt("Step", wb.TXT, width="7ch"),
                        wb.fmt("Action", wb.TXT, width="36ch"),
                        wb.fmt("Target", wb.TXT, width="36ch"),
                        wb.fmt("Evidence", wb.TXT),
                    ],
                    title="Remediation",
                    size=0,
                    time=90,
                    filter_=False,
                    excel=True,
                ),
                wb.table(
                    "account others",
                    CORE
                    + """
let Bad = Events | where User == "{User}" and Stage >= 2 and isnotempty(IPAddress) | distinct IPAddress;
Tried
| where IPAddress in (Bad)
| summarize Tries = count(), Success = countif(ResultType == "0"), First = min(TimeGenerated), Last = max(TimeGenerated), Address = take_any(IPAddress) by Account = User
| extend Result = iff(Success > 0, "Succeeded", "Failed")
| order by Success desc, Tries desc
| project Result, Account, Attempts = Tries, Successful = Success, ["IP address"] = Address, First, Last
""",
                    [
                        wb.icons("Result", [("Succeeded", "4"), ("Failed", "success")], width="14ch"),
                        wb.fmt("Account", wb.TXT, width="34ch"),
                        wb.fmt("Attempts", wb.BARUNDER, width="12ch", palette="orange", lo=0),
                        wb.fmt("Successful", wb.TXT, width="12ch"),
                        wb.fmt("IP address", wb.TXT, width="18ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    title="Accounts attempted from the same IP address",
                    size=1,
                    time=90,
                    excel=True,
                ),
                wb.links(
                    b,
                    "account link",
                    [
                        wb.open_book(
                            "EntityBook",
                            "Open entity investigation: {User}",
                            [("Entity", "User"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                        )
                    ],
                    visible=[wb.when("EntityBook", "", "isNotEqualTo")],
                ),
            ],
            title="{User}",
            visible=wb.when("User", "", "isNotEqualTo"),
            border=True,
            margin="8px 0",
        )
    )

    b.add(wb.tabs(b, "tabs", "Tab", [("sprays", "Password spray"), ("doors", "Suspicious sign-ins"), ("prompts", "Denied MFA prompts")]))
    b.add(
        wb.group(
            "sprays",
            [
                wb.table(
                    "sprays table",
                    CORE
                    + """
Tried
| where IPAddress in ((Sprayers | project IPAddress))
| summarize Accounts = dcount(User), Tries = count(), GotIn = make_set_if(User, ResultType == "0", 10), Locked = dcountif(User, ResultType == "50053"), First = min(TimeGenerated), Last = max(TimeGenerated), Country = take_any(Location), Apps = make_set(App, 3) by Address = IPAddress
| extend Result = iff(array_length(GotIn) > 0, "Succeeded", "Failed")
| order by array_length(GotIn) desc, Accounts desc
| project Result, ["IP address"] = Address, Country, Accounts, Attempts = Tries, Locked, ["Successful accounts"] = strcat_array(GotIn, ", "), First, Last, Apps = strcat_array(Apps, ", ")
""",
                    [
                        wb.icons("Result", [("Succeeded", "4"), ("Failed", "success")], width="14ch"),
                        wb.fmt("IP address", wb.TXT, width="18ch"),
                        wb.fmt("Country", wb.TXT, width="10ch"),
                        wb.fmt("Accounts", wb.BAR, width="16ch", palette="orange", lo=0),
                        wb.fmt("Attempts", wb.TXT, width="11ch"),
                        wb.fmt("Locked", wb.TXT, width="10ch"),
                        wb.fmt("Successful accounts", wb.TXT, width="46ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Apps", wb.TXT),
                    ],
                    labels={"Locked": "Locked out"},
                    title="IP addresses with failed sign-ins for ten or more accounts",
                    size=1,
                    time=90,
                    excel=True,
                    nodata="No password spray detected in the selected time range.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "sprays"),
        )
    )
    b.add(
        wb.group(
            "doors",
            [
                wb.table(
                    "doors table",
                    CORE.replace('| where array_length(Signs) >= toint("{Signs}")', "| where array_length(Signs) >= 1")
                    + """
Doors
| extend Result = iff(isnull(FirstIn), "Blocked", "Succeeded")
| order by array_length(Signs) desc, First desc
| project Result, User, ["IP address"] = IPAddress, Country = Location, Count = array_length(Signs), Signs = strcat_array(Signs, ", "), First, Last = LastIn, Times, Apps = strcat_array(Apps, ", ")
""",
                    [
                        wb.icons("Result", [("Succeeded", "2"), ("Blocked", "success")], width="14ch"),
                        wb.fmt("User", wb.TXT, width="32ch"),
                        wb.fmt("IP address", wb.TXT, width="18ch"),
                        wb.fmt("Country", wb.TXT, width="10ch"),
                        wb.fmt("Count", wb.HEAT, width="9ch", palette="orange", lo=0, hi=4),
                        wb.fmt("Signs", wb.TXT, width="56ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Times", wb.TXT, width="9ch"),
                        wb.fmt("Apps", wb.TXT),
                    ],
                    labels={"User": "Account", "Count": "Score", "Signs": "Indicators", "Last": "Last success", "Times": "Successes"},
                    title="Sign-ins from new IP addresses with at least one indicator",
                    size=0,
                    time=90,
                    excel=True,
                    nodata="No suspicious sign-ins in the selected time range.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "doors"),
        )
    )
    b.add(
        wb.group(
            "prompts",
            [
                wb.table(
                    "prompts table",
                    CORE
                    + """
Tried
| where ResultType == "500121"
| summarize Refused = count(), First = min(TimeGenerated), Last = max(TimeGenerated), Addresses = make_set(IPAddress, 4) by User, Slot = bin(TimeGenerated, 1h)
| where Refused >= 2
| join kind=leftouter (Tried | where ResultType == "0" | project User, InAt = TimeGenerated, InFrom = IPAddress) on User
| summarize After = minif(InAt, InAt > Last and InAt < Last + 1h and set_has_element(Addresses, InFrom)) by User, Refused, First, Last, Addresses = strcat_array(Addresses, ", ")
| extend Result = iff(isnull(After), "Not approved", strcat("Approved after ", Took(After - Last)))
| order by isnull(After) asc, Refused desc
| project User, Result, Refused, First, Last, Addresses
""",
                    [
                        wb.fmt("User", wb.TXT, width="32ch"),
                        wb.icons("Result", [("startsWith", "Approved", "4")], default="success", width="32ch"),
                        wb.fmt("Refused", wb.BARUNDER, width="16ch", palette="orange", lo=0),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Addresses", wb.TXT),
                    ],
                    labels={"User": "Account", "Refused": "Denied", "Addresses": "IP addresses"},
                    title="Two or more denied MFA prompts within one hour",
                    size=0,
                    time=90,
                    nodata="No repeated denied prompts in the selected time range.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "prompts"),
        )
    )
    return b
