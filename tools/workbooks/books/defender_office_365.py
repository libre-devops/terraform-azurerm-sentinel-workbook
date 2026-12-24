import data as w
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **Campaign**: inbound email with the same sender address and subject, where at least one message was detected as phishing or malware or was removed after delivery.
- **In mailbox**: delivered to the inbox or a folder and not removed since.
- **Removed**: moved or deleted after delivery by zero-hour auto purge (ZAP) or by an administrator.
- **Time to removal**: time between delivery and removal.
- **Allowed by configuration**: delivered with a detected threat because of an allow entry, a transport rule or a user setting.
- **Look-alike domain**: sender domain that differs from one of your domains only by similar characters or hyphens, or that contains its name.
- **Your domains**: recipient domains of inbound email.
- **DMARC pass rate**: share of the inbound email with your domain in the From address that passes DMARC.

Delivery location is the location at delivery. Later moves by users are not recorded in these tables.
"""

READS = [
    ("EmailEvents", "Delivery, threats, authentication, overrides", "Microsoft Defender XDR connector"),
    ("EmailPostDeliveryEvents", "Removal after delivery", "Microsoft Defender XDR connector"),
    ("EmailUrlInfo", "Links in email", "Microsoft Defender XDR connector"),
    ("EmailAttachmentInfo", "Attachments", "Microsoft Defender XDR connector"),
    ("UrlClickEvents", "Clicks on links", "Microsoft Defender XDR connector"),
    ("IdentityInfo", "Department and job title", "Sentinel settings, UEBA"),
]

CORE = (
    PRE
    + r"""
let Since = datetime({TimeRange:startISO});
let Until = datetime({TimeRange:endISO});
let Inbound = EmailEvents | where TimeGenerated between (Since .. Until) and EmailDirection =~ "Inbound";
let Later = materialize(EmailPostDeliveryEvents
    | where TimeGenerated > Since
    | summarize arg_max(TimeGenerated, Action, ActionType, ActionResult, DeliveryLocation), Tries = count() by NetworkMessageId, To = tolower(RecipientEmailAddress)
    | project NetworkMessageId, To, RemovedAt = TimeGenerated, RemovedBy = ActionType, RemovedTo = DeliveryLocation, Gone = ActionResult =~ "Success", Tries, ActionResult);
let Clicks = materialize(UrlClickEvents
    | where TimeGenerated between (Since .. (Until + 1d))
    | project Time = TimeGenerated, NetworkMessageId, To = tolower(AccountUpn), Url, Result = case(IsClickedThrough == true, "Continued past the warning", ActionType =~ "ClickAllowed", "Allowed", ActionType contains "Blocked", "Blocked", ActionType), Workload, IPAddress);
let Keys = materialize(union
    (Inbound | where ThreatTypes has_any ("Phish", "Malware") | project SenderFromAddress, Subject),
    (Inbound | where NetworkMessageId in (Later | project NetworkMessageId) | project SenderFromAddress, Subject)
    | distinct SenderFromAddress, Subject);
let Messages = materialize(Inbound
    | join kind=inner Keys on SenderFromAddress, Subject
    | extend To = tolower(RecipientEmailAddress)
    | join kind=leftouter Later on NetworkMessageId, To
    | join kind=leftouter (Clicks | where isnotempty(NetworkMessageId) | summarize Opened = countif(Result != "Blocked"), Clicked = count() by NetworkMessageId, To) on NetworkMessageId, To
    | extend State = case(
        DeliveryAction in~ ("Blocked", "Replaced"), "Blocked",
        Gone == true, "Removed",
        DeliveryAction =~ "Junked" or DeliveryLocation has "Junk", "Junk folder",
        "In mailbox")
    | extend Kind = case(ThreatTypes has "Malware", "Malware", ThreatTypes has "Phish" or isnotempty(RemovedBy), "Phishing", ""),
        Override = case(isempty(ThreatTypes) or DeliveryAction in~ ("Blocked", "Replaced"), "", isnotempty(ExchangeTransportRule) and OrgLevelAction =~ "Allow", strcat("Transport rule: ", ExchangeTransportRule), OrgLevelAction =~ "Allow", OrgLevelPolicy, UserLevelAction =~ "Allow", strcat("User setting: ", UserLevelPolicy), "")
    | extend Key = tostring(hash(strcat(tolower(SenderFromAddress), Subject)))
    | project TimeGenerated, Key, NetworkMessageId, Subject, From = tolower(SenderFromAddress), Show = SenderDisplayName, Ip = SenderIPv4, To, State, Kind, Override, Methods = DetectionMethods, RemovedAt, RemovedBy, RemovedTo, ActionResult, Clicked = coalesce(Clicked, 0), Opened = coalesce(Opened, 0));
"""
)

BAD = """
let BadClicks = materialize(Clicks | where NetworkMessageId in (Messages | project NetworkMessageId) or Url in (Clicks | where Result != "Allowed" | project Url));
"""

SENDERS = r"""
let Own = materialize(Inbound | summarize N = dcount(RecipientEmailAddress) by Domain = tolower(RecipientDomain) | top 25 by N desc | project Domain, N);
let Fold = (s:string) { replace_string(replace_string(translate("01358", "olesb", tolower(s)), "-", ""), "rn", "m") };
let Outside = Inbound
    | where tolower(SenderFromDomain) !in (Own)
    | extend Domain = tolower(SenderFromDomain);
let Alike = materialize(Outside
    | summarize N = count(), Delivered = countif(DeliveryAction =~ "Delivered"), People = dcount(RecipientEmailAddress), Senders = make_set(SenderFromAddress, 4), Subjects = make_set(Subject, 3), First = min(TimeGenerated), Last = max(TimeGenerated) by Domain
    | extend K = 1
    | join kind=inner (Own | extend K = 1 | project Mine = Domain, K) on K
    | extend Label = tostring(split(Mine, ".")[0]), Theirs = tostring(split(Domain, ".")[0]), Stem = replace_regex(Domain, @"\.[^.]+$", "")
    | extend Reason = case(Fold(Domain) == Fold(Mine), "Similar characters", Fold(Theirs) == Fold(Label), "Same name, other suffix or characters", strlen(Label) >= 5 and Stem contains Label, "Contains your name", "")
    | where isnotempty(Reason)
    | summarize arg_min(Reason, Mine), N = take_any(N), Delivered = take_any(Delivered), People = take_any(People), Senders = take_any(Senders), Subjects = take_any(Subjects), First = take_any(First), Last = take_any(Last) by Domain);
let Bare = (s:string) { replace_regex(tolower(s), "[^a-z]", "") };
let Staff = materialize(IdentityInfo
    | where TimeGenerated > T0 - 14d and isnotempty(AccountDisplayName)
    | summarize arg_max(TimeGenerated, JobTitle, Department) by Name = Bare(AccountDisplayName)
    | where strlen(Name) >= 7);
let Posing = materialize(Outside
    | where DeliveryAction !in~ ("Blocked", "Replaced")
    | extend Name = Bare(SenderDisplayName)
    | join kind=inner Staff on Name
    | summarize N = count(), People = dcount(RecipientEmailAddress), Subjects = make_set(Subject, 3), First = min(TimeGenerated), Last = max(TimeGenerated), FirstContact = countif(toint(IsFirstContact) == 1) by SenderDisplayName, SenderFromAddress, JobTitle, Department);
let AsUs = materialize(Inbound
    | where tolower(SenderFromDomain) in (Own)
    | extend Auth = todynamic(AuthenticationDetails)
    | extend Spf = tostring(Auth.SPF) =~ "pass", Dkim = tostring(Auth.DKIM) =~ "pass", Dmarc = tostring(Auth.DMARC) in~ ("pass", "bestguesspass")
    | summarize N = count(), Dmarc = countif(Dmarc), Spf = countif(Spf), Dkim = countif(Dkim), Delivered = countif(DeliveryAction !in~ ("Blocked", "Replaced")), Threat = countif(isnotempty(ThreatTypes)), Subjects = make_set(Subject, 3) by Domain = tolower(SenderFromDomain), Envelope = tolower(SenderMailFromDomain), Network = iff(isempty(SenderIPv4), "IPv6 or unknown", format_ipv4_mask(SenderIPv4, 24))
    | extend State = case(Dmarc >= 0.98 * N, "Passes", Threat > 0.5 * N, "Spoofing", "Fails DMARC"));
"""

CAMPAIGNS = """
let Campaigns = materialize(Messages
    | summarize Kind = max(Kind), N = count(), Blocked = countif(State == "Blocked"), Junk = countif(State == "Junk folder"), Removed = countif(State == "Removed"), Left = countif(State == "In mailbox"), Opened = dcountif(To, Opened > 0), First = min(TimeGenerated), Last = max(TimeGenerated), Wait = percentile(iff(State == "Removed", (RemovedAt - TimeGenerated) / 1m, real(null)), 50), Show = take_any(Show), Override = take_anyif(Override, isnotempty(Override)) by Key, Subject, From
    | extend Status = case(Left > 0 and Opened > 0, "Critical", Left > 0, "High", Opened > 0 or Removed > 0, "Medium", "Low"));
"""


def STATE(width="15ch"):
    return wb.icons("State", [("In mailbox", "4"), ("Junk folder", "2"), ("Removed", "success"), ("Blocked", "success")], width=width)


OPEN = [wb.when("EntityBook", "", "isNotEqualTo"), wb.when("Recipient", "", "isNotEqualTo")]


def build():
    b = wb.Book("Microsoft Defender for Office 365")
    header(
        b,
        "Microsoft Defender for Office 365",
        "Campaigns and what is still in mailboxes, clicks, removal after delivery, allow entries, impersonation and senders that use your domains.",
        (7 * D, [D, 3 * D, 7 * D, 14 * D, 30 * D]),
        ABOUT,
        READS,
        live(["EmailEvents", "EmailPostDeliveryEvents", "EmailUrlInfo", "EmailAttachmentInfo", "UrlClickEvents", "IdentityInfo"]),
        sample(
            w.NAMES,
            w.PEOPLE,
            w.DEVICES,
            w.MAIL,
            w.IDENTITY.replace("let IdentityInfo =", "let PlainIdentity ="),
            'let IdentityInfo = union PlainIdentity, (print TimeGenerated = T0 - 1d, AccountUPN = "hugo.dubois@example.com", AccountDisplayName = "Hugo Dubois", Department = "Board", JobTitle = "Chief financial officer", Manager = "", AssignedRoles = dynamic([]), GroupMembership = dynamic([]), IsAccountEnabled = true);',
        ),
        multi=False,
        after=[wb.p_book(b, "EntityBook", "Entity investigation")],
    )
    b.add(
        summary(
            "summary",
            CORE
            + CAMPAIGNS
            + BAD
            + SENDERS
            + """
let Volume = toscalar(Inbound | summarize bag_pack("N", count(), "Bad", countif(ThreatTypes has_any ("Phish", "Malware"))));
let Checks = union
    (print O = 1, State = "Info", Check = "Inbound email", Result = Thousands(tolong(Volume.N)), Details = strcat(Thousands(tolong(Volume.Bad)), " detected as phishing or malware (", round(100.0 * tolong(Volume.Bad) / max_of(tolong(Volume.N), 1), 1), "%)")),
    (Campaigns | where Left > 0 | order by Left desc | summarize N = sum(Left), L = make_list(strcat(Subject, " (", Left, ")"), 3)
        | project O = 2, State = iff(N > 0, "Critical", "Healthy"), Check = "Malicious email in mailboxes", Result = iff(N > 0, Some(N, "message", "messages"), "None"), Details = strcat_array(L, ", ")),
    (BadClicks | where Result != "Blocked" | summarize N = dcount(To), L = make_set(To, 4)
        | project O = 3, State = iff(N > 0, "Critical", "Healthy"), Check = "Clicks on malicious links", Result = iff(N > 0, Some(N, "account", "accounts"), "None"), Details = strcat_array(L, ", ")),
    (Messages | where State == "Removed" | summarize N = count(), Half = percentile((RemovedAt - TimeGenerated) / 1m, 50), Slow = percentile((RemovedAt - TimeGenerated) / 1m, 90) | where N > 0
        | project O = 4, State = iff(Half > 60, "Warning", "Healthy"), Check = "Time to removal", Result = strcat(Took(Half * 1m), " median"), Details = strcat(Some(N, "message", "messages"), " removed, 90% within ", Took(Slow * 1m))),
    (Messages | where isnotempty(Override) | summarize N = count(), L = make_set(Override, 3)
        | project O = 5, State = iff(N > 0, "Warning", "Healthy"), Check = "Allowed by configuration", Result = iff(N > 0, strcat(Some(N, "message", "messages"), " with a detected threat"), "None"), Details = strcat_array(L, ", ")),
    (Alike | order by Delivered desc | summarize N = count(), Reached = sum(Delivered), Exact = countif(Reason == "Similar characters" and Delivered > 0), L = make_list(Domain, 3)
        | project O = 6, State = case(Exact > 0, "Critical", N > 0, "Warning", "Healthy"), Check = "Look-alike domains", Result = iff(N > 0, strcat(Some(N, "domain", "domains"), ", ", Thousands(Reached), " delivered"), "None"), Details = strcat_array(L, ", ")),
    (Posing | summarize N = sum(N), L = make_set(strcat(SenderDisplayName, " <", SenderFromAddress, ">"), 2)
        | project O = 7, State = iff(N > 0, "Warning", "Healthy"), Check = "Display names of colleagues", Result = iff(N > 0, strcat(Some(N, "message", "messages"), " from external senders"), "None"), Details = strcat_array(L, ", ")),
    (AsUs | summarize Fails = sum(N - Dmarc), N = sum(N), L = make_list_if(strcat(Envelope, " from ", Network, " (", tolower(State), ")"), State != "Passes", 3) | where N > 0
        | project O = 8, State = iff(Fails > 0.02 * N, "Warning", "Healthy"), Check = "DMARC for your domains", Result = strcat(round(100.0 * (N - Fails) / N, 1), "% pass"), Details = strcat_array(L, ", "));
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
                ("campaigns", "Campaigns"),
                ("clicks", "Clicks"),
                ("removal", "Removal after delivery"),
                ("allowed", "Allowed by configuration"),
                ("senders", "Impersonation"),
                ("domains", "Your domains"),
                ("targets", "Targeted accounts"),
            ],
        )
    )

    # ---- campaigns
    chosen = wb.when("Campaign", "", "isNotEqualTo")
    b.add(
        wb.group(
            "campaigns",
            [
                wb.table(
                    "campaigns table",
                    CORE
                    + CAMPAIGNS
                    + """
Campaigns
| order by case(Status == "Critical", 0, Status == "High", 1, Status == "Medium", 2, 3) asc, N desc
| project Status, Subject, From, Kind, N, Blocked, Junk, Removed, Left, Opened, First, Wait = iff(isnull(Wait), "", Took(Wait * 1m)), Override, Key
""",
                    [
                        wb.icons("Status", [("Critical", "4"), ("High", "Sev0"), ("Medium", "Sev1"), ("Low", "Sev2")], width="12ch"),
                        wb.fmt("Subject", wb.TXT, width="40ch"),
                        wb.fmt("From", wb.TXT, width="36ch"),
                        wb.fmt("Kind", wb.TXT, width="11ch"),
                        wb.fmt("N", wb.BARUNDER, width="11ch", palette="blue", lo=0),
                        wb.fmt("Blocked", wb.TXT, width="10ch"),
                        wb.fmt("Junk", wb.TXT, width="12ch"),
                        wb.fmt("Removed", wb.TXT, width="10ch"),
                        wb.fmt("Left", wb.HEAT, width="12ch", palette="redBright", lo=0),
                        wb.fmt("Opened", wb.HEAT, width="13ch", palette="orange", lo=0),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Wait", wb.TXT, width="16ch"),
                        wb.fmt("Override", wb.TXT),
                        wb.fmt("Key", wb.HIDDEN),
                    ],
                    labels={
                        "Status": "Priority",
                        "From": "Sender",
                        "Kind": "Threat",
                        "N": "Messages",
                        "Junk": "Junk folder",
                        "Left": "In mailbox",
                        "Opened": "Clicked, users",
                        "First": "First message",
                        "Wait": "Time to removal",
                        "Override": "Allowed by",
                    },
                    title="Campaigns. Select one for its recipients.",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No phishing or malware in the selected period.",
                    nodata_style=3,
                    export=[("Key", "Campaign", ""), ("Subject", "CampaignName", ""), ("From", "CampaignSender", "")],
                ),
                wb.group(
                    "campaign detail",
                    [
                        wb.chart(
                            "campaign outcome",
                            CORE
                            + """
Messages | where Key == "{Campaign}" | summarize Messages = count() by State
""",
                            "piechart",
                            title="Outcome",
                            size=3,
                            width=25,
                            series=[("In mailbox", "redBright"), ("Junk folder", "orange"), ("Removed", "blue"), ("Blocked", "green")],
                        ),
                        wb.table(
                            "campaign people",
                            CORE
                            + """
Messages
| where Key == "{Campaign}"
| join kind=leftouter (IdentityInfo | where TimeGenerated > T0 - 14d | summarize arg_max(TimeGenerated, Department, JobTitle) by To = tolower(AccountUPN)) on To
| join kind=leftouter (Clicks | summarize Click = arg_min(Time, Result) by NetworkMessageId, To | project NetworkMessageId, To, Click = Result) on NetworkMessageId, To
| order by case(State == "In mailbox", 0, State == "Junk folder", 1, State == "Removed", 2, 3) asc, Opened desc, TimeGenerated asc
| project State, To, Department, JobTitle, Time = TimeGenerated, RemovedAt, Wait = iff(State == "Removed", Took(RemovedAt - TimeGenerated), ""), RemovedBy, Click = coalesce(Click, ""), Url = strcat("https://security.microsoft.com/emailentity?id=", NetworkMessageId, "&recipient=", To)
""",
                            [
                                STATE(),
                                wb.fmt("To", wb.TXT, width="32ch"),
                                wb.fmt("Department", wb.TXT, width="14ch"),
                                wb.fmt("JobTitle", wb.TXT, width="18ch"),
                                wb.fmt("Time", wb.DATE, width="20ch"),
                                wb.fmt("RemovedAt", wb.DATE, width="20ch"),
                                wb.fmt("Wait", wb.TXT, width="15ch"),
                                wb.fmt("RemovedBy", wb.TXT, width="18ch"),
                                wb.icons("Click", [("", "Blank"), ("Blocked", "success")], default="4", width="27ch"),
                                wb.fmt("Url", wb.LINK, link="Url", label="Open"),
                            ],
                            labels={
                                "State": "Location",
                                "To": "Recipient",
                                "JobTitle": "Job title",
                                "Time": "Delivered",
                                "RemovedAt": "Removed",
                                "Wait": "Time to removal",
                                "RemovedBy": "Removed by",
                                "Click": "Click",
                                "Url": "Email page",
                            },
                            title="{CampaignName}: recipients",
                            size=0,
                            width=75,
                            excel=True,
                            rows=1000,
                            export=[("To", "Recipient", "")],
                        ),
                        wb.table(
                            "campaign indicators",
                            CORE
                            + """
let Ids = Messages | where Key == "{Campaign}" | project NetworkMessageId;
union
    (EmailUrlInfo | where TimeGenerated between (Since .. (Until + 1d)) and NetworkMessageId in (Ids) | summarize N = dcount(NetworkMessageId) by Value = Url | extend Kind = "URL"),
    (EmailAttachmentInfo | where TimeGenerated between (Since .. (Until + 1d)) and NetworkMessageId in (Ids) | summarize N = dcount(NetworkMessageId) by Value = strcat(FileName, "  ", SHA256) | extend Kind = "Attachment"),
    (Messages | where Key == "{Campaign}" | summarize N = count() by Value = Ip | extend Kind = "Sender IP address"),
    (Messages | where Key == "{Campaign}" and isnotempty(Methods) | summarize N = count() by Value = Methods | extend Kind = "Detection")
| where isnotempty(Value)
| order by Kind asc, N desc
| project Kind, Value, N
""",
                            [wb.fmt("Kind", wb.TXT, width="19ch"), wb.fmt("Value", wb.TXT, width="78ch"), wb.fmt("N", wb.TXT)],
                            labels={"Kind": "Type", "N": "Messages"},
                            title="Indicators and detections",
                            size=1,
                            width=50,
                            filter_=False,
                        ),
                        wb.card(
                            "campaign query",
                            """
print Text = strcat("EmailEvents\\n| where Timestamp > ago(30d)\\n| where SenderFromAddress =~ \\"{CampaignSender:escapejson}\\"\\n    and Subject == \\"{CampaignName:escapejson}\\"\\n| where DeliveryAction in (\\"Delivered\\", \\"Junked\\")\\n| project Timestamp, ReportId, NetworkMessageId,\\n    RecipientEmailAddress, LatestDeliveryLocation")
""",
                            style="editor",
                            title="Query for Advanced hunting. Run it there, select the rows, then Take actions.",
                            time=1,
                            width=50,
                        ),
                        wb.links(
                            b,
                            "campaign link",
                            [
                                wb.open_book(
                                    "EntityBook",
                                    "Open entity investigation: {Recipient}",
                                    [("Entity", "Recipient"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                                )
                            ],
                            visible=OPEN,
                        ),
                    ],
                    visible=chosen,
                    border=True,
                    margin="8px 0",
                ),
            ],
            visible=wb.when("Tab", "campaigns"),
        )
    )

    # ---- clicks
    b.add(
        wb.group(
            "clicks",
            [
                wb.table(
                    "clicks table",
                    CORE
                    + BAD
                    + """
BadClicks
| join kind=leftouter (Messages | summarize take_any(Subject, From) by NetworkMessageId) on NetworkMessageId
| order by case(Result == "Continued past the warning", 0, Result == "Allowed", 1, 2) asc, Time desc
| project Result, Time, To, Url, Workload, Subject, From, IPAddress
""",
                    [
                        wb.icons("Result", [("Blocked", "success")], default="4", width="28ch"),
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("To", wb.TXT, width="30ch"),
                        wb.fmt("Url", wb.TXT, width="44ch"),
                        wb.fmt("Workload", wb.TXT, width="11ch"),
                        wb.fmt("Subject", wb.TXT, width="40ch"),
                        wb.fmt("From", wb.TXT, width="32ch"),
                        wb.fmt("IPAddress", wb.TXT),
                    ],
                    labels={"To": "Account", "Workload": "Source", "From": "Sender", "IPAddress": "IP address"},
                    title="Clicks on links from campaigns, or on links that Safe Links blocked for someone. Select an account.",
                    size=0,
                    excel=True,
                    nodata="No clicks on malicious links.",
                    nodata_style=3,
                    export=[("To", "Recipient", "")],
                ),
                wb.links(
                    b,
                    "click link",
                    [
                        wb.open_book(
                            "EntityBook",
                            "Open entity investigation: {Recipient}",
                            [("Entity", "Recipient"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                        )
                    ],
                    visible=OPEN,
                ),
                wb.chart(
                    "clicks chart",
                    CORE
                    + """
Clicks | summarize Clicks = count() by bin(Time, {TimeRange:grain}), Result
""",
                    "barchart",
                    series=[("Allowed", "blue"), ("Blocked", "green"), ("Continued past the warning", "redBright")],
                    title="All clicks checked by Safe Links",
                    size=1,
                    unit=17,
                ),
            ],
            visible=wb.when("Tab", "clicks"),
        )
    )

    # ---- removal after delivery
    b.add(
        wb.group(
            "removal",
            [
                wb.table(
                    "removal table",
                    CORE
                    + """
Later
| join kind=inner (Inbound | project NetworkMessageId, To = tolower(RecipientEmailAddress), Time = TimeGenerated) on NetworkMessageId, To
| extend Minutes = (RemovedAt - Time) / 1m
| summarize N = count(), Failed = countif(not(Gone)), Half = percentile(Minutes, 50), Slow = percentile(Minutes, 90), Longest = max(Minutes), Errors = make_set_if(ActionResult, not(Gone), 3) by RemovedBy
| order by N desc
| project RemovedBy, N, Failed, Half = Took(Half * 1m), Slow = Took(Slow * 1m), Longest = Took(Longest * 1m), Errors = strcat_array(Errors, ", ")
""",
                    [
                        wb.fmt("RemovedBy", wb.TXT, width="24ch"),
                        wb.fmt("N", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                        wb.fmt("Failed", wb.HEAT, width="10ch", palette="redBright", lo=0),
                        wb.fmt("Half", wb.TXT, width="14ch"),
                        wb.fmt("Slow", wb.TXT, width="14ch"),
                        wb.fmt("Longest", wb.TXT, width="14ch"),
                        wb.fmt("Errors", wb.TXT),
                    ],
                    labels={"RemovedBy": "Removed by", "N": "Messages", "Half": "Median time", "Slow": "90% within", "Errors": "Failure reason"},
                    title="Removal after delivery",
                    size=1,
                    width=50,
                    filter_=False,
                    nodata="No messages were removed after delivery.",
                    nodata_style=3,
                ),
                wb.chart(
                    "removal chart",
                    CORE
                    + """
Later
| where Gone
| join kind=inner (Inbound | project NetworkMessageId, To = tolower(RecipientEmailAddress), Time = TimeGenerated) on NetworkMessageId, To
| extend Hours = (RemovedAt - Time) / 1h
| extend Bucket = case(Hours < 0.25, "1. Under 15 min", Hours < 1, "2. 15 to 60 min", Hours < 4, "3. 1 to 4 h", Hours < 24, "4. 4 to 24 h", "5. Over 24 h")
| summarize Messages = count() by Bucket
| order by Bucket asc
""",
                    "barchart",
                    title="Messages by time to removal",
                    size=1,
                    unit=17,
                    width=50,
                    x="Bucket",
                    y=["Messages"],
                ),
                wb.table(
                    "removal left",
                    CORE
                    + """
Messages
| where State == "In mailbox"
| order by TimeGenerated asc
| project Since = Took(T0 - TimeGenerated), Subject, From, To, Time = TimeGenerated, Kind, Reason = case(isnotempty(Override), Override, isnotempty(RemovedBy), strcat(RemovedBy, " failed: ", ActionResult), isempty(Methods), "Not detected, same campaign", "Detected, not removed"), Clicked, Url = strcat("https://security.microsoft.com/emailentity?id=", NetworkMessageId, "&recipient=", To)
""",
                    [
                        wb.fmt("Since", wb.TXT, width="14ch"),
                        wb.fmt("Subject", wb.TXT, width="40ch"),
                        wb.fmt("From", wb.TXT, width="34ch"),
                        wb.fmt("To", wb.TXT, width="30ch"),
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("Kind", wb.TXT, width="11ch"),
                        wb.fmt("Reason", wb.TXT, width="32ch"),
                        wb.fmt("Clicked", wb.HEAT, width="9ch", palette="orange", lo=0),
                        wb.fmt("Url", wb.LINK, link="Url", label="Open"),
                    ],
                    labels={
                        "Since": "In mailbox for",
                        "From": "Sender",
                        "To": "Recipient",
                        "Time": "Delivered",
                        "Kind": "Threat",
                        "Clicked": "Clicks",
                        "Url": "Email page",
                    },
                    title="Malicious email still in mailboxes",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="No malicious email left in mailboxes.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "removal"),
        )
    )

    # ---- what the organization's own settings let through
    b.add(
        wb.group(
            "allowed",
            [
                wb.table(
                    "allowed table",
                    CORE
                    + """
let Through = Inbound
    | where (OrgLevelAction =~ "Allow" or UserLevelAction =~ "Allow") and DeliveryAction !in~ ("Blocked", "Replaced")
    | extend Policy = case(OrgLevelAction =~ "Allow" and isnotempty(ExchangeTransportRule), "Transport rule", OrgLevelAction =~ "Allow", OrgLevelPolicy, "User setting"), Entry = case(isnotempty(ExchangeTransportRule), ExchangeTransportRule, OrgLevelAction =~ "Allow", SenderFromDomain, UserLevelPolicy);
Through
| summarize N = count(), Bad = countif(ThreatTypes has_any ("Phish", "Malware")), People = dcount(RecipientEmailAddress), Senders = make_set(SenderFromAddress, 4), Last = max(TimeGenerated) by Policy, Entry
| order by Bad desc, N desc
| project State = case(Bad > 0, "Lets threats in", "No threats"), Policy, Entry, N, Bad, People, Senders = strcat_array(Senders, ", "), Last, Next = iff(Bad > 0, "Remove the entry, or limit it to messages that pass DMARC", "Review")
""",
                    [
                        wb.icons("State", [("Lets threats in", "4")], default="info", width="18ch"),
                        wb.fmt("Policy", wb.TXT, width="28ch"),
                        wb.fmt("Entry", wb.TXT, width="34ch"),
                        wb.fmt("N", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                        wb.fmt("Bad", wb.HEAT, width="16ch", palette="redBright", lo=0),
                        wb.fmt("People", wb.TXT, width="12ch"),
                        wb.fmt("Senders", wb.TXT, width="44ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Next", wb.TXT),
                    ],
                    labels={
                        "State": "Status",
                        "Policy": "Setting",
                        "Entry": "Rule or sender",
                        "N": "Delivered",
                        "Bad": "Phishing, malware",
                        "People": "Recipients",
                        "Last": "Last message",
                        "Next": "Next step",
                    },
                    title="Allow entries, transport rules and user settings that delivered email",
                    size=0,
                    excel=True,
                    nodata="No email was delivered because of an allow setting.",
                    nodata_style=3,
                ),
                wb.table(
                    "allowed messages",
                    CORE
                    + """
Messages
| where isnotempty(Override)
| order by TimeGenerated desc
| project Time = TimeGenerated, Subject, From, To, Kind, Override, State, Methods
""",
                    [
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("Subject", wb.TXT, width="38ch"),
                        wb.fmt("From", wb.TXT, width="34ch"),
                        wb.fmt("To", wb.TXT, width="30ch"),
                        wb.fmt("Kind", wb.TXT, width="11ch"),
                        wb.fmt("Override", wb.TXT, width="30ch"),
                        STATE(),
                        wb.fmt("Methods", wb.TXT),
                    ],
                    labels={"From": "Sender", "To": "Recipient", "Kind": "Threat", "Override": "Allowed by", "State": "Location", "Methods": "Detection"},
                    title="Messages delivered with a detected threat",
                    size=0,
                    excel=True,
                    rows=1000,
                    nodata="None.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "allowed"),
        )
    )

    # ---- impersonation
    b.add(
        wb.group(
            "senders",
            [
                wb.table(
                    "senders alike",
                    CORE
                    + SENDERS
                    + """
Alike
| order by case(Reason == "Similar characters", 0, Reason startswith "Same", 1, 2) asc, Delivered desc
| project State = case(Delivered > 0 and Reason == "Similar characters", "Delivered", Delivered > 0, "Check", "Blocked"), Domain, Mine, Reason, N, Delivered, People, Senders = strcat_array(Senders, ", "), Subjects = strcat_array(Subjects, ", "), First
""",
                    [
                        wb.icons("State", [("Delivered", "4"), ("Blocked", "success")], default="info", width="13ch"),
                        wb.fmt("Domain", wb.TXT, width="26ch"),
                        wb.fmt("Mine", wb.TXT, width="20ch"),
                        wb.fmt("Reason", wb.TXT, width="36ch"),
                        wb.fmt("N", wb.TXT, width="11ch"),
                        wb.fmt("Delivered", wb.HEAT, width="11ch", palette="redBright", lo=0),
                        wb.fmt("People", wb.TXT, width="12ch"),
                        wb.fmt("Senders", wb.TXT, width="36ch"),
                        wb.fmt("Subjects", wb.TXT, width="40ch"),
                        wb.fmt("First", wb.DATE),
                    ],
                    labels={
                        "State": "Status",
                        "Domain": "Sender domain",
                        "Mine": "Your domain",
                        "N": "Messages",
                        "People": "Recipients",
                        "First": "First message",
                    },
                    title="Look-alike domains",
                    size=0,
                    excel=True,
                    nodata="No look-alike domains.",
                    nodata_style=3,
                ),
                wb.table(
                    "senders names",
                    CORE
                    + SENDERS
                    + """
Posing
| order by N desc
| project SenderDisplayName, JobTitle, Department, SenderFromAddress, N, People, FirstContact, Subjects = strcat_array(Subjects, ", "), First, Last
""",
                    [
                        wb.fmt("SenderDisplayName", wb.TXT, width="24ch"),
                        wb.fmt("JobTitle", wb.TXT, width="20ch"),
                        wb.fmt("Department", wb.TXT, width="14ch"),
                        wb.fmt("SenderFromAddress", wb.TXT, width="40ch"),
                        wb.fmt("N", wb.HEAT, width="11ch", palette="orange", lo=0),
                        wb.fmt("People", wb.TXT, width="12ch"),
                        wb.fmt("FirstContact", wb.TXT, width="14ch"),
                        wb.fmt("Subjects", wb.TXT, width="36ch"),
                        wb.fmt("First", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "SenderDisplayName": "Display name",
                        "JobTitle": "Job title",
                        "SenderFromAddress": "External sender",
                        "N": "Messages",
                        "People": "Recipients",
                        "FirstContact": "First contact",
                        "First": "First message",
                        "Last": "Last message",
                    },
                    title="External senders with the display name of a colleague",
                    size=0,
                    excel=True,
                    nodata="No external senders with the name of a colleague.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "senders"),
        )
    )

    # ---- who sends as us
    b.add(
        wb.group(
            "domains",
            [
                wb.table(
                    "domains table",
                    CORE
                    + SENDERS
                    + """
AsUs
| order by case(State == "Fails DMARC", 0, State == "Spoofing", 1, 2) asc, N desc
| project State, Domain, Envelope, Network, N, Dmarc = round(100.0 * Dmarc / N, 0), Spf = round(100.0 * Spf / N, 0), Dkim = round(100.0 * Dkim / N, 0), Delivered, Subjects = strcat_array(Subjects, ", "),
    Next = case(State == "Passes", "", State == "Spoofing", "Set the DMARC policy of your domain to reject", Envelope != Domain and Dkim < N, "If the sender is yours, sign with DKIM for your domain", "Add the sender to SPF or sign with DKIM")
""",
                    [
                        wb.icons("State", [("Passes", "success"), ("Fails DMARC", "2"), ("Spoofing", "4")], width="16ch"),
                        wb.fmt("Domain", wb.TXT, width="20ch"),
                        wb.fmt("Envelope", wb.TXT, width="32ch"),
                        wb.fmt("Network", wb.TXT, width="20ch"),
                        wb.fmt("N", wb.BARUNDER, width="11ch", palette="blue", lo=0),
                        wb.fmt("Dmarc", wb.HEAT, width="9ch", palette="redGreen", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Spf", wb.HEAT, width="9ch", palette="redGreen", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Dkim", wb.HEAT, width="9ch", palette="redGreen", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Delivered", wb.TXT, width="11ch"),
                        wb.fmt("Subjects", wb.TXT, width="42ch"),
                        wb.fmt("Next", wb.TXT),
                    ],
                    labels={
                        "State": "Status",
                        "Domain": "From domain",
                        "Envelope": "Envelope domain",
                        "Network": "Sending network",
                        "N": "Messages",
                        "Dmarc": "DMARC",
                        "Spf": "SPF",
                        "Dkim": "DKIM",
                        "Next": "Next step",
                    },
                    title="Senders that use your domains, with their pass rates",
                    size=0,
                    excel=True,
                    nodata="No inbound email uses your domains.",
                    nodata_style=4,
                ),
                wb.chart(
                    "domains chart",
                    CORE
                    + SENDERS
                    + """
Inbound
| where tolower(SenderFromDomain) in (Own)
| extend Result = iff(tostring(todynamic(AuthenticationDetails).DMARC) in~ ("pass", "bestguesspass"), "Pass", "Fail")
| summarize Messages = count() by bin(TimeGenerated, {TimeRange:grain}), Result
""",
                    "barchart",
                    series=[("Pass", "green"), ("Fail", "redBright")],
                    title="DMARC results for your domains",
                    size=1,
                    unit=17,
                ),
            ],
            visible=wb.when("Tab", "domains"),
        )
    )

    # ---- who is targeted, and with what
    b.add(
        wb.group(
            "targets",
            [
                wb.table(
                    "targets table",
                    CORE
                    + """
let Hits = Inbound | where ThreatTypes has_any ("Phish", "Malware") or NetworkMessageId in (Later | project NetworkMessageId) | extend To = tolower(RecipientEmailAddress);
let Days = materialize(Hits | make-series Trend = count() default=0 on TimeGenerated from bin(Since, 1d) to Until step 1d by To);
Hits
| summarize N = count(), Phish = countif(ThreatTypes has "Phish" or isempty(ThreatTypes)), Malware = countif(ThreatTypes has "Malware"), Reached = countif(DeliveryAction !in~ ("Blocked", "Replaced")), Senders = dcount(SenderFromDomain), Last = max(TimeGenerated) by To
| join kind=leftouter Days on To
| join kind=leftouter (IdentityInfo | where TimeGenerated > T0 - 14d | summarize arg_max(TimeGenerated, Department, JobTitle, AssignedRoles) by To = tolower(AccountUPN)) on To
| join kind=leftouter (Clicks | where Result != "Blocked" | summarize Clicks = count() by To) on To
| top 100 by N desc
| project To, Department, JobTitle, Roles = strcat_array(AssignedRoles, ", "), N, Trend, Reached, Senders, Malware, Clicks = coalesce(Clicks, 0), Last
""",
                    [
                        wb.fmt("To", wb.TXT, width="32ch"),
                        wb.fmt("Department", wb.TXT, width="14ch"),
                        wb.fmt("JobTitle", wb.TXT, width="18ch"),
                        wb.icons("Roles", [("", "Blank")], default="Important", width="26ch"),
                        wb.fmt("N", wb.BARUNDER, width="11ch", palette="orange", lo=0),
                        wb.fmt("Trend", wb.SPARKAREA, width="16ch", palette="orange", lo=0),
                        wb.fmt("Reached", wb.HEAT, width="11ch", palette="redBright", lo=0),
                        wb.fmt("Senders", wb.TXT, width="15ch"),
                        wb.fmt("Malware", wb.TXT, width="10ch"),
                        wb.fmt("Clicks", wb.HEAT, width="9ch", palette="orange", lo=0),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "To": "Account",
                        "JobTitle": "Job title",
                        "Roles": "Entra roles",
                        "N": "Messages",
                        "Reached": "Delivered",
                        "Senders": "Sender domains",
                        "Last": "Last message",
                    },
                    title="Accounts with the most phishing and malware. Select one.",
                    size=0,
                    excel=True,
                    nodata="No targeted accounts.",
                    nodata_style=3,
                    export=[("To", "Recipient", "")],
                ),
                wb.links(
                    b,
                    "target link",
                    [
                        wb.open_book(
                            "EntityBook",
                            "Open entity investigation: {Recipient}",
                            [("Entity", "Recipient"), ("Workspace", "Workspace"), ("Data", "Data"), ("TimeRange", "TimeRange")],
                        )
                    ],
                    visible=OPEN,
                ),
                wb.table(
                    "targets methods",
                    CORE
                    + """
Inbound
| where isnotempty(DetectionMethods)
| extend Found = todynamic(DetectionMethods)
| mv-expand Threat = bag_keys(Found) to typeof(string)
| mv-expand Method = Found[Threat] to typeof(string)
| summarize N = count(), Reached = countif(DeliveryAction !in~ ("Blocked", "Replaced")) by Threat, Method
| order by N desc
""",
                    [
                        wb.fmt("Threat", wb.TXT, width="12ch"),
                        wb.fmt("Method", wb.TXT, width="36ch"),
                        wb.fmt("N", wb.BARUNDER, width="14ch", palette="blue", lo=0),
                        wb.fmt("Reached", wb.TXT),
                    ],
                    labels={"Method": "Detection technology", "N": "Messages", "Reached": "Delivered"},
                    title="Detection technologies",
                    size=1,
                    width=50,
                    filter_=False,
                    nodata="No detections.",
                ),
                wb.chart(
                    "targets chart",
                    CORE
                    + """
Inbound
| where isnotempty(ThreatTypes)
| summarize Messages = count() by bin(TimeGenerated, {TimeRange:grain}), Threat = case(ThreatTypes has "Malware", "Malware", ThreatTypes has "Phish", "Phishing", "Spam")
""",
                    "barchart",
                    series=[("Malware", "redBright"), ("Phishing", "orange"), ("Spam", "gray")],
                    title="Detected threats",
                    size=1,
                    unit=17,
                    width=50,
                ),
            ],
            visible=wb.when("Tab", "targets"),
        )
    )
    return b
