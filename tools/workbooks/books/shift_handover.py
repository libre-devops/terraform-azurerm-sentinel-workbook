import data as w
import wb
from common import PRE, SHIFT, H, fields, header, live, sample, summary

TABLES = ["SecurityIncident", "SecurityAlert", "SentinelHealth", "SentinelAudit", "Usage"]

ABOUT = """
### Definitions
- **Queue order**: severity, share of the response target used, and the detection's true positive rate over 90 days.
- **Response target**: minutes allowed between creation and the first update, by severity. Set under **Response targets**.
- **Baseline**: incidents created in the same hours of the day over the previous four weeks.
- **Stopped data source**: a table that received data in at least 90% of the hours of the last week and none for three hours or more.

Select an incident for its entities, related incidents and comments.
"""

READS = [
    ("SecurityIncident", "Incident queue and handover", "Connect Microsoft Sentinel to the workspace"),
    ("SecurityAlert", "Entities", "Enable analytics rules or the Microsoft Defender XDR connector"),
    ("SentinelHealth", "Failed rules, connectors and playbooks", "Sentinel settings, Auditing and health monitoring"),
    ("SentinelAudit", "Analytics rule changes", "Sentinel settings, Auditing and health monitoring"),
    ("Usage", "Stopped data sources", "Recorded by default. New workspaces take a few hours"),
]

RANGE = """
let Start = datetime({TimeRange:startISO});
let End = datetime({TimeRange:endISO});
"""

TARGETS = """
let TargetOf = (s:string) { 1m * case(
    s == "High", toint(extract(@"High\\s*=\\s*(\\d+)", 1, "{Targets}")),
    s == "Medium", toint(extract(@"Medium\\s*=\\s*(\\d+)", 1, "{Targets}")),
    s == "Low", toint(extract(@"Low\\s*=\\s*(\\d+)", 1, "{Targets}")),
    toint(extract(@"Informational\\s*=\\s*(\\d+)", 1, "{Targets}"))) };
"""

INCIDENTS = """
let Incidents = materialize(SecurityIncident
    | where TimeGenerated > ago(90d)
    | summarize arg_max(LastModifiedTime, *) by IncidentName
    | extend Owned = OwnerOf(Owner), Target = TargetOf(Severity)
    | extend Waited = iff(Status == "New", End - CreatedTime, coalesce(FirstModifiedTime, LastModifiedTime) - CreatedTime));
"""

# Open incidents in the order to work them.
QUEUE = """
let Record = Incidents
    | where Status == "Closed" and Classification != ""
    | summarize Judged = count(), Real = countif(Classification == "TruePositive") by Title;
let Queue = Incidents
    | where Status != "Closed"
    | join kind=leftouter Record on Title
    | extend Used = iff(Status == "New", Waited / Target, 0.0)
    | extend Chance = (coalesce(Real, 0) + 1.0) / (coalesce(Judged, 0) + 4.0)
    | extend Score = case(Severity == "High", 100, Severity == "Medium", 45, Severity == "Low", 15, 5) * (0.6 + 1.6 * Chance) * (1.0 + iff(Status == "New", min_of(Used, 3.0), 0.0)) + iff(isempty(Owned), 10, 0)
    | sort by Score desc
    | extend Place = row_number();
"""

BROKEN = """
let Broken = SentinelHealth
    | where TimeGenerated > End - 7d
    | summarize arg_max(TimeGenerated, Status, Reason, Description, SentinelResourceKind, OperationName), LastGood = maxif(TimeGenerated, Status == "Success"), FailedRuns = countif(Status == "Failure" and TimeGenerated > Start) by SentinelResourceType, SentinelResourceName
    | where Status == "Failure";
"""

QUIET = """
let Quiet = Usage
    | where TimeGenerated > End - 7d
    | summarize Hours = dcount(bin(TimeGenerated, 1h)), Newest = max(TimeGenerated), Mb = sum(Quantity) by DataType
    | where Newest < End - 3h
    | where Hours > 0.9 * ((Newest - (End - 7d)) / 1h) and Newest > End - 6d;
"""

SUMMARY = (
    PRE
    + RANGE
    + TARGETS
    + INCIDENTS
    + QUEUE
    + BROKEN
    + QUIET
    + w.RULE_CHANGES
    + """
let Length = End - Start;
let Came = Incidents | where CreatedTime between (Start .. End);
let Usual = toscalar(Incidents
    | where CreatedTime between (End - 28d .. Start)
    | where Length > 1d or (End - CreatedTime) % 1d < Length
    | summarize N = count()
    | project tolong(round(iff(Length > 1d, N * (Length / (28d - Length)), N / 27.0))));
let Watching = toscalar(SentinelHealth | where TimeGenerated > End - 7d | count) > 0;
let Checks = union
    (Came | summarize N = count(), Highs = countif(Severity == "High")
        | project O = 1, State = iff(Usual > 0 and N > Usual * 1.3, "Warning", "Info"), Check = "New incidents", Result = strcat(N, " created, ", Highs, " high severity"), Details = iff(Usual == 0, strcat("Since ", Day(Start), " ", Clock(Start)), strcat("Since ", Day(Start), " ", Clock(Start), ". Baseline: ", Usual))),
    (Incidents | where ClosedTime between (Start .. End) and Status == "Closed" | summarize N = count(), Real = countif(Classification == "TruePositive")
        | project O = 2, State = "Info", Check = "Closed incidents", Result = strcat(N, " closed, ", Real, " true positive"), Details = ""),
    (Incidents | where Status != "Closed" | summarize N = count(), Unowned = countif(isempty(Owned)), Late = countif(Status == "New" and Waited > Target)
        | project O = 3, State = case(Late > 0, "Critical", Unowned > 0, "Warning", "Healthy"), Check = "Open incidents", Result = strcat(N, " open, ", Unowned, " unassigned"), Details = strcat(Late, " past the response target")),
    (Queue | where Place == 1
        | project O = 4, State = iff(Status == "New" and Waited > Target, "Critical", "Info"), Check = "First in queue", Result = strcat("#", IncidentNumber, " ", Title), Details = strcat(Severity, ", ", iff(isempty(Owned), "unassigned", Owned), ", ", case(
            Status == "New" and Waited > Target, strcat(Took(Waited - Target), " past the ", Took(Target), " target"),
            Status == "New", strcat(Took(Target - Waited), " to target"),
            strcat("acknowledged ", Day(FirstModifiedTime), " ", Clock(FirstModifiedTime))))),
    (Broken | summarize N = count(), Names = make_list(SentinelResourceName, 6)
        | project O = 5, State = case(N > 0, "Critical", Watching, "Healthy", "Warning"), Check = "Rules, connectors, playbooks", Result = case(N > 0, strcat(N, " failing"), Watching, "No failures", "Not monitored"), Details = iff(N > 0, strcat_array(Names, ", "), iff(Watching, "", "Turn on auditing and health monitoring in Sentinel settings"))),
    (Quiet | order by Mb desc | summarize N = count(), Names = make_list(strcat(DataType, " since ", Day(Newest + 1h), " ", Clock(Newest + 1h)), 5)
        | project O = 6, State = iff(N > 0, "Critical", "Healthy"), Check = "Data sources", Result = iff(N > 0, strcat(N, " stopped"), "All sending"), Details = strcat_array(Names, ", ")),
    (RuleChanges | where TimeGenerated between (Start .. End) | order by TimeGenerated desc | summarize N = count(), Off = countif(Change in ("Turned off", "Deleted")), Names = make_list(strcat(Rule, " (", tolower(Change), ", ", Who, ")"), 5)
        | project O = 7, State = iff(Off > 0, "Warning", "Info"), Check = "Analytics rule changes", Result = iff(N == 0, "None", strcat(N, " changes, ", Off, " turned off or deleted")), Details = strcat_array(Names, ", "));
"""
)


def build():
    b = wb.Book("Shift handover")
    header(
        b,
        "Shift handover",
        "Incident queue, service health and rule changes since the previous shift.",
        (12 * H, SHIFT),
        ABOUT,
        READS,
        live(TABLES),
        sample(w.INCIDENTS, w.USAGE, w.HEALTH, w.AUDIT),
        time_label="Since",
        extra=[
            wb.p_text(
                b,
                "Targets",
                "Response targets (minutes)",
                "High=60, Medium=240, Low=1440, Informational=2880",
                required=True,
                desc="Minutes allowed between creation and the first update, by severity.",
                rules=[
                    {
                        "regExp": r"High\s*=\s*\d+.*Medium\s*=\s*\d+.*Low\s*=\s*\d+.*Informational\s*=\s*\d+",
                        "match": True,
                        "message": "Format: High=60, Medium=240, Low=1440, Informational=2880",
                    }
                ],
            )
        ],
        after=[wb.p_book(b, "EntityBook", "Entity investigation")],
    )

    b.add(summary("brief", SUMMARY + "Checks", width=66, margin="0 8px 8px 0"))

    b.add(
        wb.tiles(
            "counts",
            PRE
            + RANGE
            + TARGETS
            + INCIDENTS
            + BROKEN
            + QUIET
            + w.RULE_CHANGES
            + """
union
    (Incidents | where Status != "Closed" and isempty(Owned) | summarize Value = count() | extend Order = 1, Title = "Unassigned", Note = "open incidents"),
    (Incidents | where Status == "New" and Waited > Target | summarize Value = count() | extend Order = 2, Title = "Past target", Note = "new incidents"),
    (Incidents | where Status != "Closed" and Severity == "High" | summarize Value = count() | extend Order = 3, Title = "High severity", Note = "open incidents"),
    (Broken | summarize Value = count() | extend Order = 4, Title = "Failing", Note = "rules, connectors, playbooks"),
    (Quiet | summarize Value = count() | extend Order = 5, Title = "Stopped", Note = "data sources"),
    (RuleChanges | where TimeGenerated between (Start .. End) | summarize Value = count() | extend Order = 6, Title = "Rule changes", Note = "in this period")
| project Order, Title, Value, Note
""",
            time=90,
            width=34,
            value_fmt=wb.fmt("Value", wb.BIG, palette="greenRed", lo=0, hi=2, unit=17, decimals=0),
            border=True,
            size=3,
        )
    )

    b.add(
        wb.table(
            "queue",
            PRE
            + RANGE
            + TARGETS
            + INCIDENTS
            + QUEUE
            + w.ENTITIES
            + """
let Things = SecurityAlert
    | where TimeGenerated > ago(90d)
    | join kind=inner (Queue | mv-expand Alert = AlertIds to typeof(string) | distinct IncidentName, Alert) on $left.SystemAlertId == $right.Alert
    | project IncidentName, SystemAlertId, Entities
    | as Mine
    | invoke EntityRows()
    | join kind=inner Mine on SystemAlertId
    | summarize Items = make_set(Entity, 12), Main = take_any(iff(Kind in ("account", "host"), Entity, "")) by IncidentName;
Queue
| join kind=leftouter Things on IncidentName
| extend Incident = strcat("#", IncidentNumber, "  ", Title)
| extend Clock_ = case(
    Status == "New" and Waited > Target, strcat(Took(Waited - Target), " overdue"),
    Status == "New", strcat(Took(Target - Waited), " left"),
    strcat("Acknowledged in ", Took(Waited)))
| extend State = case(Status == "New" and Waited > Target, "Overdue", Status == "New" and Used > 0.6, "Due soon", Status == "New", "New", "In progress")
| extend Used = iff(Status == "New", round(100 * min_of(Used, 1.0)), 0.0)
| extend Owner = iff(isempty(Owned), "Unassigned", Owned)
| extend ["True positive rate"] = iff(isnull(Judged) or Judged < 3, "Fewer than 3 closed", strcat(toint(100.0 * Real / Judged), "% of ", Judged))
| extend EntityList = strcat_array(Items, ", ")
| extend Age = Took(End - CreatedTime)
| extend IncidentPath = extract(@"(?i)(/subscriptions/.+/incidents/[0-9a-f-]+)", 1, IncidentUrl)
| project Place, Incident, Severity, State, Clock = Clock_, Used, Owner, Entities = EntityList, ["True positive rate"], Age, IncidentName, IncidentUrl = coalesce(tostring(AdditionalData.providerIncidentUrl), IncidentUrl), IncidentPath, Main
| order by Place asc
""",
            [
                wb.fmt("Place", wb.TXT, width="7ch"),
                wb.fmt("Incident", wb.TXT, width="44ch"),
                wb.severity(),
                wb.icons("State", [("Overdue", "4"), ("Due soon", "2"), ("New", "Clock"), ("In progress", "success")], width="15ch"),
                wb.fmt("Clock", wb.TXT, width="24ch"),
                wb.fmt("Used", wb.BAR, width="16ch", palette="greenRed", lo=0, hi=100, unit=1, decimals=0),
                wb.fmt("Owner", wb.TXT, width="16ch"),
                wb.fmt("Entities", wb.TXT, width="40ch"),
                wb.fmt("True positive rate", wb.TXT, width="20ch"),
                wb.fmt("Age", wb.TXT, width="13ch"),
                wb.fmt("IncidentName", wb.HIDDEN),
                wb.fmt("IncidentUrl", wb.HIDDEN),
                wb.fmt("IncidentPath", wb.HIDDEN),
                wb.fmt("Main", wb.HIDDEN),
            ],
            labels={"Place": "#", "State": "Status", "Clock": "Response", "Used": "Target used"},
            title="Incident queue",
            size=0,
            time=90,
            excel=True,
            nodata="No open incidents.",
            nodata_style=3,
            export=[
                ("IncidentName", "Picked", ""),
                ("Incident", "PickedTitle", ""),
                ("IncidentUrl", "PickedUrl", ""),
                ("IncidentPath", "PickedPath", ""),
                ("Main", "PickedEntity", ""),
            ],
        )
    )

    picked = wb.when("Picked", "", "isNotEqualTo")
    b.add(
        wb.group(
            "incident",
            [
                fields(
                    "incident facts",
                    PRE
                    + RANGE
                    + TARGETS
                    + INCIDENTS
                    + w.ENTITIES
                    + """
let Mine = Incidents | where IncidentName == "{Picked}";
let Alerts = SecurityAlert
    | where TimeGenerated > ago(90d)
    | where SystemAlertId in ((Mine | mv-expand Alert = AlertIds to typeof(string) | project Alert))
    | summarize arg_max(TimeGenerated, *) by SystemAlertId;
let Things = Alerts
    | project SystemAlertId, Entities
    | invoke EntityRows()
    | summarize Value = strcat_array(make_set(Entity, 8), ", ") by Kind
    | project O = 5, Field = case(Kind == "account", "Accounts", Kind == "host", "Devices", Kind == "ip", "IP addresses", Kind == "file", "Files", Kind == "url", "URLs", Kind == "mailbox", "Mailboxes", Kind), Value;
let Notes = Mine
    | mv-expand Note = Comments
    | extend Text = tostring(Note.message), By = tostring(Note.author.name), When = todatetime(Note.createdTimeUtc)
    | where isnotempty(Text)
    | top 3 by When desc
    | project O = 9, Field = "Comment", Value = strcat(By, ", ", Day(When), " ", Clock(When), ": ", replace_regex(substring(Text, 0, 400), @"<[^>]+>", " "));
union
    (Mine | project O = 1, Field = "Status", Value = strcat(Status, ", ", iff(isempty(Owned), "unassigned", Owned))),
    (Mine | project O = 2, Field = "Severity", Value = Severity),
    (Mine | project O = 3, Field = "Created", Value = strcat(Day(CreatedTime), " ", Clock(CreatedTime))),
    (Mine | project O = 4, Field = "Tactics", Value = replace_regex(strcat_array(todynamic(AdditionalData.tactics), ", "), @"([a-z])([A-Z])", @"\\1 \\2")),
    (Alerts | summarize Value = strcat_array(make_set(ProductName, 4), ", ") | project O = 4, Field = "Product", Value),
    Things, Notes
""",
                    "Incident details",
                    width=40,
                    margin="0 8px 0 0",
                ),
                wb.table(
                    "incident neighbours",
                    PRE
                    + RANGE
                    + TARGETS
                    + INCIDENTS
                    + w.ENTITIES
                    + """
let Links = materialize(SecurityAlert
    | where TimeGenerated > ago(30d)
    | project SystemAlertId, Entities
    | invoke EntityRows()
    | join kind=inner (Incidents | where CreatedTime > ago(30d) or IncidentName == "{Picked}" | mv-expand Alert = AlertIds to typeof(string) | project IncidentName, Alert) on $left.SystemAlertId == $right.Alert
    | distinct IncidentName, Kind, Entity);
let Mine = Links | where IncidentName == "{Picked}" | project Entity;
Links
| where IncidentName != "{Picked}" and Entity in (Mine)
| summarize Shared = strcat_array(make_set(Entity, 5), ", "), Ties = dcount(Entity) by IncidentName
| join kind=inner Incidents on IncidentName
| extend Verdict = case(Status != "Closed", "Open", Classification == "TruePositive", "True positive", Classification == "BenignPositive", "Benign positive", Classification == "FalsePositive", "False positive", "Undetermined")
| project Created = CreatedTime, Incident = strcat("#", IncidentNumber, "  ", Title), Severity, Verdict, Shared, Owner = Owned, ["Closing comment"] = ClassificationComment, Ties
| order by Ties desc, Created desc
| take 50
""",
                    [
                        wb.fmt("Created", wb.DATE, width="20ch"),
                        wb.fmt("Incident", wb.TXT, width="42ch"),
                        wb.severity(),
                        wb.icons(
                            "Verdict",
                            [("True positive", "4"), ("Open", "pending"), ("Benign positive", "success"), ("False positive", "disabled")],
                            default="unknown",
                            width="18ch",
                        ),
                        wb.fmt("Shared", wb.TXT, width="30ch"),
                        wb.fmt("Owner", wb.TXT, width="15ch"),
                        wb.fmt("Closing comment", wb.TXT),
                        wb.fmt("Ties", wb.HIDDEN),
                    ],
                    labels={"Verdict": "Classification", "Shared": "Shared entities"},
                    title="Related incidents, 30 days",
                    size=0,
                    time=90,
                    width=60,
                    filter_=False,
                    nodata="No related incidents in the last 30 days.",
                    nodata_style=4,
                ),
                wb.links(
                    b,
                    "incident links",
                    [{"cellValue": "{PickedUrl}", "linkTarget": "Url", "linkLabel": "Open incident", "style": "primary"}],
                    visible=[wb.when("PickedUrl", "", "isNotEqualTo")],
                ),
                wb.links(
                    b,
                    "incident to entity",
                    [
                        wb.open_book(
                            "EntityBook",
                            "Open entity investigation: {PickedEntity}",
                            [("Entity", "PickedEntity"), ("Workspace", "Workspace"), ("Data", "Data")],
                            style="secondary",
                        )
                    ],
                    visible=[wb.when("EntityBook", "", "isNotEqualTo"), wb.when("PickedEntity", "", "isNotEqualTo")],
                ),
                wb.group(
                    "incident note",
                    [
                        wb.params(
                            "note",
                            [
                                wb.p_text(b, "Note", "Incident comment", desc="Added to the incident under your account."),
                                wb.p_query(
                                    b,
                                    "NoteId",
                                    None,
                                    """
let Print = hash_md5(strcat("{Picked}", "{Note:escapejson}"));
print strcat(substring(Print, 0, 8), "-", substring(Print, 8, 4), "-", substring(Print, 12, 4), "-", substring(Print, 16, 4), "-", substring(Print, 20, 12))
""",
                                    type_=1,
                                    hidden=True,
                                    required=False,
                                ),
                            ],
                            style="formHorizontal",
                        ),
                        wb.links(
                            b,
                            "note button",
                            [
                                wb.arm_action(
                                    "Add comment",
                                    "{PickedPath}/comments/{NoteId}",
                                    "PUT",
                                    '{"properties": {"message": "{Note:escapejson}"}}',
                                    "Add a comment to {PickedTitle}",
                                    "Adds this comment to the incident under your account:\n\n> {Note}",
                                    "Add comment",
                                    "2025-09-01",
                                    action="Add incident comment",
                                )
                            ],
                            visible=[wb.when("Note", "", "isNotEqualTo")],
                        ),
                    ],
                    visible=[wb.when("PickedPath", "", "isNotEqualTo")],
                ),
            ],
            title="{PickedTitle}",
            visible=picked,
            border=True,
            margin="8px 0",
        )
    )

    b.add(
        wb.tabs(
            b,
            "tabs",
            "Tab",
            [
                ("handover", "Incidents by owner"),
                ("broken", "Failures"),
                ("quiet", "Stopped data sources"),
                ("changed", "Rule changes"),
                ("paste", "Handover text"),
            ],
        )
    )

    b.add(
        wb.group(
            "handover",
            [
                wb.table(
                    "handover table",
                    PRE
                    + RANGE
                    + TARGETS
                    + INCIDENTS
                    + """
Incidents
| extend Person = iff(isempty(Owned), "Unassigned", Owned)
| extend Shift = LastModifiedTime between (Start .. End)
| summarize Open = countif(Status != "Closed"), High = countif(Status != "Closed" and Severity == "High"), Opened = countif(Shift and Status == "Active"), Closed = countif(Status == "Closed" and ClosedTime between (Start .. End)), Real = countif(ClosedTime between (Start .. End) and Classification == "TruePositive"), Oldest = minif(CreatedTime, Status != "Closed"),
    Left = make_list_if(strcat("#", IncidentNumber, " ", Title), Status != "Closed", 4),
    Said = take_anyif(tostring(Comments[-1].message), Status != "Closed" and array_length(Comments) > 0) by Person
| where Open + Closed + Opened > 0
| extend ["Oldest open"] = iff(Open > 0, Took(End - Oldest), "")
| project Person, Open, High, Closed, Real, ["Oldest open"], ["Open incidents"] = strcat_array(Left, ", "), ["Last comment"] = Said
| order by Person == "Unassigned" desc, Open desc, Closed desc
""",
                    [
                        wb.fmt("Person", wb.TXT, width="20ch"),
                        wb.fmt("Open", wb.BARUNDER, width="10ch", palette="orange", lo=0),
                        wb.fmt("High", wb.HEAT, width="10ch", palette="redBright", lo=0, hi=3),
                        wb.fmt("Closed", wb.BARUNDER, width="12ch", palette="green", lo=0),
                        wb.fmt("Real", wb.TXT, width="12ch"),
                        wb.fmt("Oldest open", wb.TXT, width="15ch"),
                        wb.fmt("Open incidents", wb.TXT, width="60ch"),
                        wb.fmt("Last comment", wb.TXT),
                    ],
                    labels={"Person": "Owner", "High": "High severity", "Real": "True positives"},
                    title="Incidents by owner",
                    size=1,
                    time=90,
                    filter_=False,
                    nodata="No incident activity in the selected period.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "handover"),
        )
    )

    b.add(
        wb.group(
            "broken",
            [
                wb.table(
                    "broken table",
                    PRE
                    + RANGE
                    + BROKEN
                    + """
Broken
| extend Type = case(SentinelResourceType =~ "Analytics rule", "Rule", SentinelResourceType =~ "Data connector", "Connector", SentinelResourceType =~ "Automation rule", "Automation", SentinelResourceType)
| extend Since = iff(isnull(LastGood), "> 7 d", Took(End - LastGood))
| extend Fix = case(
    Type == "Connector", "Check the connector credentials and permissions.",
    Type == "Playbook", "Check the run history and renew the failing connection.",
    Description has_any ("column", "resolve", "syntax", "semantic"), "The query references a missing column or table. Run it in Logs.",
    Description has_any ("timed out", "timeout", "cancelled", "canceled", "exceeded"), "The query timed out. Filter earlier or reduce the look-back.",
    "Run the query in Logs and check the error.")
| project Type, Name = SentinelResourceName, ["Failing for"] = Since, FailedRuns, ["Last success"] = LastGood, Reason = coalesce(Description, Reason), Fix
| order by Type asc, FailedRuns desc
""",
                    [
                        wb.icons("Type", [("Rule", "failed"), ("Connector", "failed"), ("Playbook", "failed"), ("Automation", "failed")], width="15ch"),
                        wb.fmt("Name", wb.TXT, width="36ch"),
                        wb.fmt("Failing for", wb.TXT, width="14ch"),
                        wb.fmt("FailedRuns", wb.BARUNDER, width="14ch", palette="redBright", lo=0),
                        wb.fmt("Last success", wb.DATE, width="20ch"),
                        wb.fmt("Reason", wb.TXT, width="44ch"),
                        wb.fmt("Fix", wb.TXT),
                    ],
                    labels={"FailedRuns": "Failed runs"},
                    title="Failing rules, connectors and playbooks",
                    size=1,
                    time=90,
                    filter_=False,
                    nodata="No failures recorded. Requires auditing and health monitoring in Sentinel settings.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "broken"),
        )
    )

    b.add(
        wb.group(
            "quiet",
            [
                wb.table(
                    "quiet table",
                    PRE
                    + RANGE
                    + QUIET
                    + """
let Trend = Usage
    | where TimeGenerated > End - 7d
    | make-series Megabytes = sum(Quantity) default = 0 on TimeGenerated from bin(End - 7d, 1h) to bin(End, 1h) step 3h by DataType;
Quiet
| join kind=inner Trend on DataType
| project Table = DataType, ["No data for"] = Took(End - Newest - 1h), ["Last record"] = Newest + 1h, ["Average volume"] = strcat(format_bytes(Mb / Hours * 1048576.0, 1), "/h"), Megabytes, Order = End - Newest
| order by Order desc
| project-away Order
""",
                    [
                        wb.fmt("Table", wb.TXT, width="36ch"),
                        wb.fmt("No data for", wb.TXT, width="15ch"),
                        wb.fmt("Last record", wb.DATE, width="20ch"),
                        wb.fmt("Average volume", wb.TXT, width="18ch"),
                        wb.fmt("Megabytes", wb.SPARKAREA, palette="blue", lo=0),
                    ],
                    labels={"Megabytes": "Last 7 days"},
                    title="Stopped data sources",
                    size=1,
                    time=90,
                    filter_=False,
                    nodata="All regular data sources are sending.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "quiet"),
        )
    )

    b.add(
        wb.group(
            "changed",
            [
                wb.table(
                    "changed table",
                    PRE
                    + RANGE
                    + w.RULE_CHANGES
                    + """
RuleChanges
| where TimeGenerated between (Start .. End)
| mv-apply Key = set_union(bag_keys(Before), bag_keys(After)) to typeof(string) on (
    where Key in ("enabled", "severity", "query", "queryFrequency", "queryPeriod", "triggerThreshold", "triggerOperator", "suppressionEnabled", "suppressionDuration") and tostring(Before[Key]) != tostring(After[Key])
    | summarize Parts = make_list(case(Key == "query", "query", strcat(Key, ": ", coalesce(tostring(Before[Key]), "none"), " to ", coalesce(tostring(After[Key]), "none")))))
| project Time = TimeGenerated, Who, Change, Rule, Details = iff(Change in ("Created", "Deleted"), "", strcat_array(Parts, ", ")), From = Ip
| order by Time desc
""",
                    [
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("Who", wb.TXT, width="28ch"),
                        wb.icons(
                            "Change",
                            [("Turned off", "disabled"), ("Deleted", "cancelled"), ("Created", "success"), ("Turned on", "success"), ("Edited", "info")],
                            width="14ch",
                        ),
                        wb.fmt("Rule", wb.TXT, width="40ch"),
                        wb.fmt("Details", wb.TXT, width="50ch"),
                        wb.fmt("From", wb.TXT),
                    ],
                    labels={"Who": "Changed by", "From": "IP address"},
                    title="Analytics rule changes",
                    size=1,
                    time=90,
                    filter_=False,
                    nodata="No analytics rule changes in the selected period.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "changed"),
        )
    )

    b.add(
        wb.group(
            "paste",
            [
                wb.card(
                    "paste text",
                    SUMMARY
                    + """
let Rows = union
    (Checks | project Block = 1, O, Line = strcat(Check, ": ", Result, iff(isempty(Details), "", strcat(". ", Details)))),
    (Queue | where Place <= 10 | project Block = 2, O = tolong(Place), Line = strcat(Place, ". #", IncidentNumber, " ", Title, ", ", Severity, ", ", iff(isempty(Owned), "unassigned", Owned), ", open ", Took(End - CreatedTime)));
Rows
| sort by Block asc, O asc
| extend Line = iff(Block == 2 and prev(Block) == 1, strcat("\\nOpen incidents\\n", Line), Line)
| summarize Text = strcat(strcat("Shift handover, ", Day(End), " ", Clock(End), "\\n\\n"), strcat_array(make_list(Line), "\\n"))
""",
                    style="editor",
                    title="Handover text",
                    time=90,
                    size=0,
                ),
            ],
            visible=wb.when("Tab", "paste"),
        )
    )
    return b
