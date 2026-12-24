import data as w
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **True positive rate**: true positives divided by incidents closed as true, benign or false positive.
- **Handling time**: from the first update to closing, capped at eight hours per incident.
- **Unproductive time**: handling time of incidents closed as benign positive, false positive or undetermined.
- **Exclusion candidate**: an entity in at least 15% of a rule's incidents and eight or more closed incidents, none of them a true positive. Select one for the query change, watchlist and automation rule.
- **Rule overlap**: share of a rule's incidents created within one hour of an incident from another rule on the same account or device. The rule with fewer incidents is listed first.

Results depend on incident classification. Incidents closed without one count as undetermined.
"""

READS = [
    ("SecurityIncident", "Classification and handling time", "Connect Microsoft Sentinel to the workspace"),
    ("SecurityAlert", "Rule names and entities", "Enable analytics rules or the Microsoft Defender XDR connector"),
    ("SentinelHealth", "Rule, automation rule and playbook runs", "Sentinel settings, Auditing and health monitoring"),
]

CORE = (
    PRE
    + """
let Start = datetime({TimeRange:startISO});
let End = datetime({TimeRange:endISO});
let Alerts = materialize(SecurityAlert | where TimeGenerated > Start - 1d | summarize arg_max(TimeGenerated, AlertName, DisplayName, ProductName, Entities) by SystemAlertId);
let Cases = materialize(SecurityIncident
    | where TimeGenerated > Start
    | summarize arg_max(LastModifiedTime, *) by IncidentName
    | where CreatedTime between (Start .. End)
    | extend Verdict = case(Status != "Closed", "Open", Classification == "TruePositive", "True positive", Classification == "BenignPositive", "Benign positive", Classification == "FalsePositive", "False positive", "Undetermined")
    | extend Minutes = iff(Status == "Closed" and isnotnull(FirstModifiedTime), min_of(datetime_diff("second", ClosedTime, FirstModifiedTime) / 60.0, 480.0), real(null))
    | mv-expand Alert = iff(array_length(AlertIds) > 0, AlertIds, dynamic([""])) to typeof(string)
    | join kind=leftouter (Alerts | project SystemAlertId, AlertName, ProductName) on $left.Alert == $right.SystemAlertId
    | extend Rule = coalesce(AlertName, Title)
    | summarize arg_max(LastModifiedTime, Title, Severity, Status, Verdict, Minutes, CreatedTime, ClosedTime, ClassificationComment, IncidentNumber, ProductName), AlertIds = make_set(Alert) by IncidentName, Rule);
"""
)

RULES = """
let Rules = materialize(Cases
    | summarize Incidents = count(), Real = countif(Verdict == "True positive"), Benign = countif(Verdict == "Benign positive"), Wrong = countif(Verdict == "False positive"), Undecided = countif(Verdict == "Undetermined"), Open = countif(Verdict == "Open"), Minutes = sum(Minutes), Severity = take_any(Severity), Product = take_any(ProductName), LastReal = maxif(CreatedTime, Verdict == "True positive") by Rule
    | extend Judged = Real + Benign + Wrong, Nowhere = Benign + Wrong + Undecided
    | extend Hours = coalesce(Minutes, 0.0) / 60.0
    | extend Wasted = iff(Incidents == Open, 0.0, Hours * Nowhere / (Incidents - Open)), Hit = iff(Judged == 0, real(null), 100.0 * Real / Judged));
"""

NOISE = (
    w.ENTITIES
    + """
let Things = materialize(Alerts
    | project SystemAlertId, Entities
    | invoke EntityRows()
    | where Kind in ("account", "host", "ip", "file", "url")
    | join kind=inner (Cases | mv-expand Alert = AlertIds to typeof(string) | project IncidentName, Rule, Verdict, Minutes, CreatedTime, Alert) on $left.SystemAlertId == $right.Alert
    | summarize arg_max(CreatedTime, Verdict, Minutes) by Rule, IncidentName, Kind, Entity);
let Noise = materialize(Things
    | summarize Incidents = count(), Real = countif(Verdict == "True positive"), Open = countif(Verdict == "Open"), Hours = sum(Minutes) / 60.0, Last = max(CreatedTime) by Rule, Kind, Entity
    | join kind=inner (Cases | summarize All = count() by Rule) on Rule
    | extend Share = 100.0 * Incidents / All
    | project-away Rule1);
"""
)


AUTOMATION = """
let Runs = materialize(SentinelHealth
    | where TimeGenerated > datetime({TimeRange:startISO})
    | extend Bad = Status !in~ ("Success", "Informational")
    | summarize Runs = count(), Failed = countif(Bad), First = min(TimeGenerated), LastGood = maxif(TimeGenerated, not(Bad)), arg_max(TimeGenerated, Bad, Status, Description, Reason) by Type = SentinelResourceType, Name = SentinelResourceName
    | extend State = case(not(Bad), "Healthy", Status has "Partial", "Partial", "Failing"));
"""


def build():
    b = wb.Book("Detection and automation activity")
    header(
        b,
        "Detection and automation activity",
        "Analytics rule results, exclusion candidates and automation runs.",
        (90 * D, [14 * D, 30 * D, 60 * D, 90 * D]),
        ABOUT,
        READS,
        live(["SecurityIncident", "SecurityAlert", "SentinelHealth"]),
        sample(w.INCIDENTS, w.HEALTH),
    )
    b.add(
        summary(
            "summary",
            CORE
            + RULES
            + NOISE
            + AUTOMATION
            + """
let All = toscalar(Rules | summarize bag_pack("N", sum(Incidents), "Open", sum(Open), "Nowhere", sum(Nowhere), "Hours", sum(Hours), "Wasted", sum(Wasted), "Real", sum(Real)));
let Fired = SecurityAlert | where TimeGenerated > Start | distinct Name = AlertName;
union
    (print O = 1, State = "Info", Check = "Closed incidents", Result = strcat(tolong(All.N) - tolong(All.Open), " closed, ", tolong(All.Real), " true positive"), Details = strcat(toint(All.Hours), " h handling time, ", toint(All.Wasted), " h unproductive")),
    (Rules | top 3 by Wasted desc | summarize Part = sum(Wasted), Names = make_list(Rule) | where Part > 0
        | project O = 2, State = iff(Part > 0.5 * todouble(All.Wasted), "Warning", "Info"), Check = "Unproductive time", Result = strcat(toint(100.0 * Part / todouble(All.Wasted)), "% from ", Some(array_length(Names), "rule", "rules")), Details = strcat_array(Names, ", ")),
    (Noise | where Real == 0 and Incidents - Open >= 10 and Share >= 30 | top 1 by Hours desc
        | project O = 3, State = "Info", Check = "Largest exclusion candidate", Result = Entity, Details = strcat(Rule, ": ", Incidents, " incidents, ", toint(Hours), " h, no true positives")),
    (Runs | where Type =~ "Analytics rule" | join kind=leftanti Fired on Name | summarize N = count(), Names = make_list(Name, 5)
        | project O = 4, State = iff(N > 0, "Info", "Healthy"), Check = "Rules without alerts", Result = tostring(N), Details = strcat_array(Names, ", ")),
    (Runs | where Type in~ ("Automation rule", "Playbook") | summarize N = count(), Bad = countif(State == "Failing"), Names = make_list_if(Name, State == "Failing", 5)
        | project O = 5, State = case(Bad > 0, "Critical", N > 0, "Healthy", "Info"), Check = "Automation rules, playbooks", Result = iff(N == 0, "No runs recorded", strcat(Bad, " of ", N, " failing")), Details = strcat_array(Names, ", "))
""",
        )
    )

    b.add(
        wb.table(
            "rules",
            CORE
            + RULES
            + NOISE
            + """
let Weekly = Cases | make-series Weekly = count() default = 0 on CreatedTime from bin(Start, 7d) to End step 7d by Rule;
let Loud = Noise | summarize arg_max(Incidents, Entity, Share, Real) by Rule | project Rule, TopEntity = Entity, TopShare = Share, TopReal = Real;
Rules
| join kind=leftouter Weekly on Rule
| join kind=leftouter Loud on Rule
| extend Advice = case(
    Incidents - Open < 5, "Fewer than 5 closed",
    Judged < 0.5 * (Incidents - Open), "Require classification",
    TopShare >= 40 and TopReal == 0, strcat("Exclude ", TopEntity),
    Real == 0, "Rework or retire",
    Hit < 10, "Tune",
    Hit >= 30, "Keep",
    "Review")
| extend PerReal = iff(Real == 0, "", Took(Minutes / Real * 1m))
| order by Wasted desc
| project Rule, Advice, Verdicts = "", Real, Benign, Wrong, Undecided, Open, Incidents, Hit = round(Hit, 0), Hours = round(Hours, 0), PerReal, LastReal, Weekly, Severity, Product
""",
            [
                wb.fmt("Rule", wb.TXT, width="40ch"),
                wb.icons(
                    "Advice",
                    [
                        ("==", "Keep", "success"),
                        ("==", "Fewer than 5 closed", "unknown"),
                        ("==", "Rework or retire", "4"),
                        ("==", "Tune", "2"),
                        ("startsWith", "Exclude", "Important"),
                        ("==", "Require classification", "info"),
                    ],
                    default="more",
                    width="34ch",
                ),
                wb.composite(
                    "Verdicts",
                    [("Real", "redBright"), ("Benign", "green"), ("Wrong", "gray"), ("Undecided", "yellow"), ("Open", "blue")],
                    label="",
                    width="26ch",
                ),
                wb.fmt("Real", wb.TXT, width="8ch"),
                wb.fmt("Benign", wb.TXT, width="9ch"),
                wb.fmt("Wrong", wb.TXT, width="8ch"),
                wb.fmt("Undecided", wb.HIDDEN),
                wb.fmt("Open", wb.HIDDEN),
                wb.fmt("Incidents", wb.TXT, width="12ch"),
                wb.fmt("Hit", wb.HEAT, width="17ch", palette="redGreen", lo=0, hi=50, unit=1, decimals=0),
                wb.fmt("Hours", wb.BAR, width="16ch", palette="orange", lo=0),
                wb.fmt("PerReal", wb.TXT, width="22ch"),
                wb.fmt("LastReal", wb.DATE, width="20ch"),
                wb.fmt("Weekly", wb.SPARKBAR, width="22ch", palette="blue", lo=0),
                wb.severity(),
                wb.fmt("Product", wb.TXT),
            ],
            labels={
                "Advice": "Recommendation",
                "Real": "True",
                "Hit": "True positive rate",
                "PerReal": "Hours per true positive",
                "LastReal": "Last true positive",
                "Weekly": "Per week",
                "Wrong": "False",
                "Verdicts": "Classification",
            },
            title="Detections by unproductive time",
            size=0,
            time=90,
            excel=True,
            export=[("Rule", "Rule", "")],
            nodata="No incidents in the selected time range.",
            nodata_style=4,
        )
    )
    b.add(
        wb.text(
            "rules key",
            "Classification: red true positive, green benign positive, grey false positive, yellow undetermined, blue open. Select a rule for details.",
        )
    )

    b.add(
        wb.group(
            "rule",
            [
                wb.table(
                    "rule noise",
                    CORE
                    + NOISE
                    + """
let Mates = Things
    | where Rule == "{Rule:escapejson}"
    | join kind=inner (Things | where Rule == "{Rule:escapejson}" | project IncidentName, Entity2 = Entity, Kind2 = Kind) on IncidentName
    | where Entity != Entity2
    | summarize Both_ = dcount(IncidentName) by Kind, Entity, Kind2, Entity2
    | join kind=inner (Noise | where Rule == "{Rule:escapejson}" | project Entity, Incidents) on Entity
    | where Both_ >= 0.95 * Incidents and Incidents > 2
    | summarize With = strcat_array(make_set(Entity2, 3), ", ") by Kind, Entity;
Noise
| where Rule == "{Rule:escapejson}"
| join kind=leftouter Mates on Kind, Entity
| top 15 by Incidents desc
| extend Risk = case(Real > 0, "Hides true positives", Open > 0, "Has open incidents", Incidents < 5, "Fewer than 5 incidents", "No true positives")
| project Type = case(Kind == "account", "Account", Kind == "host", "Device", Kind == "ip", "IP address", Kind == "file", "File", "URL"), Entity, Incidents, Share = round(Share, 0), Real, Risk, With, Hours = round(Hours, 1), Last, Kind
""",
                    [
                        wb.fmt("Type", wb.TXT, width="10ch"),
                        wb.fmt("Entity", wb.TXT, width="30ch"),
                        wb.fmt("Incidents", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                        wb.fmt("Share", wb.BAR, width="16ch", palette="orange", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Real", wb.HIDDEN),
                        wb.icons(
                            "Risk",
                            [("No true positives", "success"), ("Hides true positives", "4"), ("Has open incidents", "2")],
                            default="unknown",
                            width="24ch",
                        ),
                        wb.fmt("With", wb.TXT, width="22ch"),
                        wb.fmt("Hours", wb.TXT, width="9ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Kind", wb.HIDDEN),
                    ],
                    labels={"Share": "Share of rule", "Risk": "Effect of exclusion", "With": "Seen with"},
                    title="Entities",
                    size=0,
                    time=90,
                    width=60,
                    filter_=False,
                    export=[("Entity", "Cut", ""), ("Kind", "CutKind", ""), ("With", "CutWith", "")],
                    nodata="No entities are mapped on the alerts of this rule.",
                    nodata_style=4,
                ),
                wb.table(
                    "rule hours",
                    CORE
                    + """
let Grid = range H from 0 to 23 step 1 | extend K = 1 | join kind=inner (range W from 0 to 6 step 1 | extend K = 1) on K | project H, W, N = 0;
Cases
| where Rule == "{Rule:escapejson}"
| extend Local = datetime_utc_to_local(CreatedTime, Zone)
| project H = tolong(hourofday(Local)), W = tolong(dayofweek(Local) / 1d), N = 1
| union Grid
| summarize N = sum(N) by H, W
| order by H asc
| summarize B = make_bag(bag_pack(iff(H < 10, strcat("0", H), tostring(H)), N)) by W
| extend Order = iff(W == 0, 7, W), Day = tostring(dynamic(["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"])[W])
| evaluate bag_unpack(B)
| order by Order asc
| project-away W, Order
""",
                    [wb.fmt("Day", wb.TXT, width="6ch"), wb.fmt("^[0-9][0-9]$", wb.HEAT, width="4ch", palette="orange", lo=0)],
                    title="Incidents by hour and weekday",
                    size=0,
                    time=90,
                    width=40,
                    filter_=False,
                ),
                wb.group(
                    "cut",
                    [
                        wb.table(
                            "cut effect",
                            CORE
                            + NOISE
                            + """
let Cut = Things | where Rule == "{Rule:escapejson}" and Entity == "{Cut:escapejson}" | distinct IncidentName;
let F = Cases
    | where Rule == "{Rule:escapejson}"
    | extend Gone = IncidentName in (Cut)
    | summarize All = count(), Left = countif(not(Gone)), RealAll = countif(Verdict == "True positive"), RealLeft = countif(not(Gone) and Verdict == "True positive"), Hours = sum(Minutes) / 60.0, HoursLeft = sumif(Minutes, not(Gone)) / 60.0, Judged = countif(Verdict in ("True positive", "Benign positive", "False positive")), JudgedLeft = countif(not(Gone) and Verdict in ("True positive", "Benign positive", "False positive"));
union
    (F | project O = 1, State = "Info", Metric = "Incidents", Current = tostring(All), Excluded = tostring(Left)),
    (F | project O = 2, State = "Info", Metric = "Handling time", Current = strcat(toint(Hours), " h"), Excluded = strcat(toint(HoursLeft), " h")),
    (F | project O = 3, State = iff(RealLeft < RealAll, "Critical", "Healthy"), Metric = "True positives", Current = tostring(RealAll), Excluded = tostring(RealLeft)),
    (F | project O = 4, State = "Info", Metric = "True positive rate", Current = strcat(iff(Judged == 0, 0.0, round(100.0 * RealAll / Judged, 1)), "%"), Excluded = strcat(iff(JudgedLeft == 0, 0.0, round(100.0 * RealLeft / JudgedLeft, 1)), "%"))
| order by O asc
| project State, Metric, Current, Excluded
""",
                            [
                                wb.icons("State", [("Critical", "4"), ("Healthy", "success")], default="info", width="12ch"),
                                wb.fmt("Metric", wb.TXT, width="20ch"),
                                wb.fmt("Current", wb.TXT, width="12ch"),
                                wb.fmt("Excluded", wb.TXT),
                            ],
                            labels={"State": "Status", "Excluded": "With exclusion"},
                            title="Effect of excluding {Cut}",
                            size=4,
                            time=90,
                            width=35,
                            filter_=False,
                            margin="0 8px 0 0",
                        ),
                        wb.card(
                            "cut text",
                            PRE
                            + """
let Name = tostring(split("{Cut:escapejson}", "@")[0]);
let Column = case("{CutKind}" == "account", "AccountName", "{CutKind}" == "host", "HostName", "{CutKind}" == "ip", "IPAddress", "{CutKind}" == "file", "FileName", "Url");
let Property = case("{CutKind}" == "account", "AccountName", "{CutKind}" == "host", "HostName", "{CutKind}" == "ip", "IPAddress", "{CutKind}" == "file", "FileName", "Url");
print Text = strcat(
"// Option 1. Analytics rule query. Place after the entity columns and use the column name of your rule.\\n| where not(", Column, " =~ \\"", Name, "\\")\\n", iff(isempty("{CutWith:escapejson}"), "", "// Narrower: always seen with {CutWith:escapejson}. Exclude only the combination.\\n"), "\\n",
"// Option 2. Watchlist RuleExclusions with columns Rule, Entity, Until, Reason. Entries expire without a rule change.\\nlet Excluded = _GetWatchlist('RuleExclusions')\\n    | where Rule == \\"{Rule:escapejson}\\" and todatetime(Until) > now()\\n    | project tolower(tostring(Entity));\\n// Last line of the rule:\\n| where tolower(", Column, ") !in (Excluded)\\n\\n",
"// Option 3. Automation rule. Keeps the incident on record.\\n//   Trigger: incident created\\n//   Conditions: analytics rule name contains {Rule:escapejson}; ", Property, " equals ", Name, "\\n//   Action: status Closed, classification Benign positive\\n//   Rule expiration: set a date")
""",
                            style="editor",
                            title="Exclusion options",
                            time=1,
                            width=65,
                            size=0,
                        ),
                    ],
                    visible=wb.when("Cut", "", "isNotEqualTo"),
                ),
                wb.table(
                    "rule notes",
                    CORE
                    + """
Cases
| where Rule == "{Rule:escapejson}" and Verdict != "Open"
| extend Note = iff(isempty(ClassificationComment), "(none)", ClassificationComment)
| summarize Times = count(), Latest = max(CreatedTime), Examples = strcat_array(make_list(strcat("#", IncidentNumber), 5), ", ") by Verdict, Note
| top 12 by Times desc
""",
                    [
                        wb.icons(
                            "Verdict", [("True positive", "4"), ("Benign positive", "success"), ("False positive", "disabled")], default="unknown", width="18ch"
                        ),
                        wb.fmt("Note", wb.TXT, width="60ch"),
                        wb.fmt("Times", wb.BARUNDER, width="10ch", palette="blue", lo=0),
                        wb.fmt("Latest", wb.DATE, width="20ch"),
                        wb.fmt("Examples", wb.TXT),
                    ],
                    labels={"Verdict": "Classification", "Note": "Comment", "Times": "Count"},
                    title="Closing comments",
                    size=1,
                    time=90,
                    filter_=False,
                ),
            ],
            title="{Rule}",
            visible=wb.when("Rule", "", "isNotEqualTo"),
            border=True,
            margin="8px 0",
        )
    )

    b.add(
        wb.tabs(
            b,
            "tabs",
            "Tab",
            [("cuts", "Exclusion candidates"), ("overlap", "Rule overlap"), ("silent", "Rules without alerts"), ("shift", "Trend"), ("auto", "Automation")],
        )
    )
    b.add(
        wb.group(
            "cuts",
            [
                wb.table(
                    "cuts table",
                    CORE
                    + NOISE
                    + """
Noise
| where Real == 0 and Incidents - Open >= 8 and Share >= 15
| order by Hours desc
| take 40
| extend Running = row_cumsum(Hours)
| project Rule, Entity, Type = case(Kind == "account", "Account", Kind == "host", "Device", Kind == "ip", "IP address", Kind == "file", "File", "URL"), Incidents, Open, Share = round(Share, 0), Hours = round(Hours, 1), Running = round(Running, 0), Last
""",
                    [
                        wb.fmt("Rule", wb.TXT, width="40ch"),
                        wb.fmt("Entity", wb.TXT, width="32ch"),
                        wb.fmt("Type", wb.TXT, width="10ch"),
                        wb.fmt("Incidents", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                        wb.fmt("Open", wb.TXT, width="12ch"),
                        wb.fmt("Share", wb.BAR, width="18ch", palette="orange", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Hours", wb.BAR, width="16ch", palette="green", lo=0),
                        wb.fmt("Running", wb.TXT, width="16ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={"Share": "Share of rule", "Hours": "Handling time (h)", "Running": "Cumulative (h)"},
                    title="Exclusion candidates. An account and its device can cover the same incidents.",
                    size=0,
                    time=90,
                    excel=True,
                    nodata="No entity is in 15% or more of a rule's incidents without a true positive.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "cuts"),
        )
    )
    b.add(
        wb.group(
            "overlap",
            [
                wb.table(
                    "overlap table",
                    CORE
                    + NOISE
                    + """
let Hits = materialize(Things | where Kind in ("account", "host") | distinct Rule, IncidentName, Entity, CreatedTime);
let Size = materialize(Hits | distinct Rule, IncidentName | summarize Incidents = count() by Rule);
// Each incident is compared with those of its own clock hour and the hours before and after.
Hits
| extend Slot = bin(CreatedTime, 1h)
| join kind=inner (Hits
    | mv-expand Slot = range(bin(CreatedTime, 1h) - 1h, bin(CreatedTime, 1h) + 1h, 1h) to typeof(datetime)
    | project Slot, Entity, Other = Rule, At = CreatedTime) on Entity, Slot
| where Rule != Other and abs(CreatedTime - At) <= 1h
| summarize Entity = take_any(Entity) by Rule, Other, IncidentName
| summarize Together = count(), Examples = strcat_array(make_set(Entity, 3), ", ") by Rule, Other
| join kind=inner Size on Rule
| join kind=inner (Size | project Other = Rule, Rest = Incidents) on Other
| where Together >= 2 and (Incidents < Rest or (Incidents == Rest and strcmp(Rule, Other) < 0))
| extend Overlap = round(100.0 * Together / Incidents, 0)
| order by Overlap desc, Together desc
| take 30
| project Rule, Other, Overlap, Together, Incidents, Examples
""",
                    [
                        wb.fmt("Rule", wb.TXT, width="42ch"),
                        wb.fmt("Other", wb.TXT, width="42ch"),
                        wb.fmt("Overlap", wb.BAR, width="20ch", palette="purple", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Together", wb.TXT, width="18ch"),
                        wb.fmt("Incidents", wb.TXT, width="14ch"),
                        wb.fmt("Examples", wb.TXT),
                    ],
                    labels={"Other": "Overlaps with", "Together": "Incidents together", "Incidents": "All incidents"},
                    title="Rules that alert on the same account or device within one hour",
                    size=0,
                    time=90,
                    nodata="No overlapping rules in the selected time range.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "overlap"),
        )
    )
    b.add(
        wb.group(
            "silent",
            [
                wb.table(
                    "silent table",
                    PRE
                    + """
let Start = datetime({TimeRange:startISO});
let Fired = SecurityAlert | where TimeGenerated > Start | distinct Name = AlertName;
SentinelHealth
| where TimeGenerated > Start and SentinelResourceType =~ "Analytics rule"
| summarize Runs = count(), Failed = countif(Status == "Failure"), First = min(TimeGenerated), Last = max(TimeGenerated), Kind = take_any(SentinelResourceKind) by Name = SentinelResourceName
| join kind=leftanti Fired on Name
| extend Meaning = case(Failed == Runs, "All runs failed", Last < T0 - 2d, "Not running", "No results")
| extend Action = case(Meaning == "All runs failed", "Repair the rule.", Meaning == "Not running", "Check whether the rule was disabled.", "Test the rule and check its tables in Ingestion and connector health.")
| project Rule = Name, Meaning, Runs, Failed, Watched = First, Last, Action
| order by Failed desc, Rule asc
""",
                    [
                        wb.fmt("Rule", wb.TXT, width="42ch"),
                        wb.icons("Meaning", [("All runs failed", "failed"), ("Not running", "stopped")], default="unknown", width="20ch"),
                        wb.fmt("Runs", wb.TXT, width="9ch"),
                        wb.fmt("Failed", wb.TXT, width="9ch"),
                        wb.fmt("Watched", wb.DATE, width="20ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Action", wb.TXT),
                    ],
                    labels={"Meaning": "Status", "Watched": "First run", "Last": "Last run"},
                    title="Rules with runs and no alerts",
                    size=0,
                    time=90,
                    excel=True,
                    nodata="All rules that ran have raised alerts. Requires auditing and health monitoring in Sentinel settings.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "silent"),
        )
    )
    b.add(
        wb.group(
            "shift",
            [
                wb.chart(
                    "shift chart",
                    CORE
                    + """
Cases
| where Verdict != "Open"
| summarize ["True positive"] = countif(Verdict == "True positive"), ["Benign positive"] = countif(Verdict == "Benign positive"), ["False positive"] = countif(Verdict == "False positive"), Undetermined = countif(Verdict == "Undetermined") by Week = bin(CreatedTime, 7d)
""",
                    "barchart",
                    series=[("True positive", "redBright"), ("Benign positive", "green"), ("False positive", "gray"), ("Undetermined", "yellow")],
                    x="Week",
                    title="Closed incidents per week",
                    size=0,
                    time=90,
                    width=50,
                    unit=17,
                ),
                wb.table(
                    "shift table",
                    CORE
                    + """
let Half = Start + (End - Start) / 2;
Cases
| where Verdict != "Open"
| summarize Before = countif(CreatedTime < Half and Verdict != "True positive"), After = countif(CreatedTime >= Half and Verdict != "True positive"), RealBefore = countif(CreatedTime < Half and Verdict == "True positive"), RealAfter = countif(CreatedTime >= Half and Verdict == "True positive") by Rule
| extend Change = After - Before
| where abs(Change) > 0
| extend Way = case(Change <= -5, "Lower", Change >= 5, "Higher", "Unchanged")
| order by Change desc
| project Rule, Way, Before, After, Change, ["True positives before"] = RealBefore, ["True positives after"] = RealAfter
""",
                    [
                        wb.fmt("Rule", wb.TXT, width="42ch"),
                        wb.icons("Way", [("Lower", "trenddown"), ("Higher", "trendup")], default="right", width="15ch"),
                        wb.fmt("Before", wb.TXT, width="9ch"),
                        wb.fmt("After", wb.TXT, width="9ch"),
                        wb.fmt("Change", wb.HEAT, width="10ch", palette="greenRed", lo=-20, hi=20),
                        wb.fmt("True positives before", wb.TXT, width="20ch"),
                        wb.fmt("True positives after", wb.TXT),
                    ],
                    labels={"Way": "Trend"},
                    title="Incidents not classified as true positive, first and second half of the time range",
                    size=0,
                    time=90,
                    width=50,
                    filter_=False,
                ),
            ],
            visible=wb.when("Tab", "shift"),
        )
    )
    b.add(
        wb.group(
            "auto",
            [
                wb.tiles(
                    "auto tiles",
                    CORE
                    + AUTOMATION
                    + """
let Touched = SentinelHealth
    | where TimeGenerated between (Start .. End) and SentinelResourceType in~ ("Automation rule", "Playbook") and Status in~ ("Success", "Partial success")
    | distinct Number = tolong(ExtendedProperties.IncidentNumber);
let Recorded = toscalar(SentinelHealth | where TimeGenerated > Start | summarize min(TimeGenerated));
let N = toscalar(Cases | where CreatedTime > Recorded | summarize dcount(IncidentName));
let T = toscalar(Cases | where CreatedTime > Recorded and IncidentNumber in (Touched) | summarize dcount(IncidentName));
union
    (print Order = 1, Title = "Incidents with automation", Value = strcat(iff(N == 0, 0, toint(100.0 * T / N)), "%"), Note = strcat(T, " of ", N, " since ", Day(Recorded))),
    (Runs | where Type =~ "Automation rule" | summarize R = sum(Runs), F = sum(Failed) | project Order = 2, Title = "Automation rule runs", Value = tostring(R), Note = strcat(F, " failed")),
    (Runs | where Type =~ "Playbook" | summarize R = sum(Runs), F = sum(Failed) | project Order = 3, Title = "Playbook runs", Value = tostring(R), Note = strcat(F, " failed"))
""",
                    time=90,
                    value_fmt=wb.fmt("Value", wb.TXT),
                    border=True,
                    size=3,
                ),
                wb.table(
                    "auto table",
                    CORE
                    + AUTOMATION
                    + """
Runs
| where Type in~ ("Automation rule", "Playbook")
| extend Order = case(State == "Failing", 1, State == "Partial", 2, 3)
| order by Order asc, Failed desc, Runs desc
| project State, Type, Name, Runs, Rate = round(100.0 * (Runs - Failed) / Runs, 1), Since = iff(State == "Healthy", "", Took(End - LastGood)), Why = iff(State == "Healthy", "", coalesce(Description, Reason)), Last = TimeGenerated
""",
                    [
                        wb.icons("State", [("Failing", "4"), ("Partial", "2")], default="success", width="12ch"),
                        wb.fmt("Type", wb.TXT, width="17ch"),
                        wb.fmt("Name", wb.TXT, width="40ch"),
                        wb.fmt("Runs", wb.BARUNDER, width="10ch", palette="blue", lo=0),
                        wb.fmt("Rate", wb.HEAT, width="14ch", palette="redGreen", lo=80, hi=100, unit=1),
                        wb.fmt("Since", wb.TXT, width="13ch"),
                        wb.fmt("Why", wb.TXT, width="60ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={"State": "Status", "Rate": "Success rate", "Since": "Failing for", "Why": "Reason", "Last": "Last run"},
                    title="Automation rules and playbooks",
                    size=0,
                    time=90,
                    width=65,
                    excel=True,
                    nodata="No automation runs recorded. Requires auditing and health monitoring in Sentinel settings.",
                    nodata_style=4,
                ),
                wb.chart(
                    "auto chart",
                    CORE
                    + """
SentinelHealth
| where TimeGenerated between (Start .. End) and SentinelResourceType in~ ("Automation rule", "Playbook")
| summarize Runs = count() by Day = bin(TimeGenerated, 1d), Status
""",
                    "barchart",
                    series=[("Success", "green"), ("Failure", "redBright"), ("Partial success", "orange")],
                    title="Runs per day",
                    size=0,
                    time=90,
                    width=35,
                    unit=17,
                ),
            ],
            visible=wb.when("Tab", "auto"),
        )
    )
    return b
