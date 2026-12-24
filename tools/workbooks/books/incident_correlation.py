import data as w
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **Group**: incidents whose alerts share an entity, directly or through other incidents in the group. A group has at least two different incident titles.
- **Exclude common entities**: entities in more than this number of incidents create no links when they repeat the same few rules, for example a backup account or an office IP address. An entity in many different incident types still links.
- **Score**: tactics, highest severity, number of owners and open incidents.
- **Entity risk**: points per alert by severity, counted once per rule and day, multiplied by the number of tactics. Alerts on closed incidents count.
"""

READS = [
    ("SecurityIncident", "Incidents, classification and owner", "Connect Microsoft Sentinel to the workspace"),
    ("SecurityAlert", "Entities that link incidents", "Enable analytics rules or the Microsoft Defender XDR connector"),
]

CORE = (
    PRE
    + """
let Start = datetime({TimeRange:startISO});
let End = datetime({TimeRange:endISO});
"""
    + w.ENTITIES
    + """
let Cases = materialize(SecurityIncident
    | where TimeGenerated > Start
    | summarize arg_max(LastModifiedTime, *) by IncidentName
    | where CreatedTime between (Start .. End)
    | extend Tactic = tostring(AdditionalData.tactics[0]), Owned = OwnerOf(Owner)
    | extend Verdict = case(Status != "Closed", "Open", Classification == "TruePositive", "True positive", Classification == "BenignPositive", "Benign positive", Classification == "FalsePositive", "False positive", "Undetermined"));
let Named = materialize(SecurityAlert
    | where TimeGenerated > Start
    | summarize arg_max(TimeGenerated, Entities) by SystemAlertId
    | project SystemAlertId, Entities
    | invoke EntityRows()
    | where Kind in ({On})
    | join kind=inner (Cases | mv-expand Alert = AlertIds to typeof(string) | project IncidentName, Alert) on $left.SystemAlertId == $right.Alert
    | distinct IncidentName, Kind, Entity);
// Repeats of one rule on one account are routine. Many different rules on it are the opposite, so it still links.
let Common = Named
    | join kind=inner (Cases | project IncidentName, Title) on IncidentName
    | summarize N = dcount(IncidentName), Titles = dcount(Title) by Entity
    | where N > toint("{Hub}") and (Titles * 2 < N or N > 4 * toint("{Hub}"))
    | project Entity;
let Ties = materialize(Named | where Entity !in (Common) | extend Thing = strcat(Kind, " ", Entity));
let Groups = materialize(Ties
    | make-graph IncidentName --> Thing with_node_id = Id
    | graph-mark-components with_component_id = Part
    | graph-to-table nodes
    | project Id, Part
    | join kind=inner Cases on $left.Id == $right.IncidentName
    | as Members
    | join kind=inner (Members | summarize arg_min(CreatedTime, First = IncidentName), Size = count(), Titles = dcount(Title) by Part) on Part
    | where Size > 1 and Titles > 1
    | project-away Part1, CreatedTime1);
let Words = (s:string) { replace_regex(s, @"([a-z])([A-Z])", @"\\1 \\2") };
"""
)

SUMMED = """
let Path = Groups
    | summarize At = min(CreatedTime) by First, Tactic = Words(Tactic)
    | sort by At asc
    | summarize Reached = make_list(Tactic) by First;
let Summed = materialize(Groups
    | sort by CreatedTime asc
    | summarize Incidents = count(), Open = countif(Verdict == "Open"), Real = countif(Verdict == "True positive"), Quietly = countif(Verdict in ("Benign positive", "False positive", "Undetermined")), People = make_set_if(Owned, isnotempty(Owned)), Tactics = dcount(Tactic), Worst = max(case(Severity == "High", 3, Severity == "Medium", 2, Severity == "Low", 1, 0)), Began = min(CreatedTime), Latest = max(CreatedTime), Titles = make_list(Title) by First
    | join kind=inner (Groups | project IncidentName, First | join kind=inner Ties on IncidentName | summarize Shared = dcount(IncidentName) by First, Kind, Entity | where Shared > 1 | order by Shared desc | summarize Links = make_list(Entity, 6) by First) on First
    | join kind=inner Path on First
    | extend Handlers = array_length(People)
    | extend Score = Tactics * Tactics * (1 + Worst) + 2 * Handlers + 4 * Open);
"""


def build():
    b = wb.Book("Incident correlation")
    header(
        b,
        "Incident correlation",
        "Incidents linked by shared accounts, devices, IP addresses, files and URLs.",
        (14 * D, [3 * D, 7 * D, 14 * D, 30 * D, 60 * D, 90 * D]),
        ABOUT,
        READS,
        live(["SecurityIncident", "SecurityAlert"]),
        sample(w.INCIDENTS),
        extra=[
            wb.p_static(
                b,
                "Hub",
                "Exclude common entities",
                [
                    ("5", "In more than 5 incidents"),
                    ("10", "In more than 10 incidents"),
                    ("20", "In more than 20 incidents"),
                    ("50", "In more than 50 incidents"),
                ],
                "5",
                kind=2,
                desc="Entities in more incidents than this create no links when they repeat the same few rules.",
            ),
            wb.p_static(
                b,
                "On",
                "Link on",
                [
                    ("account", "Accounts"),
                    ("host", "Devices"),
                    ("ip", "IP addresses"),
                    ("mailbox", "Mailboxes"),
                    ("file", "Files"),
                    ("filehash", "File hashes"),
                    ("url", "URLs"),
                    ("dns", "Domains"),
                ],
                ["value::all"],
                kind=2,
                multi=True,
                quote="'",
                desc="Entity types used to link incidents.",
            ),
        ],
        after=[wb.p_book(b, "EntityBook", "Entity investigation")],
    )
    b.add(
        summary(
            "summary",
            CORE
            + SUMMED
            + """
let Total = toscalar(Cases | count);
let Top = Summed | top 1 by Score desc;
union
    (Summed | summarize G = count(), I = sum(Incidents), Wide = countif(Tactics > 2)
        | project O = 1, State = case(Wide > 0, "Critical", G > 0, "Warning", "Healthy"), Check = "Incident groups", Result = Some(G, "group", "groups"), Details = strcat(I, " of ", Total, " incidents. ", Wide, " with three or more tactics")),
    (Top | project O = 2, State = case(Tactics > 2, "Critical", Tactics > 1, "Warning", "Info"), Check = "Highest score", Result = strcat(Incidents, " incidents, ", Tactics, " tactics, ", Took(Latest - Began)), Details = strcat_array(Reached, " → ")),
    (Top | where Handlers > 1 | project O = 3, State = "Warning", Check = "Handled separately", Result = strcat(Handlers, " owners"), Details = strcat(Quietly, " closed as benign, false positive or undetermined")),
    (Top | project O = 4, State = "Info", Check = "Shared entities", Result = strcat(array_length(Links), " entities"), Details = strcat_array(Links, ", "))
""",
        )
    )

    b.add(
        wb.table(
            "groups",
            CORE
            + SUMMED
            + """
Summed
| extend Kind = case(Tactics > 2, "Multiple tactics", Tactics > 1, "Two tactics", "Single tactic")
| order by Score desc
| take 50
| project Kind, Name = strcat(Titles[0], " (+", Incidents - 1, ")"), Incidents, Tactics, Reached = strcat_array(Reached, " → "), Shared = strcat_array(Links, ", "), Severity = case(Worst == 3, "High", Worst == 2, "Medium", Worst == 1, "Low", "Informational"), Open, Handlers, Began, Latest, First
""",
            [
                wb.icons("Kind", [("Multiple tactics", "4"), ("Two tactics", "2"), ("Single tactic", "info")], width="19ch"),
                wb.fmt("Name", wb.TXT, width="44ch"),
                wb.fmt("Incidents", wb.BARUNDER, width="12ch", palette="blue", lo=0),
                wb.fmt("Tactics", wb.HEAT, width="10ch", palette="orange", lo=0),
                wb.fmt("Reached", wb.TXT, width="54ch"),
                wb.fmt("Shared", wb.TXT, width="36ch"),
                wb.severity(),
                wb.fmt("Open", wb.TXT, width="8ch"),
                wb.fmt("Handlers", wb.TXT, width="12ch"),
                wb.fmt("Began", wb.DATE, width="20ch"),
                wb.fmt("Latest", wb.DATE, width="20ch"),
                wb.fmt("First", wb.HIDDEN),
            ],
            labels={
                "Kind": "Scope",
                "Name": "Group",
                "Reached": "Tactic sequence",
                "Shared": "Shared entities",
                "Handlers": "Owners",
                "Began": "First incident",
                "Latest": "Last incident",
            },
            title="Incident groups",
            size=1,
            time=90,
            excel=True,
            export=[("First", "Group", ""), ("Name", "GroupName", "")],
            nodata="No incident groups in the selected time range.",
            nodata_style=3,
        )
    )

    b.add(
        wb.group(
            "group",
            [
                wb.graph(
                    "group graph",
                    CORE
                    + """
let Part_ = Groups | where First == "{Group}";
let Edges = Ties | join kind=inner (Part_ | project IncidentName) on IncidentName | project IncidentName, Kind, Entity, Thing;
let Used = Edges | summarize N = dcount(IncidentName) by Thing, Kind, Entity | order by N desc | take 45;
let Fit = (s:string) { iff(strlen(s) > 28, strcat(substring(s, 0, 27), "…"), s) };
union
    (Part_ | project Id = IncidentName, Name = Fit(Title), Kind = strcat("#", IncidentNumber), Detail = strcat(Day(CreatedTime), ", ", Clock(CreatedTime)), State = Verdict, Size = 90),
    (Used | project Id = Thing, Name = Fit(Entity), Kind = case(Kind == "account", "Account", Kind == "host", "Device", Kind == "ip", "IP address", Kind == "mailbox", "Mailbox", Kind == "url", "URL", Kind == "dns", "Domain", "File"), Detail = Some(N, "incident", "incidents"), State = "Entity", Size = 55 + 5 * N),
    (Edges | where Thing in ((Used | project Thing)) | project Source = IncidentName, Target = Thing, Weight = 1)
""",
                    colour="State",
                    colour_kind="thresholds",
                    cases=[
                        ("True positive", "redBright"),
                        ("Open", "orange"),
                        ("Benign positive", "green"),
                        ("False positive", "gray"),
                        ("Undetermined", "yellow"),
                        ("Entity", "blue"),
                    ],
                    bottom="Detail",
                    node_size="Size",
                    title="Shared entities",
                    size=0,
                    time=90,
                    width=50,
                ),
                wb.table(
                    "group steps",
                    CORE
                    + """
Groups
| where First == "{Group}"
| order by CreatedTime asc
| project Time = CreatedTime, Tactic = Words(Tactic), Incident = strcat("#", IncidentNumber, "  ", Title), Severity, Verdict, By = iff(isempty(Owned), "Unassigned", Owned), Why = ClassificationComment, Link = coalesce(tostring(AdditionalData.providerIncidentUrl), IncidentUrl)
""",
                    [
                        wb.fmt("Time", wb.DATE, width="20ch"),
                        wb.fmt("Tactic", wb.TXT, width="22ch"),
                        wb.fmt("Incident", wb.TXT, width="40ch"),
                        wb.severity(),
                        wb.icons(
                            "Verdict",
                            [("True positive", "4"), ("Open", "pending"), ("Benign positive", "success"), ("False positive", "disabled")],
                            default="unknown",
                            width="18ch",
                        ),
                        wb.fmt("By", wb.TXT, width="15ch"),
                        wb.fmt("Why", wb.TXT, width="40ch"),
                        wb.fmt("Link", wb.LINK, link="Url", label="Open", width="10ch"),
                    ],
                    labels={"Verdict": "Classification", "By": "Owner", "Why": "Closing comment", "Link": "Link"},
                    title="Timeline",
                    size=0,
                    time=90,
                    width=50,
                    filter_=False,
                ),
                wb.card(
                    "group case",
                    CORE
                    + """
let Mine = materialize(Groups | where First == "{Group}" | order by CreatedTime asc);
let Things = Ties | join kind=inner (Mine | project IncidentName) on IncidentName | summarize N = dcount(IncidentName) by Kind, Entity | order by N desc | summarize Items = make_list(strcat(Entity, " (", N, ")"), 12) by Kind | extend Label = case(Kind == "account", "Accounts", Kind == "host", "Devices", Kind == "ip", "IP addresses", Kind == "mailbox", "Mailboxes", Kind == "url", "URLs", Kind == "dns", "Domains", "Files") | summarize T = strcat_array(make_list(strcat(Label, ": ", strcat_array(Items, ", "))), "\\n");
let Head = Mine | summarize N = count(), B = min(CreatedTime), L = max(CreatedTime), Tactics = dcount(Tactic), Who = make_set_if(Owned, isnotempty(Owned)), Shut = make_list_if(strcat("#", IncidentNumber), Verdict in ("Benign positive", "False positive", "Undetermined")), Live = make_list_if(strcat("#", IncidentNumber), Verdict == "Open")
    | project T = strcat("Correlated incidents: ", N, "\\nPeriod: ", Day(B), " ", Clock(B), " to ", Day(L), " ", Clock(L), "\\nTactics: ", Tactics, "\\nOwners: ", iff(array_length(Who) == 0, "unassigned", strcat_array(Who, ", ")), iff(array_length(Shut) > 0, strcat("\\nClosed as benign, false positive or undetermined: ", strcat_array(Shut, ", ")), ""), iff(array_length(Live) > 0, strcat("\\nOpen: ", strcat_array(Live, ", ")), ""));
let Steps = Mine | summarize T = strcat_array(make_list(strcat("- ", Day(CreatedTime), " ", Clock(CreatedTime), "  ", Words(Tactic), ": ", Title, " (#", IncidentNumber, ", ", tolower(Verdict), iff(isempty(ClassificationComment), "", strcat(": ", ClassificationComment)), ")")), "\\n");
print Text = strcat(toscalar(Head), "\\n\\nTimeline\\n", toscalar(Steps), "\\n\\nShared entities (incidents)\\n", toscalar(Things))
""",
                    style="editor",
                    title="Case text",
                    time=90,
                    size=0,
                ),
            ],
            title="{GroupName}",
            visible=wb.when("Group", "", "isNotEqualTo"),
            border=True,
            margin="8px 0",
        )
    )

    b.add(wb.tabs(b, "tabs", "Tab", [("ledger", "Entity risk"), ("map", "All groups")]))
    b.add(
        wb.group(
            "ledger",
            [
                wb.table(
                    "ledger table",
                    PRE
                    + """
let Start = datetime({TimeRange:startISO});
let End = datetime({TimeRange:endISO});
"""
                    + w.ENTITIES
                    + """
let Alerts = materialize(SecurityAlert | where TimeGenerated between (Start .. End) | summarize arg_max(TimeGenerated, DisplayName, AlertSeverity, Tactics, Entities) by SystemAlertId);
let Points = materialize(Alerts
    | project SystemAlertId, Entities
    | invoke EntityRows()
    | where Kind in ("account", "host")
    | join kind=inner (Alerts | project-away Entities) on SystemAlertId
    | summarize P = max(case(AlertSeverity == "High", 10, AlertSeverity == "Medium", 5, AlertSeverity == "Low", 2, 1)), Tactic = take_any(tostring(split(Tactics, ",")[0])) by Kind, Entity, DisplayName, Day = bin(TimeGenerated, 1d));
let Trend = Points | make-series Daily = sum(P) default = 0 on Day from bin(Start, 1d) to bin(End, 1d) + 1d step 1d by Kind, Entity;
Points
| summarize Points = sum(P), Rules = dcount(DisplayName), Tactics = dcount(Tactic), Signs = make_set(DisplayName, 6), Last = max(Day) by Kind, Entity
| extend Score = toint(Points * (1 + 0.6 * (Tactics - 1)))
| top 50 by Score desc
| join kind=inner Trend on Kind, Entity
| extend Type = iff(Kind == "account", "Account", "Device")
| order by Score desc
| project Type, Entity, Score, Rules, Tactics, Daily, Signs = strcat_array(Signs, ", ")
""",
                    [
                        wb.icons("Type", [("Account", "info"), ("Device", "Normal")], width="12ch"),
                        wb.fmt("Entity", wb.TXT, width="34ch"),
                        wb.fmt("Score", wb.BAR, width="22ch", palette="orange", lo=0),
                        wb.fmt("Rules", wb.HEAT, width="12ch", palette="blue", lo=0),
                        wb.fmt("Tactics", wb.HEAT, width="10ch", palette="orange", lo=0),
                        wb.fmt("Daily", wb.SPARKBAR, width="26ch", palette="orange", lo=0),
                        wb.fmt("Signs", wb.TXT),
                    ],
                    labels={"Daily": "Points per day", "Signs": "Alerts"},
                    title="Entity risk",
                    size=0,
                    time=90,
                    excel=True,
                    export=[("Entity", "PickedEntity", "")],
                    nodata="No alerts with an account or device in the selected time range.",
                    nodata_style=4,
                ),
                wb.links(
                    b,
                    "ledger link",
                    [
                        wb.open_book(
                            "EntityBook",
                            "Open entity investigation: {PickedEntity}",
                            [("Entity", "PickedEntity"), ("Workspace", "Workspace"), ("Data", "Data")],
                        )
                    ],
                    visible=[wb.when("EntityBook", "", "isNotEqualTo"), wb.when("PickedEntity", "", "isNotEqualTo")],
                ),
            ],
            visible=wb.when("Tab", "ledger"),
        )
    )
    b.add(
        wb.group(
            "map",
            [
                wb.text(
                    "map key", "Incidents: red true positive, orange open, green benign positive, grey false positive, yellow undetermined. Entities: blue."
                ),
                wb.graph(
                    "map graph",
                    CORE
                    + SUMMED
                    + """
let Best = Summed | top 12 by Score desc | project First;
let Mine = materialize(Groups | where First in (Best));
let Edges = materialize(Ties | join kind=inner (Mine | project IncidentName) on IncidentName | project IncidentName, Kind, Entity, Thing);
let Used = Edges | summarize N = dcount(IncidentName) by Thing, Kind, Entity | where N > 1 | order by N desc | take 60;
let Fit = (s:string) { iff(strlen(s) > 24, strcat(substring(s, 0, 23), "…"), s) };
union
    (Mine | take 90 | project Id = IncidentName, Name = Fit(Title), Kind = strcat("#", IncidentNumber), Detail = Words(Tactic), State = Verdict, Size = 70),
    (Used | project Id = Thing, Name = Fit(Entity), Kind = case(Kind == "account", "Account", Kind == "host", "Device", Kind == "ip", "IP address", Kind), Detail = Some(N, "incident", "incidents"), State = "Entity", Size = 45 + 6 * N),
    (Edges | where Thing in ((Used | project Thing)) | project Source = IncidentName, Target = Thing, Weight = 1)
""",
                    colour="State",
                    colour_kind="thresholds",
                    cases=[
                        ("True positive", "redBright"),
                        ("Open", "orange"),
                        ("Benign positive", "green"),
                        ("False positive", "gray"),
                        ("Undetermined", "yellow"),
                        ("Entity", "blue"),
                    ],
                    bottom="Detail",
                    node_size="Size",
                    title="12 highest scoring groups",
                    size=2,
                    time=90,
                    nodata="No incident groups in the selected time range.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "map"),
        )
    )
    return b
