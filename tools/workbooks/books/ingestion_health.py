import data as w
import wb
from common import D, header, live, sample, summary
from feeds import CORE, DELAYS, RULE_TEXT, SAMPLE_DELAYS, SAMPLE_RULE_TEXT

ABOUT = """
### Definitions
- **Stopped**: silent for longer than twice the longest usual gap, at least three hours. The usual gap comes from the last 30 days of each table.
- **Below normal, above normal**: less than half, or more than double, the usual volume for this weekday.
- **Ingestion delay**: time within which 95% of records arrive, over the last six hours.
- **Late data**: the ingestion delay is longer than the overlap between the rule's lookback and its frequency, so late records are not evaluated.
- **Partial data**: at least one table the rule reads has stopped.
- **Not evaluated**: the query of the rule has not been seen in an alert or in the audit log.

Volumes come from the **Usage** table, which is up to two hours behind.
"""

READS = [
    ("Usage", "Volume per table", "Created with the workspace"),
    ("SentinelHealth", "Rule and connector runs", "Sentinel settings, Auditing and health monitoring"),
    ("SentinelAudit", "Queries of changed rules", "Sentinel settings, Auditing and health monitoring"),
    ("SecurityAlert", "Queries of rules with alerts", "Enable analytics rules"),
]

# table, sender column, what to call it
SENDERS = [
    ("CommonSecurityLog", "coalesce(DeviceName, Computer)", 'strcat(DeviceVendor, " ", DeviceProduct)'),
    ("Syslog", "coalesce(HostName, Computer)", '"Syslog"'),
    ("SecurityEvent", "Computer", '"Windows security events"'),
    ("WindowsEvent", "Computer", '"Windows forwarded events"'),
    ("Event", "Computer", '"Windows event logs"'),
    ("DnsEvents", "Computer", '"DNS server"'),
    ("W3CIISLog", "Computer", '"IIS"'),
    ("AzureDiagnostics", "Resource", "Category"),
    ("AWSCloudTrail", "RecipientAccountId", '"AWS account"'),
]

LIVE = (
    RULE_TEXT
    + DELAYS
    + """
// Records per host or appliance and hour, last seven days.
let Senders = union isfuzzy=true
    (datatable(Hour:datetime, Sender:string, Product:string, Records:long, Table:string)[]),
    """
    + ",\n    ".join(
        f'({t} | where TimeGenerated > T0 - 7d | summarize Records = count() by Hour = bin(TimeGenerated, 1h), Sender = tostring({who}), Product = tostring({what}) | extend Table = "{t}")'
        for t, who, what in SENDERS
    )
    + """;
"""
)

SAMPLE = (
    SAMPLE_RULE_TEXT
    + SAMPLE_DELAYS
    + """
let Senders = datatable(Table:string, Sender:string, Product:string, Base:real, Night:real, Silent:timespan)[
    "CommonSecurityLog", "fw-edge-01", "Palo Alto Networks PAN-OS", 41000, 0.4, 5h, "CommonSecurityLog", "fw-edge-02", "Palo Alto Networks PAN-OS", 38000, 0.4, 5h, "CommonSecurityLog", "proxy-01", "Zscaler NSSWeblog", 52000, 0.1, 5h,
    "Syslog", "lnx-web-01", "Syslog", 900, 0.7, 0h, "Syslog", "lnx-web-02", "Syslog", 880, 0.7, 52h, "Syslog", "lnx-db-01", "Syslog", 400, 0.9, 0h, "Syslog", "vpn-gw-01", "Syslog", 2100, 0.2, 0h,
    "SecurityEvent", "dc-01", "Windows security events", 14000, 0.5, 0h, "SecurityEvent", "dc-02", "Windows security events", 12500, 0.5, 26h, "SecurityEvent", "fin-sql-02", "Windows security events", 2100, 0.6, 0h, "SecurityEvent", "bkp-01", "Windows security events", 1900, 1.0, 0h,
    "SecurityEvent", "srv-118", "Windows security events", 1300, 0.6, 0h, "SecurityEvent", "srv-125", "Windows security events", 1250, 0.6, 0h, "AzureDiagnostics", "kv-payments", "AuditEvent", 160, 0.5, 0h, "AzureDiagnostics", "sql-finance", "SQLSecurityAuditEvents", 720, 0.5, 0h, "AWSCloudTrail", "111122223333", "AWS account", 800, 0.6, 75h]
    | extend Key = 1
    | join kind=inner (range Hour from bin(T0, 1h) - 7d to bin(T0, 1h) - 1h step 1h | extend Key = 1) on Key
    | where Hour < T0 - Silent
    | project Table, Sender, Product, Hour, Records = tolong(Base * iff(hourofday(Hour) between (7 .. 19), 1.0, Night) * (0.9 + hash(strcat(Sender, Hour), 20) / 100.0));
"""
)

HOSTS = """
let Hosts = materialize(Senders
    | where isnotempty(Sender)
    | summarize Records = sum(Records), Hours = dcount(Hour), First = min(Hour), Last = max(Hour) by Table, Sender, Product
    | extend Silent = (bin(T0, 1h) - 1h - Last) / 1h, Gap = max_of((Last - First) / 1h + 1.0, 1.0) / Hours
    | extend State = iff(Silent >= case(Gap < 1.5, 3.0, Gap < 3.0, 26.0, 74.0), "Stopped", "Receiving"));
"""

CONNECTORS = """
let Connectors = materialize(SentinelHealth
    | where TimeGenerated > T0 - 30d and SentinelResourceType =~ "Data connector"
    | extend Bad = Status !in~ ("Success", "Informational")
    | summarize Runs = count(), Failed = countif(Bad), LastGood = maxif(TimeGenerated, not(Bad)), arg_max(TimeGenerated, Bad, Status, Description, Reason) by Name = SentinelResourceName, Kind = SentinelResourceKind
    | extend State = case(not(Bad), "Healthy", Status has "Partial", "Partial", "Failing"));
"""


def build():
    b = wb.Book("Ingestion and connector health")
    header(
        b,
        "Ingestion and connector health",
        "Data sources, connectors, ingestion delay and the analytics rules that depend on them.",
        (14 * D, [7 * D, 14 * D, 30 * D]),
        ABOUT,
        READS,
        live(["Usage", "SentinelHealth", "SentinelAudit", "SecurityAlert"], LIVE),
        sample(w.INCIDENTS, w.USAGE, w.HEALTH, w.AUDIT, SAMPLE),
        time_label="Chart range",
        multi=False,
    )
    b.add(
        summary(
            "summary",
            CORE
            + CONNECTORS
            + """
let Stopped = Tables | where State == "Stopped" and Total > 0.01 | order by Total desc;
let Volume = Tables | where State in ("Below normal", "Above normal") | order by Total desc;
let Monitored = toscalar(Runs | count) > 0;
let Checks = union
    (Stopped | summarize N = count(), L = make_list(strcat(Table, " (", ToTime(Quiet), ")"), 6)
        | project O = 1, State = iff(N > 0, "Critical", "Healthy"), Check = "Tables", Result = strcat(toscalar(Tables | where State != "Stopped" | count), " receiving, ", N, " stopped"), Details = strcat_array(L, ", ")),
    (Volume | summarize N = count(), L = make_list(strcat(Table, " ", toint(100.0 * Today / Usual), "%"), 6)
        | project O = 2, State = iff(N > 0, "Warning", "Healthy"), Check = "Volume, last 24 hours", Result = iff(N == 0, "Normal", strcat(Some(N, "table", "tables"), " outside the normal range")), Details = iff(N == 0, "", strcat(strcat_array(L, ", "), " of the usual volume"))),
    (Connectors | summarize N = count(), Bad = countif(State != "Healthy"), L = make_list_if(strcat(Name, ": ", coalesce(Description, Reason)), State != "Healthy", 4)
        | project O = 3, State = case(N == 0, "Info", Bad > 0, "Critical", "Healthy"), Check = "Connectors", Result = iff(N == 0, "No health records", strcat(Bad, " of ", N, " failing")), Details = strcat_array(L, " ")),
    (Rules | where State in ("Failing", "Not running") | order by LastGood asc | summarize N = count(), L = make_list(strcat(Rule, " (", ToTime((T0 - coalesce(LastGood, LastRun)) / 1h), ")"), 4)
        | project O = 4, State = case(not(Monitored), "Info", N > 0, "Critical", "Healthy"), Check = "Analytics rules not running", Result = iff(Monitored, tostring(N), "No health records"), Details = strcat_array(L, ", ")),
    (Rules | where State in ("No data", "Partial data") | summarize N = count(), L = make_list(strcat(Rule, " (", strcat_array(Silent, ", "), ")"), 4)
        | project O = 5, State = case(not(Monitored), "Info", N > 0, "Warning", "Healthy"), Check = "Rules with missing data", Result = iff(Monitored, tostring(N), "No health records"), Details = strcat_array(L, ", ")),
    (Rules | where State == "Late data" | summarize N = count(), L = make_list(strcat(Rule, " (", Slow, ", ", Took(Worst * 1m), ")"), 4)
        | project O = 6, State = case(not(Monitored), "Info", N > 0, "Warning", "Healthy"), Check = "Rules with late data", Result = iff(Monitored, tostring(N), "No health records"), Details = strcat_array(L, ", "));
Checks
""",
            time=30,
        )
    )

    b.add(wb.tabs(b, "tabs", "Tab", [("data", "Tables"), ("hosts", "Hosts and appliances"), ("rules", "Analytics rules"), ("runs", "Connectors")]))

    states = [("Stopped", "redBright"), ("Below normal", "orange"), ("Above normal", "yellow"), ("Normal", "green")]
    b.add(
        wb.group(
            "data",
            [
                wb.honeycomb(
                    "data map",
                    CORE
                    + """
Tables
| where Total > 0.01
| extend Note = case(State == "Stopped", strcat("stopped ", ToTime(Quiet)), State in ("Below normal", "Above normal"), strcat(toint(100.0 * Today / Usual), "% of usual"), Today >= 1000, strcat(round(Today / 1000.0, 1), " GB/day"), strcat(round(Today, 1), " MB/day"))
| project Id = Table, Name = Table, Note, Area, State, Table
| order by Area asc
""",
                    centre="Name",
                    bottom="Note",
                    colour="State",
                    cases=states,
                    group="Area",
                    static=95,
                    title="Tables by area",
                    size=0,
                    time=30,
                    width=50,
                    export=[("Table", "Table", "")],
                ),
                wb.table(
                    "data table",
                    CORE
                    + """
let Use = Reads | mv-expand Table = Needs to typeof(string) | summarize Rules = dcount(Rule) by Table;
Tables
| join kind=leftouter Use on Table
| extend Order = case(State == "Stopped", 1, State == "Below normal", 2, State == "Above normal", 3, 4)
| order by Order asc, coalesce(Rules, 0) desc, Total desc
| project State, Table, Volume = iff(Usual > 0, round(100.0 * Today / Usual, 0), real(null)), Rules = coalesce(Rules, 0), Last, Silent = iff(Quiet >= 1, ToTime(Quiet), ""), ["Usual gap"] = iff(UsualGap < 1, "< 1 h", ToTime(UsualGap)), Late = iff(isnull(Late), "", Took(Late * 1m)), Daily = round(Total / Days / 1000.0, 2)
""",
                    [
                        wb.icons("State", [("Stopped", "4"), ("Below normal", "trenddown"), ("Above normal", "trendup")], default="success", width="17ch"),
                        wb.fmt("Table", wb.TXT, width="32ch"),
                        wb.fmt("Volume", wb.HEAT, width="16ch", palette="blue", lo=0, hi=300, unit=1, decimals=0),
                        wb.fmt("Rules", wb.BARUNDER, width="9ch", palette="purple", lo=0),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Silent", wb.TXT, width="12ch"),
                        wb.fmt("Usual gap", wb.TXT, width="12ch"),
                        wb.fmt("Late", wb.TXT, width="16ch"),
                        wb.fmt("Daily", wb.TXT),
                    ],
                    labels={
                        "State": "Status",
                        "Last": "Last record",
                        "Silent": "No data for",
                        "Volume": "Of usual volume",
                        "Late": "Ingestion delay",
                        "Daily": "GB per day",
                    },
                    title="Tables by status",
                    size=0,
                    time=30,
                    width=50,
                    excel=True,
                    export=[("Table", "Table", "")],
                ),
                wb.group(
                    "data detail",
                    [
                        wb.chart(
                            "data chart",
                            CORE
                            + """
let Shown = datetime({TimeRange:startISO});
union
    (Hours | where Table == "{Table}" and Hour > Shown | project Hour, Megabytes = Mb, Series = "Current"),
    (Hours | where Table == "{Table}" and Hour > Shown - 7d and Hour + 7d <= Newest | project Hour = Hour + 7d, Megabytes = Mb, Series = "Previous week")
| summarize Megabytes = sum(Megabytes) by Hour, Series
| order by Hour asc
""",
                            "linechart",
                            series=[("Current", "blue"), ("Previous week", "gray")],
                            title="{Table}: MB per hour",
                            size=0,
                            time=30,
                            width=60,
                        ),
                        wb.table(
                            "data rules",
                            CORE
                            + """
Rules
| join kind=inner (Reads | mv-expand Table = Needs to typeof(string) | where Table == "{Table}" | distinct Rule) on Rule
| project State, Rule, Frequency = Took(Every), Lookback = Took(Look)
| order by Rule asc
""",
                            [
                                wb.icons(
                                    "State",
                                    [("Healthy", "success"), ("Late data", "2"), ("Partial data", "2"), ("Not evaluated", "question")],
                                    default="4",
                                    width="17ch",
                                ),
                                wb.fmt("Rule", wb.TXT, width="42ch"),
                                wb.fmt("Frequency", wb.TXT, width="12ch"),
                                wb.fmt("Lookback", wb.TXT),
                            ],
                            labels={"State": "Status"},
                            title="Analytics rules that read {Table}",
                            size=0,
                            time=90,
                            width=40,
                            nodata="No active rule with a known query reads this table.",
                            nodata_style=4,
                        ),
                    ],
                    visible=wb.when("Table", "", "isNotEqualTo"),
                    border=True,
                    margin="8px 0",
                ),
            ],
            visible=wb.when("Tab", "data"),
        )
    )

    b.add(
        wb.group(
            "hosts",
            [
                wb.table(
                    "hosts table",
                    CORE
                    + HOSTS
                    + """
let Trend = Senders | make-series Trend = sum(Records) default=0 on Hour from bin(T0, 1h) - 7d to bin(T0, 1h) step 6h by Table, Sender, Product;
Hosts
| join kind=leftouter Trend on Table, Sender, Product
| order by State desc, Silent desc, Records desc
| project State, Sender, Product, Table, Silent = iff(Silent >= 1, ToTime(Silent), ""), Last, Records, Trend
""",
                    [
                        wb.icons("State", [("Stopped", "4")], default="success", width="14ch"),
                        wb.fmt("Sender", wb.TXT, width="28ch"),
                        wb.fmt("Product", wb.TXT, width="32ch"),
                        wb.fmt("Table", wb.TXT, width="24ch"),
                        wb.fmt("Silent", wb.TXT, width="14ch"),
                        wb.fmt("Last", wb.DATE, width="20ch"),
                        wb.fmt("Records", wb.BARUNDER, width="16ch", palette="blue", lo=0),
                        wb.fmt("Trend", wb.SPARKAREA, palette="blue", lo=0),
                    ],
                    labels={"State": "Status", "Sender": "Host or appliance", "Silent": "No data for", "Last": "Last record", "Records": "Records, 7 days"},
                    title="Hosts and appliances, last 7 days",
                    size=0,
                    time=7,
                    excel=True,
                    rows=1000,
                    nodata="No records from hosts or appliances in the last 7 days.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "hosts"),
        )
    )

    b.add(
        wb.group(
            "rules",
            [
                wb.table(
                    "rules table",
                    CORE
                    + """
let Up5 = (t:timespan) { Took(ceiling(t / 5m) * 5m) };
let Short = (t:timespan) { iff(t >= 1h, strcat(toint(t / 1h), "h"), strcat(toint(t / 1m), "m")) };
Rules
| extend Order = case(State == "Failing", 1, State == "Not running", 2, State == "No data", 3, State == "Partial data", 4, State == "Late data", 5, State == "Not evaluated", 6, 7)
| extend Reason = case(
    State == "Failing", strcat(Some(Failed, "failed run", "failed runs"), ". ", coalesce(Description, Reason)),
    State == "Not running", strcat("No runs. Frequency was ", Took(Every), ". Disabled, deleted or auto-disabled."),
    State in ("No data", "Partial data"), strcat("No records in ", strcat_array(Silent, ", "), "."),
    State == "Late data", strcat(Slow, " delay ", Took(Worst * 1m), ", lookback ", Took(Look), ", frequency ", Took(Every), "."),
    State == "Not evaluated", "Query not found in alerts or the audit log.",
    ""),
    Fix = case(
    State == "Failing", "Run the query in Logs and correct it.",
    State == "Not running", "Enable the rule or delete it.",
    State == "No data", "Restore the data source or disable the rule.",
    State == "Partial data", "Restore the data source.",
    State == "Late data", strcat("Set the lookback to ", Up5(Every + Worst * 1m), " and add | where ingestion_time() > ago(", Short(Every), ")"),
    "")
| order by Order asc, LastGood asc
| project State, Rule, Reason, ["Down for"] = iff(Order <= 2, Took(T0 - coalesce(LastGood, LastRun)), ""), Fix, ["Last successful run"] = LastGood
""",
                    [
                        wb.icons(
                            "State",
                            [
                                ("Failing", "4"),
                                ("Not running", "Stopped"),
                                ("No data", "4"),
                                ("Partial data", "2"),
                                ("Late data", "2"),
                                ("Not evaluated", "question"),
                            ],
                            default="success",
                            width="17ch",
                        ),
                        wb.fmt("Rule", wb.TXT, width="40ch"),
                        wb.fmt("Reason", wb.TXT, width="66ch"),
                        wb.fmt("Down for", wb.TXT, width="13ch"),
                        wb.fmt("Fix", wb.TXT, width="66ch"),
                        wb.fmt("Last successful run", wb.DATE),
                    ],
                    labels={"State": "Status"},
                    title="Analytics rules by status",
                    size=0,
                    time=90,
                    excel=True,
                    nodata="No rule runs recorded. Requires auditing and health monitoring in Sentinel settings.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "rules"),
        )
    )

    b.add(
        wb.group(
            "runs",
            [
                wb.table(
                    "runs table",
                    CORE
                    + CONNECTORS
                    + """
Connectors
| extend Order = case(State == "Failing", 1, State == "Partial", 2, 3)
| order by Order asc, Failed desc
| project State, Name, Kind, Rate = round(100.0 * (Runs - Failed) / Runs, 1), Failed, Since = iff(State == "Healthy", "", Took(T0 - LastGood)), Why = iff(State == "Healthy", "", coalesce(Description, Reason)), Last = TimeGenerated
""",
                    [
                        wb.icons("State", [("Failing", "4"), ("Partial", "2")], default="success", width="13ch"),
                        wb.fmt("Name", wb.TXT, width="34ch"),
                        wb.fmt("Kind", wb.TXT, width="30ch"),
                        wb.fmt("Rate", wb.HEAT, width="14ch", palette="redGreen", lo=80, hi=100, unit=1),
                        wb.fmt("Failed", wb.TXT, width="10ch"),
                        wb.fmt("Since", wb.TXT, width="13ch"),
                        wb.fmt("Why", wb.TXT, width="60ch"),
                        wb.fmt("Last", wb.DATE),
                    ],
                    labels={
                        "State": "Status",
                        "Name": "Connector",
                        "Kind": "Type",
                        "Rate": "Success rate",
                        "Since": "Failing for",
                        "Why": "Reason",
                        "Last": "Last event",
                    },
                    title="Data connectors, last 30 days",
                    size=1,
                    time=30,
                    excel=True,
                    width=65,
                    nodata="No connector health records. Requires auditing and health monitoring in Sentinel settings.",
                    nodata_style=4,
                ),
                wb.chart(
                    "runs chart",
                    CORE
                    + """
SentinelHealth
| where TimeGenerated > datetime({TimeRange:startISO}) and SentinelResourceType =~ "Data connector" and Status !in~ ("Success", "Informational")
| summarize Failures = count() by Day = bin(TimeGenerated, 1d), Connector = SentinelResourceName
""",
                    "barchart",
                    title="Connector failures per day",
                    size=1,
                    time=30,
                    unit=17,
                    width=35,
                    nodata="No failures in the selected range.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "runs"),
        )
    )
    return b
