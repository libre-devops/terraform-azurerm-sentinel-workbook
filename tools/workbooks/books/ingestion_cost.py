import data as w
import wb
from common import PRE, D, header, live, sample, summary
from feeds import RULE_TEXT

ABOUT = """
### Definitions
- **Period**: complete days, without today.
- **Cost**: billable volume multiplied by the price per GB and the discount of the commitment tier. 1 GB is 10⁹ bytes. Taxes, retention, search jobs and negotiated discounts are not included.
- **Tier discounts**: ratio of the list prices in East US, December 2026. Basic plan 23% and data lake tier 3.5% of the pay-as-you-go price.
- **Rules**: analytics rules whose query names the table, from alerts and the audit log.
- **Queries**: queries that name the table, from **LAQueryLogs**. Empty when query auditing is off.
- **Data lake tier**: suggested for tables that no known rule reads. Hunting queries, UEBA and workbooks can also depend on a table; check before changing its tier.
- **Data grant**: 5 MB per user and day for Microsoft 365 E5, A5, F5 and G5. Covers Microsoft Entra ID and Defender tables.

Filtering with a transformation has no processing charge on workspaces with Microsoft Sentinel.
"""

READS = [
    ("Usage", "Volume per table and day", "Created with the workspace"),
    ("LAQueryLogs", "Queries per table", "Workspace diagnostic settings, category Audit"),
    ("SecurityAlert", "Tables used by rules with alerts", "Enable analytics rules"),
    ("SentinelAudit", "Tables used by changed rules", "Sentinel settings, Auditing and health monitoring"),
]

ELIGIBLE = [
    "SigninLogs",
    "AuditLogs",
    "AADNonInteractiveUserSignInLogs",
    "AADServicePrincipalSignInLogs",
    "AADManagedIdentitySignInLogs",
    "AADProvisioningLogs",
    "ADFSSignInLogs",
    "McasShadowItReporting",
    "DeviceEvents",
    "DeviceFileEvents",
    "DeviceImageLoadEvents",
    "DeviceInfo",
    "DeviceLogonEvents",
    "DeviceNetworkEvents",
    "DeviceNetworkInfo",
    "DeviceProcessEvents",
    "DeviceRegistryEvents",
    "DeviceFileCertificateInfo",
    "DynamicEventCollection",
    "CloudAppEvents",
    "EmailAttachmentInfo",
    "EmailEvents",
    "EmailPostDeliveryEvents",
    "EmailUrlInfo",
    "IdentityLogonEvents",
    "IdentityQueryEvents",
    "IdentityDirectoryEvents",
    "AlertEvidence",
]
# Tables Sentinel itself works with.
CORE_TABLES = [
    "SecurityAlert",
    "SecurityIncident",
    "ThreatIntelIndicators",
    "ThreatIntelObjects",
    "IdentityInfo",
    "BehaviorAnalytics",
    "UserPeerAnalytics",
    "Anomalies",
    "Watchlist",
    "SentinelHealth",
    "SentinelAudit",
    "Heartbeat",
    "Usage",
    "Operation",
    "LAQueryLogs",
]
UEBA = ["SigninLogs", "AuditLogs", "AzureActivity", "SecurityEvent"]
TIERS = [
    (0, 1.0),
    (50, 0.75),
    (100, 0.6884),
    (200, 0.6372),
    (300, 0.6202),
    (400, 0.6031),
    (500, 0.5884),
    (1000, 0.5767),
    (2000, 0.5581),
    (5000, 0.5372),
    (10000, 0.5172),
    (25000, 0.4972),
    (50000, 0.4772),
]

SAMPLE = """
let LAQueryLogs = datatable(TimeGenerated:datetime, AADEmail:string, RequestClientApp:string, QueryText:string)[
    datetime(2026-01-01), "noor.malik@example.com", "M365D_AdvancedHunting", "DeviceNetworkEvents | where RemoteIP == '198.51.100.23'", datetime(2026-01-01), "amelia.stone@example.com", "M365D_AdvancedHunting", "DeviceFileEvents | where FileName endswith '.ps1'",
    datetime(2026-01-01), "jonas.berg@example.com", "AppAnalytics", "AzureDiagnostics | where Category == 'AuditEvent'", datetime(2026-01-01), "diego.luna@example.com", "AppAnalytics", "Syslog | where Facility == 'auth'", datetime(2026-01-01), "noor.malik@example.com", "AppAnalytics", "SigninLogs | where ResultType != 0"]
    | serialize | extend TimeGenerated = T0 - row_number() * 5h;
let RuleText = datatable(Rule:string, Query:string)[
    "Rare process on a server", "DeviceProcessEvents | join SecurityEvent | where EventID == 4688", "Impossible travel", "SigninLogs", "Brute force against RDP", "SecurityEvent | where EventID == 4625 and LogonType == 10",
    "Password spray against many accounts", "SigninLogs | union AADNonInteractiveUserSignInLogs", "Inbox rule hides or forwards mail", "OfficeActivity | where Operation has 'InboxRule'", "Connection to a known bad address", "CommonSecurityLog | where DeviceAction != 'deny' | join ThreatIntelIndicators",
    "Privileged role assigned outside PIM", "AuditLogs", "New local administrator on a device", "DeviceEvents", "Backup service started", "SecurityEvent | where EventID == 4663 and ObjectName has 'ntds.dit'"];
let SampleValues = datatable(Table:string, Field:string, Value:string, Type:string, Share:real, Distinct:long)[
    "SecurityEvent", "EventID", "5156", "long", 34.2, 48, "SecurityEvent", "EventID", "4663", "long", 22.8, 48, "SecurityEvent", "Process", "backup-agent.exe", "string", 19.3, 96, "SecurityEvent", "EventID", "4624", "long", 11.5, 48, "SecurityEvent", "EventID", "4688", "long", 9.4, 48, "SecurityEvent", "Computer", "dc-01", "string", 28.1, 6,
    "CommonSecurityLog", "Activity", "TRAFFIC", "string", 71.2, 9, "CommonSecurityLog", "DeviceAction", "allow", "string", 63.4, 7, "CommonSecurityLog", "DeviceProduct", "NSSWeblog", "string", 41.6, 2, "CommonSecurityLog", "DestinationPort", "443", "int", 39.0, 180, "CommonSecurityLog", "DeviceEventClassID", "end", "string", 58.1, 12,
    "AADNonInteractiveUserSignInLogs", "ResultType", "0", "string", 91.0, 24, "AADNonInteractiveUserSignInLogs", "ResourceDisplayName", "Microsoft Graph", "string", 38.4, 60, "AADNonInteractiveUserSignInLogs", "AppDisplayName", "Microsoft Office", "string", 29.7, 88,
    "ContainerLogV2", "PodNamespace", "kube-system", "string", 48.7, 14, "ContainerLogV2", "ContainerName", "debug-proxy", "string", 41.0, 40, "ContainerLogV2", "LogSource", "stdout", "string", 82.3, 2,
    "AzureDiagnostics", "Category", "kube-audit", "string", 52.6, 11, "AzureDiagnostics", "Category", "SQLSecurityAuditEvents", "string", 21.4, 11, "AzureDiagnostics", "ResourceProvider", "MICROSOFT.CONTAINERSERVICE", "string", 57.0, 5];
let SampleFields = datatable(Table:string, Field:string, Share:real)[
    "SecurityEvent", "EventData", 31.4, "SecurityEvent", "Activity", 8.6, "SecurityEvent", "TargetLogonGuid", 3.1, "CommonSecurityLog", "AdditionalExtensions", 46.0, "CommonSecurityLog", "RequestURL", 9.7, "CommonSecurityLog", "OriginalLogSeverity", 2.0,
    "AADNonInteractiveUserSignInLogs", "ConditionalAccessPolicies", 57.3, "AADNonInteractiveUserSignInLogs", "AuthenticationProcessingDetails", 7.2, "AADNonInteractiveUserSignInLogs", "DeviceDetail", 5.1, "ContainerLogV2", "LogMessage", 64.0, "ContainerLogV2", "KubernetesMetadata", 21.5, "AzureDiagnostics", "log_s", 61.3, "AzureDiagnostics", "stream_s", 1.2];
"""


def kql_list(xs):
    return "dynamic([" + ", ".join(f'"{x}"' for x in xs) + "])"


CORE = (
    PRE
    + """
let Start = startofday(datetime({TimeRange:startISO}));
let End = startofday(datetime({TimeRange:endISO}));
let Length = End - Start;
let Price = iff(todouble("{Price}") > 0, todouble("{Price}"), 4.3);
let Money = (x:real) { strcat("{Currency}", Thousands(tolong(round(x, 0)))) };
let Cents = (x:real) { strcat("{Currency}", tostring(tolong(round(x * 100)) / 100), ".", substring(tostring(100 + tolong(round(x * 100)) % 100), 1, 2)) };
let Tiers = datatable(Tier:long, Factor:real)["""
    + ", ".join(f"{t}, {f}" for t, f in TIERS)
    + """];
let Level = coalesce(tolong(iff("{Tier}" == "auto", "{TierNow}", "{Tier}")), 0);
let PerGb = Price * coalesce(toscalar(Tiers | where Tier <= Level | top 1 by Tier desc | project Factor), 1.0);
let Eligible = """
    + kql_list(ELIGIBLE)
    + """;
let Grant = coalesce(tolong("{Users}"), 0) * 0.005;
let Daily = Usage
    | where TimeGenerated >= Start - Length and TimeGenerated < End
    | summarize Gb = sum(Quantity) / 1000.0, Paid = sumif(Quantity, IsBillable) / 1000.0, Plan = take_any(Plan) by Table = DataType, Day = startofday(TimeGenerated)
    | extend Now = Day >= Start, Plan = iff(isempty(Plan), "Analytics", Plan);
let Bill = materialize(Daily
    | join kind=leftouter (Daily | where Table in (Eligible) | summarize Total = sum(Paid) by Day) on Day
    | extend Covered = iff(Table in (Eligible) and Total > 0, Paid * min_of(1.0, Grant / Total), 0.0)
    | extend Rate = case(Plan =~ "Basic", Price * 0.23, Plan in~ ("Auxiliary", "Lake", "DataLake"), Price * 0.035, PerGb)
    | project Table, Day, Now, Plan, Gb, Paid, Covered, Rate, Cost = (Paid - Covered) * Rate);
let Whole = max_of(toscalar(Bill | where Now | summarize dcount(Day)), 1);
let Past = toscalar(Bill | where not(Now) | summarize dcount(Day));
let Compare = Past >= Whole * 0.75;
"""
)

USE = (
    """
let Seen = toscalar(Bill | summarize make_set(Table, 2000));
let Use = RuleText
    | extend Needs = set_intersect(extract_all(@"\\b([A-Z][A-Za-z0-9_]{3,60})\\b", replace_regex(Query, @"//[^\\n]*", "")), Seen)
    | mv-expand Table = Needs to typeof(string)
    | summarize Rules = dcount(Rule), RuleNames = make_set(Rule, 5) by Table;
let Asked = LAQueryLogs
    | where TimeGenerated > T0 - 30d
    | summarize Times = count(), Who = make_set(AADEmail, 20) by QueryText
    | extend Needs = set_intersect(extract_all(@"\\b([A-Z][A-Za-z0-9_]{3,60})\\b", QueryText), Seen)
    | mv-expand Table = Needs to typeof(string)
    | summarize Queries = sum(Times) by Table;
let Audited = toscalar(LAQueryLogs | where TimeGenerated > T0 - 30d | take 1 | count) > 0;
let Tables = materialize(Bill
    | summarize Gb = sumif(Gb, Now), Paid = sumif(Paid, Now), Cost = sumif(Cost, Now), Covered = sumif(Covered, Now), Before = sumif(Gb, not(Now)), Plan = take_any(Plan), Rate = max(Rate) by Table
    | where Gb > 0
    | join kind=leftouter Use on Table
    | join kind=leftouter Asked on Table
    | extend Rules = coalesce(Rules, 0), Month = Cost / Whole * 30
    | extend Advice = case(
        Paid == 0, "Free",
        Table in ("""
    + kql_list(CORE_TABLES)
    + """), "Keep",
        Plan !~ "Analytics", strcat(Plan, " plan"),
        Rules > 0, "Keep",
        Table in ("""
    + kql_list(UEBA)
    + """), "Keep, UEBA source",
        "Data lake tier")
    | extend Saving = iff(Advice == "Data lake tier", Month * (1.0 - Price * 0.035 / Rate), 0.0));
"""
)


def build():
    b = wb.Book("Ingestion cost")
    header(
        b,
        "Ingestion cost",
        "Billable volume and cost per table, tables without rules, volume reduction and commitment tiers.",
        (30 * D, [7 * D, 14 * D, 30 * D, 45 * D]),
        ABOUT,
        READS,
        live(["Usage", "LAQueryLogs", "SecurityAlert", "SentinelAudit"], RULE_TEXT),
        sample(w.INCIDENTS, w.USAGE.replace("- 35d", "- 62d"), SAMPLE),
        time_label="Period",
        multi=False,
        extra=[
            wb.p_text(b, "Currency", "Currency", "$", desc="Symbol shown before amounts."),
            wb.p_text(
                b,
                "Price",
                "Price per GB",
                "4.30",
                desc="Pay-as-you-go price for the Analytics tier in your region. List price in December 2026: 4.30 USD in East US, 4.10 GBP in UK South.",
                rules=[{"regExp": r"^[0-9]+(\.[0-9]+)?$", "match": True, "message": "Number, for example 4.30"}],
            ),
            wb.p_static(
                b,
                "Tier",
                "Commitment tier",
                [("auto", "Workspace setting"), ("0", "Pay-as-you-go")] + [(str(t), f"{t:,} GB per day") for t, _ in TIERS[1:]],
                "auto",
                kind=2,
            ),
            wb.p_text(
                b,
                "Users",
                "Microsoft 365 E5 users",
                "0",
                desc="Number of licensed users, for the data grant of 5 MB per user and day.",
                rules=[{"regExp": "^[0-9]+$", "match": True, "message": "Whole number"}],
            ),
        ],
        after=[
            wb.p_graph(
                b,
                "TierNow",
                "resources\n| where type =~ 'microsoft.operationalinsights/workspaces' and id =~ '{Workspace}'\n| project Level = tostring(coalesce(toint(properties.sku.capacityReservationLevel), 0))",
            )
        ],
    )
    b.add(
        summary(
            "summary",
            CORE
            + USE
            + """
let Total = toscalar(Bill | summarize bag_pack("Gb", sumif(Paid, Now), "Free", sumif(Gb - Paid, Now), "Before", sumif(Paid, not(Now)), "Cost", sumif(Cost, Now), "Covered", sumif(Covered, Now), "Eligible", sumif(Paid, Now and Table in (Eligible)), "Other", sumif(Cost, Now and Plan !~ "Analytics")));
let PerDay = todouble(Total.Gb) / Whole;
let ByDay = Bill | where Now and Plan =~ "Analytics" | summarize Use = sum(Paid - Covered) by Day | extend K = 1;
let Options = Tiers | extend K = 1 | join kind=inner ByDay on K | summarize Month = avg(iff(Tier == 0, Use * Price, max_of(todouble(Tier), Use) * Price * Factor)) * 30 by Tier;
let Best = toscalar(Options | top 1 by Month asc | project bag_pack("Tier", Tier, "Month", Month));
let Mine = toscalar(Options | where Tier == Level | project Month);
let Checks = union
    (print O = 1, State = "Info", Check = "Billable volume", Result = strcat(round(PerDay, 1), " GB per day"), Details = strcat(round(todouble(Total.Gb) / 1000, 2), " TB in ", Whole, " days, ", round(todouble(Total.Free), 1), " GB free", iff(Compare and todouble(Total.Before) > 0, strcat(". Change against the previous period: ", iff(PerDay * Past >= todouble(Total.Before), "+", ""), toint(round(100.0 * (PerDay * Past - todouble(Total.Before)) / todouble(Total.Before), 0)), "%"), ""))),
    (print O = 2, State = "Info", Check = "Cost, 30 days", Result = Money(coalesce(Mine, 0.0) + todouble(Total.Other) / Whole * 30), Details = strcat(iff(Level == 0, "Pay-as-you-go", strcat(Level, " GB commitment tier")), ", ", Cents(PerGb), " per GB")),
    (print Tier = tolong(Best.Tier), Month = todouble(Best.Month) | extend Saves = Mine - Month
        | project O = 3, State = iff(Saves > 0.03 * Mine, "Warning", "Healthy"), Check = "Commitment tier", Result = iff(Saves > 0.03 * Mine, strcat(iff(Tier == 0, "Pay-as-you-go", strcat(Tier, " GB per day")), " is cheaper"), "Current tier is the cheapest"), Details = iff(Saves > 0.03 * Mine, strcat("Saves ", Money(Saves), " per month"), "")),
    (Tables | where Advice == "Data lake tier" and Month > 0 | order by Month desc | summarize N = count(), Sum = sum(Saving), L = make_list(Table, 4)
        | project O = 4, State = iff(N > 0, "Warning", "Healthy"), Check = "Tables without a rule", Result = iff(N == 0, "None", strcat(Some(N, "table", "tables"), ", up to ", Money(Sum), " per month")), Details = strcat_array(L, ", ")),
    (Tables | where Compare and Before > 0 | extend Was = Before / Past * Whole | extend Up = (Gb - Was) / Whole | top 1 by Up desc | where Up > 0.1
        | project O = 5, State = iff(Gb > 1.5 * Was, "Warning", "Info"), Check = "Largest increase", Result = strcat(Table, " +", toint(round(100.0 * (Gb - Was) / Was, 0)), "%"), Details = strcat("+", round(Up, 1), " GB per day, ", Money(Up * 30 * Rate), " per month")),
    (print Can = todouble(Total.Eligible) / Whole, Got = todouble(Total.Covered) / Whole
        | project O = 6, State = "Info", Check = "Microsoft 365 data grant", Result = iff(Grant == 0, "Users not set", strcat(round(Got, 1), " of ", round(Grant, 1), " GB per day used")), Details = strcat(round(Can, 1), " GB per day eligible", iff(Grant > 0, strcat(", saves ", Money(Got * 30 * PerGb), " per month"), "")));
Checks
""",
        )
    )

    b.add(wb.tabs(b, "tabs", "Tab", [("tables", "Tables"), ("reduce", "Volume reduction"), ("trend", "Trend and spikes"), ("tier", "Commitment tiers")]))

    b.add(
        wb.group(
            "tables",
            [
                wb.table(
                    "tables table",
                    CORE
                    + USE
                    + """
let Trend = Bill | where Now | make-series Trend = sum(Gb) default=0 on Day from Start to End step 1d by Table;
let All = toscalar(Tables | summarize sum(Cost));
Tables
| join kind=leftouter Trend on Table
| order by Cost desc, Gb desc
| serialize
| extend Running = 100.0 * row_cumsum(Cost) / All
| project Table, Plan, Daily = round(Gb / Whole, 2), Trend, Month = round(Month, 0), Running = round(Running, 0), Rules, Queries = iff(Audited, tostring(coalesce(Queries, 0)), ""), Advice, Saving = iff(Saving > 0, Money(Saving), "")
""",
                    [
                        wb.fmt("Table", wb.TXT, width="34ch"),
                        wb.fmt("Plan", wb.TXT, width="12ch"),
                        wb.fmt("Daily", wb.BARUNDER, width="13ch", palette="blue", lo=0),
                        wb.fmt("Trend", wb.SPARKAREA, width="18ch", palette="blue", lo=0),
                        wb.fmt("Month", wb.HEAT, width="17ch", palette="orange", lo=0),
                        wb.fmt("Running", wb.HEAT, width="13ch", palette="gray", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Rules", wb.BARUNDER, width="9ch", palette="purple", lo=0),
                        wb.fmt("Queries", wb.TXT, width="17ch"),
                        wb.icons("Advice", [("Data lake tier", "Important"), ("Free", "success")], default="Blank", width="24ch"),
                        wb.fmt("Saving", wb.TXT),
                    ],
                    labels={
                        "Daily": "GB per day",
                        "Month": "Cost per month",
                        "Running": "Cumulative",
                        "Queries": "Queries, 30 days",
                        "Advice": "Suggestion",
                        "Saving": "Saving per month",
                    },
                    title="Tables by cost",
                    size=0,
                    excel=True,
                    rows=1000,
                    export=[("Table", "Table", "")],
                ),
                wb.chart(
                    "tables chart",
                    CORE
                    + """
let Top = toscalar(Bill | where Now | summarize C = sum(Gb) by Table | top 9 by C desc | summarize make_list(Table));
Bill | where Now | summarize Gb = sum(Gb) by Day, Table = iff(Table in (Top), Table, "Other")
""",
                    "barchart",
                    title="GB per day by table",
                    size=0,
                    unit=17,
                ),
            ],
            visible=wb.when("Tab", "tables"),
        )
    )

    pick = [
        wb.fmt("Field", wb.TXT, width="26ch"),
        wb.fmt("Value", wb.TXT, width="42ch"),
        wb.fmt("Share", wb.BARUNDER, width="13ch", palette="orange", lo=0, unit=1),
        wb.fmt("Saving", wb.TXT, width="17ch"),
        wb.icons("Rules", [("", "Blank")], default="Important", width="42ch"),
        wb.fmt("Type", wb.HIDDEN),
    ]
    names = {"Field": "Column", "Share": "Of volume", "Saving": "Cost per month", "Rules": "Rules that name the value"}
    sizes = {k: v for k, v in names.items() if k != "Rules"}
    tail = """
let Table30 = toscalar(Bill | where Now and Table == "{Reduce}" | summarize sum(Cost)) / Whole * 30;
let Naming = RuleText | where Query has "{Reduce}" | project Rule, Query;
"""
    ends = """
| extend K = 1
| join kind=leftouter (Naming | extend K = 1) on K
| summarize Rules = make_set_if(Rule, Query has Value, 4) by Field, Value, Type, Share
| order by Share desc
| project Field, Value, Share, Saving = Money(Table30 * Share / 100), Rules = strcat_array(Rules, ", "), Type
"""
    b.add(
        wb.group(
            "reduce",
            [
                wb.params(
                    "reduce settings",
                    [
                        wb.p_query(
                            b,
                            "Reduce",
                            "Table",
                            CORE
                            + """
Bill | where Now | summarize Cost = sum(Cost), Gb = sum(Gb) by Table | where Gb > 0 | order by Cost desc | serialize | extend N = row_number()
| project value = Table, label = strcat(Table, " (", round(Gb / Whole, 1), " GB per day)"), selected = N == 1
""",
                            desc="Table to analyze.",
                        )
                    ],
                ),
                wb.table(
                    "reduce values",
                    CORE
                    + tail
                    + """
let Rows = materialize({Reduce} | where TimeGenerated > T0 - 1d | sample 4000 | extend Size = _BilledSize | extend Bag = pack_all() | project Size, Bag);
let All = toscalar(Rows | summarize sum(Size));
let Values = Rows
    | mv-expand kind=array Pair = Bag
    | extend Field = tostring(Pair[0]), Value = tostring(Pair[1]), Type = gettype(Pair[1])
    | where Field !in ("Size", "TenantId", "TimeGenerated", "Type", "SourceSystem") and Type in ("string", "long", "int", "real", "bool") and strlen(Value) between (1 .. 120)
    | summarize Bytes = sum(Size), Type = take_any(Type) by Field, Value;
Values
| join kind=inner (Values | summarize Distinct = count() by Field) on Field
| where Distinct between (2 .. 200)
| extend Share = round(100.0 * Bytes / All, 1)
| where Share >= 3
| top 40 by Share desc"""
                    + ends,
                    pick,
                    labels=names,
                    title="{Reduce}: values by share of volume, sample of 4,000 records",
                    size=0,
                    width=60,
                    excel=True,
                    export=[("Field", "Field", ""), ("Value", "Value", ""), ("Type", "Kind", "")],
                    visible=[wb.when("Data", "sample", "isNotEqualTo"), wb.when("Reduce", "", "isNotEqualTo")],
                    nodata="No records in the last 24 hours.",
                ),
                wb.table(
                    "reduce values sample",
                    CORE
                    + tail
                    + """
SampleValues | where Table == "{Reduce}" """
                    + ends,
                    pick,
                    labels=names,
                    title="{Reduce}: values by share of volume, sample of 4,000 records",
                    size=0,
                    width=60,
                    excel=True,
                    export=[("Field", "Field", ""), ("Value", "Value", ""), ("Type", "Kind", "")],
                    visible=wb.when("Data", "sample"),
                    nodata="The sample data has values for CommonSecurityLog, SecurityEvent, AADNonInteractiveUserSignInLogs, AzureDiagnostics and ContainerLogV2.",
                    nodata_style=4,
                ),
                wb.table(
                    "reduce columns",
                    CORE
                    + tail
                    + """
let Rows = {Reduce} | where TimeGenerated > T0 - 1d | sample 4000 | extend Bag = pack_all() | project Bag;
let Sizes = materialize(Rows | mv-expand kind=array Pair = Bag | summarize Chars = sum(strlen(tostring(Pair[1]))) by Field = tostring(Pair[0]));
let All = toscalar(Sizes | summarize sum(Chars));
Sizes
| extend Share = round(100.0 * Chars / All, 1)
| where Share >= 2 and Field !in ("TimeGenerated", "TenantId", "Type")
| top 20 by Share desc
| project Field, Share, Saving = Money(Table30 * Share / 100)
""",
                    [
                        wb.fmt("Field", wb.TXT, width="38ch"),
                        wb.fmt("Share", wb.BARUNDER, width="13ch", palette="purple", lo=0, unit=1),
                        wb.fmt("Saving", wb.TXT),
                    ],
                    labels=sizes,
                    title="{Reduce}: columns by size",
                    size=0,
                    width=40,
                    export=[("Field", "Drop", "")],
                    visible=[wb.when("Data", "sample", "isNotEqualTo"), wb.when("Reduce", "", "isNotEqualTo")],
                    filter_=False,
                ),
                wb.table(
                    "reduce columns sample",
                    CORE
                    + tail
                    + """
SampleFields | where Table == "{Reduce}" | order by Share desc | project Field, Share, Saving = Money(Table30 * Share / 100)
""",
                    [
                        wb.fmt("Field", wb.TXT, width="38ch"),
                        wb.fmt("Share", wb.BARUNDER, width="13ch", palette="purple", lo=0, unit=1),
                        wb.fmt("Saving", wb.TXT),
                    ],
                    labels=sizes,
                    title="{Reduce}: columns by size",
                    size=0,
                    width=40,
                    export=[("Field", "Drop", "")],
                    visible=wb.when("Data", "sample"),
                    filter_=False,
                    nodata="No sample data for this table.",
                    nodata_style=4,
                ),
                wb.card(
                    "reduce text",
                    """
print Text = strcat("source",
    iff(isempty("{Value:escapejson}"), "", strcat("\\n| where not({Field} == ", iff("{Kind}" in ("long", "int", "real", "bool"), "{Value:escapejson}", strcat("\\"", "{Value:escapejson}", "\\"")), ")")),
    iff(isempty("{Drop}"), "", "\\n| project-away {Drop}"))
""",
                    style="editor",
                    title="Transformation for {Reduce}",
                    time=1,
                    width=60,
                ),
                wb.text(
                    "reduce how",
                    "Select a value to exclude records and a column to remove it.\n\nApply the text as **transformKql** in the data collection rule, or in the workspace under **Tables**, **Create transformation**. Do not exclude values that a rule names. Check that no rule, workbook or hunting query uses a column before you remove it.",
                    style="info",
                    width=40,
                ),
            ],
            visible=wb.when("Tab", "reduce"),
        )
    )

    b.add(
        wb.group(
            "trend",
            [
                wb.chart(
                    "trend chart",
                    CORE
                    + """
let Days = Bill | summarize Cost = sum(Cost) by Day;
union
    (Days | where Day >= Start | project Day, Series = "Current", Cost),
    (Days | where Day < Start | project Day = Day + Length, Series = "Previous period", Cost),
    (Days
        | make-series Cost = sum(Cost) default=0 on Day from toscalar(Days | summarize min(Day)) to End + 14d step 1d
        | extend Cost = series_decompose_forecast(Cost, 14, 7, "linefit")
        | mv-expand Day to typeof(datetime), Cost to typeof(real)
        | where Day >= End
        | project Day, Series = "Forecast", Cost)
""",
                    "linechart",
                    series=[("Current", "blue"), ("Previous period", "gray"), ("Forecast", "orange")],
                    title="Cost per day with a 14-day forecast",
                    size=0,
                    unit=17,
                ),
                wb.table(
                    "trend spikes",
                    CORE
                    + """
let Series = Bill
    | make-series Gb = sum(Gb) default=0 on Day from max_of(startofday(Start - Length), toscalar(Bill | summarize min(Day))) to End step 1d by Table
    | extend (Flag, Score, Usual) = series_decompose_anomalies(Gb, 2.5, 7, "linefit")
    | mv-expand Day to typeof(datetime), Gb to typeof(real), Flag to typeof(int), Usual to typeof(real);
Series
| where Flag != 0 and Day >= Start and abs(Gb - Usual) > 1.0
| join kind=leftouter (Bill | summarize Rate = max(Rate) by Table) on Table
| order by Day desc, abs(Gb - Usual) desc
| project Kind = iff(Flag > 0, "Increase", "Decrease"), Table, Day, Gb = round(Gb, 1), Usual = round(max_of(Usual, 0.0), 1), Extra = iff(Flag > 0, Money((Gb - Usual) * Rate), "")
""",
                    [
                        wb.icons("Kind", [("Increase", "trendup"), ("Decrease", "trenddown")], width="14ch"),
                        wb.fmt("Table", wb.TXT, width="34ch"),
                        wb.fmt("Day", wb.DATE, width="20ch"),
                        wb.fmt("Gb", wb.BARUNDER, width="12ch", palette="orange", lo=0),
                        wb.fmt("Usual", wb.TXT, width="14ch"),
                        wb.fmt("Extra", wb.TXT),
                    ],
                    labels={"Kind": "Change", "Gb": "GB", "Usual": "Expected GB", "Extra": "Additional cost"},
                    title="Days outside the expected volume",
                    size=0,
                    width=55,
                    excel=True,
                    nodata="No unusual days in the period.",
                    nodata_style=3,
                ),
                wb.table(
                    "trend growth",
                    CORE
                    + """
Bill
| summarize Gb = sumif(Gb, Now), Before = sumif(Gb, not(Now)), Rate = max(Rate) by Table
| where Compare
| extend Before = Before / Past, Gb = Gb / Whole
| extend Change = Gb - Before
| where abs(Change) > 0.05
| order by abs(Change) desc
| project Table, Before = round(Before, 1), Now = round(Gb, 1), Change = round(Change, 1), Percent = iff(Before > 0, round(100.0 * (Gb - Before) / Before, 0), real(null)), Month = strcat(iff(Change < 0, "-", "+"), Money(abs(Change) * 30 * Rate))
""",
                    [
                        wb.fmt("Table", wb.TXT, width="34ch"),
                        wb.fmt("Before", wb.TXT, width="12ch"),
                        wb.fmt("Now", wb.TXT, width="12ch"),
                        wb.icons("Change", [(">", "0", "trendup"), ("<", "0", "trenddown")], default="right", width="12ch"),
                        wb.fmt("Percent", wb.HEAT, width="11ch", palette="orange", lo=0, hi=100, unit=1, decimals=0),
                        wb.fmt("Month", wb.TXT),
                    ],
                    labels={"Before": "Previous", "Now": "Current", "Percent": "Percent", "Month": "Cost per month"},
                    title="Change in GB per day against the previous period",
                    size=0,
                    width=45,
                    excel=True,
                    nodata="No previous period to compare.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "trend"),
        )
    )

    b.add(
        wb.group(
            "tier",
            [
                wb.table(
                    "tier table",
                    CORE
                    + """
let ByDay = Bill | where Now and Plan =~ "Analytics" | summarize Use = sum(Paid - Covered) by Day | extend K = 1;
let Options = Tiers
    | extend K = 1
    | join kind=inner ByDay on K
    | summarize Month = avg(iff(Tier == 0, Use * Price, max_of(todouble(Tier), Use) * Price * Factor)) * 30, Under = countif(Use < Tier), Days = count(), Average = avg(Use), Factor = take_any(Factor) by Tier
    | where Tier <= max_of(4 * Average, 200.0) or Tier == Level;
let Mine = toscalar(Options | where Tier == Level | project Month);
let Best = toscalar(Options | summarize min(Month));
Options
| order by Tier asc
| project State = case(Tier == Level, "Current", Month == Best, "Cheapest", ""), Name = iff(Tier == 0, "Pay-as-you-go", strcat(Thousands(Tier), " GB per day")), PerGb = Cents(Price * Factor), Break = iff(Tier == 0, "", strcat(toint(ceiling(Tier * Factor)), " GB per day")), Month = round(Month, 0), Change = iff(Tier == Level, "", strcat(iff(Month < Mine, "-", "+"), Money(abs(Month - Mine)))), Under = iff(Tier == 0, "", strcat(Under, " of ", Days))
""",
                    [
                        wb.icons("State", [("Current", "info"), ("Cheapest", "success")], default="Blank", width="14ch"),
                        wb.fmt("Name", wb.TXT, width="22ch"),
                        wb.fmt("PerGb", wb.TXT, width="14ch"),
                        wb.fmt("Break", wb.TXT, width="20ch"),
                        wb.fmt("Month", wb.BARUNDER, width="18ch", palette="blue", lo=0),
                        wb.fmt("Change", wb.TXT, width="20ch"),
                        wb.fmt("Under", wb.TXT),
                    ],
                    labels={
                        "State": "Status",
                        "Name": "Tier",
                        "PerGb": "Price per GB",
                        "Break": "Break-even",
                        "Month": "Cost per month",
                        "Change": "Against current",
                        "Under": "Days below the tier",
                    },
                    title="Commitment tiers at the volume of this period",
                    size=0,
                    width=70,
                    filter_=False,
                    excel=True,
                    nodata="Not enough complete days in the period.",
                ),
                wb.text(
                    "tier how",
                    "Days below the tier are billed at the tier volume. Days above it are billed at the tier price per GB.\n\nA commitment lasts 31 days. You can move to a higher tier at any time and to a lower tier after the 31 days.\n\nOnly the Analytics tier counts. Prices are ratios of the list price; check the pricing page for your region before you change the tier.",
                    style="info",
                    width=30,
                ),
            ],
            visible=wb.when("Tab", "tier"),
        )
    )
    return b
