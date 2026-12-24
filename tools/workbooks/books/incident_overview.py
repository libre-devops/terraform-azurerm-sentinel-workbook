import data as w
import wb
from common import PRE, D, header, live, sample, summary

ABOUT = """
### Definitions
- **Previous period**: the period of the same length immediately before the selected one.
- **Time to respond**: from creation to the first update. **Time to close**: from creation to closing.
- **Handling time**: from the first update to closing, capped at eight hours per incident.
- **Analysts required**: handling time created in an hour of the week, averaged over the weeks shown, at 45 productive minutes an hour.
- **Cost**: handling time multiplied by the hourly rate.
- **Out of hours**: before 08:00, after 18:00, and weekends where stated, in the selected time zone.
"""

READS = [("SecurityIncident", "All panels", "Connect Microsoft Sentinel to the workspace")]

CORE = (
    PRE
    + """
let Start = datetime({TimeRange:startISO});
let End = datetime({TimeRange:endISO});
let Length = End - Start;
let Goal = dynamic({"High": {High}, "Medium": {Medium}, "Low": {Low}, "Informational": 2880});
let Rate = todouble("{Rate}");
let Cases = materialize(SecurityIncident
    | where TimeGenerated > Start - Length - 1d
    | summarize arg_max(LastModifiedTime, *) by IncidentName
    | extend Period = case(CreatedTime between (Start .. End), "Now", CreatedTime between ((Start - Length) .. Start), "Before", "")
    | where Period != ""
    | extend Respond = (iff(Status == "New", End, coalesce(FirstModifiedTime, LastModifiedTime)) - CreatedTime) / 1m
    | extend Close = iff(Status == "Closed", (ClosedTime - CreatedTime) / 1m, real(null)), Work = iff(Status == "Closed" and isnotnull(FirstModifiedTime), min_of((ClosedTime - FirstModifiedTime) / 1m, 480.0), real(null))
    | extend Met = Respond <= todouble(Goal[Severity]), Real = Classification == "TruePositive", Nowhere = Status == "Closed" and Classification != "TruePositive"
    | extend Owned = OwnerOf(Owner));
let Say = (m:real) { iff(isnan(m) or isnull(m), "not known", Took(m * 1m)) };
"""
)

TOTALS = """
let Now = toscalar(Cases | where Period == "Now" | summarize N = count(), Closed = countif(Status == "Closed"), Open = countif(Status != "Closed"), Respond = percentile(Respond, 50), Close = percentile(Close, 50), Met = 100.0 * countif(Met) / count(), HighMet = 100.0 * countif(Met and Severity == "High") / max_of(countif(Severity == "High"), 1), Real = countif(Real), Work = sum(Work) / 60.0, Lost = sumif(Work, Nowhere) / 60.0 | project pack_all());
let Was = toscalar(Cases | where Period == "Before" | summarize N = count(), Closed = countif(Status == "Closed"), Open = countif(Status != "Closed"), Respond = percentile(Respond, 50), Close = percentile(Close, 50), Met = 100.0 * countif(Met) / max_of(count(), 1), HighMet = 100.0 * countif(Met and Severity == "High") / max_of(countif(Severity == "High"), 1), Real = countif(Real), Work = sum(Work) / 60.0, Lost = sumif(Work, Nowhere) / 60.0 | project pack_all());
let Versus = (now:real, was:real) { case(was == 0, "no previous data", abs(now - was) / was < 0.03, "unchanged", now > was, strcat("+", toint(round(100.0 * (now - was) / was)), "%"), strcat("-", toint(round(100.0 * (was - now) / was)), "%")) };
"""

CHECKS = """
let Mover = Cases
    | where Nowhere
    | summarize A = countif(Period == "Now"), B = countif(Period == "Before") by Title
    | extend Up = A - B
    | where Up >= 5
    | top 1 by Up desc;
let Night = Cases
    | where Period == "Now"
    | extend Out = hourofday(datetime_utc_to_local(CreatedTime, Zone)) !between (8 .. 17)
    | summarize NightWait = percentile(iff(Out, Respond, real(null)), 50), DayWait = percentile(iff(Out, real(null), Respond), 50), Share = 100.0 * countif(Out) / count();
let BySeverity = toscalar(Cases | where Period == "Now" | summarize M = 100.0 * countif(Met) / count() by Severity | order by indexof("High,Medium,Low,Informational", Severity) asc | summarize strcat_array(make_list(strcat(Severity, " ", toint(M), "%")), ", "));
let Checks = union
    (print O = 1, State = "Info", Check = "Incidents", Result = strcat(tolong(Now.N), " created, ", tolong(Now.Closed), " closed"), Details = strcat(tolong(Now.Open), " open. Previous period: ", tolong(Was.N), " created")),
    (print O = 2, State = "Info", Check = "True positives", Result = strcat(tolong(Now.Real), " (", iff(tolong(Now.Closed) == 0, 0, toint(100.0 * tolong(Now.Real) / tolong(Now.Closed))), "% of closed)"), Details = strcat("Previous period: ", tolong(Was.Real))),
    (print O = 3, State = case(tolong(Now.N) == 0, "Info", todouble(Now.Met) >= 90, "Healthy", todouble(Now.Met) >= 75, "Warning", "Critical"), Check = "Response target", Result = strcat(toint(Now.Met), "% met"), Details = strcat(BySeverity, ". Previous period: ", toint(Was.Met), "%")),
    (print O = 4, State = "Info", Check = "Median response time", Result = Say(todouble(Now.Respond)), Details = strcat("Previous period: ", Say(todouble(Was.Respond)), ". Median time to close: ", Say(todouble(Now.Close)))),
    (Night | project O = 5, State = iff(Share > 5 and NightWait > 1.5 * DayWait, "Warning", "Healthy"), Check = "Out of hours response", Result = Say(NightWait), Details = strcat("08:00 to 18:00: ", Say(DayWait), ". ", toint(Share), "% of incidents are created out of hours")),
    (print O = 6, State = "Info", Check = "Handling time", Result = strcat(toint(Now.Work), " h, {Currency}", Thousands(tolong(todouble(Now.Work) * Rate))), Details = iff(todouble(Now.Work) > 0, strcat(toint(100.0 * todouble(Now.Lost) / todouble(Now.Work)), "% on incidents not classified as true positive ({Currency}", Thousands(tolong(todouble(Now.Lost) * Rate)), ")"), "")),
    (Mover | project O = 7, State = "Warning", Check = "Largest increase", Result = Title, Details = strcat(A, " incidents not classified as true positive. Previous period: ", B));
"""


def build():
    b = wb.Book("Incident operations overview")
    header(
        b,
        "Incident operations overview",
        "Incident volume, response times, workload and cost, compared with the previous period.",
        (30 * D, [7 * D, 14 * D, 30 * D, 45 * D]),
        ABOUT,
        READS,
        live(["SecurityIncident"]),
        sample(w.INCIDENTS),
        time_label="Period",
        extra=[
            wb.p_static(
                b,
                "High",
                "High target",
                [("15", "15 min"), ("30", "30 min"), ("60", "1 hour"), ("120", "2 hours"), ("240", "4 hours")],
                "60",
                kind=2,
                desc="Response target for high severity.",
            ),
            wb.p_static(
                b,
                "Medium",
                "Medium target",
                [("60", "1 hour"), ("120", "2 hours"), ("240", "4 hours"), ("480", "8 hours"), ("1440", "1 day")],
                "240",
                kind=2,
                desc="Response target for medium severity.",
            ),
            wb.p_static(
                b,
                "Low",
                "Low target",
                [("240", "4 hours"), ("480", "8 hours"), ("1440", "1 day"), ("2880", "2 days")],
                "1440",
                kind=2,
                desc="Response target for low severity.",
            ),
            wb.p_text(
                b,
                "Rate",
                "Hourly rate",
                "45",
                required=True,
                desc="Cost of one analyst hour.",
                rules=[{"regExp": r"^\d+(\.\d+)?$", "match": True, "message": "Number, for example 45"}],
            ),
            wb.p_static(b, "Currency", "Currency", [("$", "$"), ("£", "£"), ("€", "€")], "$", kind=2),
        ],
    )
    core = CORE

    b.add(
        wb.tiles(
            "tiles",
            core
            + TOTALS
            + """
let Daily = Cases | where Period == "Now" | summarize N = count(), Met = 100.0 * countif(Met) / count(), Respond = percentile(Respond, 50), Close = percentile(Close, 50), Work = sum(Work) / 60.0, Real = countif(Real) by Day = bin(CreatedTime, iff(Length > 20d, 3d, 1d)) | order by Day asc;
let T = toscalar(Daily | summarize bag_pack("N", make_list(N), "Met", make_list(Met), "Respond", make_list(Respond), "Close", make_list(Close), "Work", make_list(Work), "Real", make_list(Real)));
union
    (print Order = 1, Title = "Incidents", Value = tostring(Now.N), Note = Versus(todouble(Now.N), todouble(Was.N)), Trend = T.N),
    (print Order = 2, Title = "Response target met", Value = strcat(toint(Now.Met), "%"), Note = strcat("previous ", toint(Was.Met), "%"), Trend = T.Met),
    (print Order = 3, Title = "Median time to respond", Value = Say(todouble(Now.Respond)), Note = strcat("previous ", Say(todouble(Was.Respond))), Trend = T.Respond),
    (print Order = 4, Title = "Median time to close", Value = Say(todouble(Now.Close)), Note = strcat("previous ", Say(todouble(Was.Close))), Trend = T.Close),
    (print Order = 5, Title = "True positives", Value = tostring(Now.Real), Note = strcat("previous ", tolong(Was.Real)), Trend = T.Real),
    (print Order = 6, Title = "Cost per incident", Value = strcat("{Currency}", iff(tolong(Now.Closed) == 0, "0", tostring(round(todouble(Now.Work) * Rate / tolong(Now.Closed), 2)))), Note = strcat("previous {Currency}", iff(tolong(Was.Closed) == 0, "0", tostring(round(todouble(Was.Work) * Rate / tolong(Was.Closed), 2)))), Trend = T.Work)
""",
            time=90,
            value_fmt=wb.fmt("Value", wb.TXT),
            trend="Trend",
            border=True,
            size=3,
        )
    )

    b.add(summary("summary", core + TOTALS + CHECKS + "Checks"))

    b.add(wb.tabs(b, "tabs", "Tab", [("speed", "Response times"), ("people", "Workload"), ("time", "Handling time"), ("report", "Report")]))
    b.add(
        wb.group(
            "speed",
            [
                wb.table(
                    "speed table",
                    core
                    + """
Cases
| summarize Incidents = countif(Period == "Now"), Half = percentile(iff(Period == "Now", Respond, real(null)), 50), Nine = percentile(iff(Period == "Now", Respond, real(null)), 90), Closed = percentile(iff(Period == "Now", Close, real(null)), 50), Met = 100.0 * countif(Met and Period == "Now") / max_of(countif(Period == "Now"), 1), Was = 100.0 * countif(Met and Period == "Before") / max_of(countif(Period == "Before"), 1) by Severity
| extend Order = case(Severity == "High", 1, Severity == "Medium", 2, Severity == "Low", 3, 4)
| order by Order asc
| project Severity, Incidents, Target = Say(todouble(Goal[Severity])), Median = Say(Half), ["90th percentile"] = Say(Nine), Met = round(Met, 0), Was = round(Was, 0), Direction = case(Met - Was > 2, "Improved", Was - Met > 2, "Declined", "Unchanged"), ["Median time to close"] = Say(Closed)
""",
                    [
                        wb.severity(),
                        wb.fmt("Incidents", wb.TXT, width="12ch"),
                        wb.fmt("Target", wb.TXT, width="14ch"),
                        wb.fmt("Median", wb.TXT, width="15ch"),
                        wb.fmt("90th percentile", wb.TXT, width="17ch"),
                        wb.fmt("Met", wb.HEAT, width="12ch", palette="redGreen", lo=50, hi=100, unit=1, decimals=0),
                        wb.fmt("Was", wb.TXT, width="10ch", unit=1, decimals=0),
                        wb.icons("Direction", [("Improved", "trendup"), ("Declined", "trenddown")], default="right", width="15ch"),
                        wb.fmt("Median time to close", wb.TXT),
                    ],
                    labels={"Met": "Target met", "Was": "Previous", "Direction": "Trend"},
                    title="Response time against target",
                    size=4,
                    time=90,
                    filter_=False,
                ),
                wb.chart(
                    "speed volume",
                    core
                    + """
Cases
| where Period == "Now"
| summarize Incidents = count() by Day = bin(CreatedTime, 1d), Severity
""",
                    "barchart",
                    series=[("High", "redBright"), ("Medium", "orange"), ("Low", "yellow"), ("Informational", "blue")],
                    title="Incidents created per day",
                    size=0,
                    time=90,
                    width=50,
                    unit=17,
                ),
                wb.chart(
                    "speed trend",
                    core
                    + """
Cases
| summarize Median = percentile(Respond, 50) / 60.0, ["90th percentile"] = percentile(Respond, 90) / 60.0 by Day = bin(CreatedTime, 2d)
""",
                    "linechart",
                    title="Response time in hours, current and previous period",
                    size=0,
                    time=90,
                    width=50,
                    ylabel="Hours",
                ),
                wb.table(
                    "speed late",
                    core
                    + """
Cases
| where Period == "Now" and not(Met)
| extend Late = Respond - todouble(Goal[Severity])
| top 20 by Late desc
| project Incident = strcat("#", IncidentNumber, "  ", Title), Severity, Created = CreatedTime, ["Past target"] = Say(Late), State = iff(Status == "New", "Not acknowledged", "Acknowledged"), Owner = iff(isempty(Owned), "Unassigned", Owned)
""",
                    [
                        wb.fmt("Incident", wb.TXT, width="50ch"),
                        wb.severity(),
                        wb.fmt("Created", wb.DATE, width="20ch"),
                        wb.fmt("Past target", wb.TXT, width="16ch"),
                        wb.icons("State", [("Not acknowledged", "4")], default="success", width="20ch"),
                        wb.fmt("Owner", wb.TXT),
                    ],
                    labels={"State": "Status"},
                    title="Incidents furthest past target",
                    size=1,
                    time=90,
                    excel=True,
                    nodata="All incidents met the response target.",
                    nodata_style=3,
                ),
            ],
            visible=wb.when("Tab", "speed"),
        )
    )

    grid = """
let Weeks = max_of(Length / 7d, 1.0);
let Grid = range H from 0 to 23 step 1 | extend K = 1 | join kind=inner (range W from 0 to 6 step 1 | extend K = 1) on K | project H, W, V = 0.0;
"""
    tail = """
| order by H asc
| summarize B = make_bag(bag_pack(iff(H < 10, strcat("0", H), tostring(H)), V)) by W
| extend Order = iff(W == 0, 7, W), Day = tostring(dynamic(["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"])[W])
| evaluate bag_unpack(B)
| order by Order asc
| project-away W, Order
"""
    b.add(
        wb.group(
            "people",
            [
                summary(
                    "people text",
                    core
                    + """
let Weeks = max_of(Length / 7d, 1.0);
let Per = Cases | where Period == "Now" | extend L = datetime_utc_to_local(CreatedTime, Zone) | summarize Work = sum(Work) / 60.0 by InDay = hourofday(L) between (8 .. 17) and dayofweek(L) between (1d .. 5d);
let Week = coalesce(toscalar(Per | summarize sum(Work)), 0.0) / Weeks;
let Out = coalesce(toscalar(Per | where not(InDay) | summarize sum(Work)), 0.0) / Weeks;
union
    (print O = 1, State = "Info", Check = "Weekly handling time", Result = strcat(toint(Week), " h"), Details = strcat(round(Week / 30.0, 1), " full-time analysts at 30 h of incident work each")),
    (print O = 2, State = "Info", Check = "Out of hours", Result = strcat(iff(Week > 0, toint(100.0 * Out / Week), 0), "%"), Details = "Outside 08:00 to 18:00, Monday to Friday")
""",
                    title="Workload",
                ),
                wb.table(
                    "people need",
                    core
                    + grid
                    + """
Cases
| where Period == "Now"
| extend L = datetime_utc_to_local(CreatedTime, Zone)
| project H = tolong(hourofday(L)), W = tolong(dayofweek(L) / 1d), V = coalesce(Work, 30.0) / 45.0 / Weeks
| union Grid
| summarize V = round(sum(V), 1) by H, W"""
                    + tail,
                    [wb.fmt("Day", wb.TXT, width="6ch"), wb.fmt("^[0-9][0-9]$", wb.HEAT, width="5ch", palette="orange", lo=0)],
                    title="Analysts required by hour and weekday",
                    size=4,
                    time=90,
                    width=50,
                    filter_=False,
                ),
                wb.table(
                    "people wait",
                    core
                    + grid
                    + """
Cases
| where Period == "Now"
| extend L = datetime_utc_to_local(CreatedTime, Zone)
| project H = tolong(hourofday(L)), W = tolong(dayofweek(L) / 1d), V = Respond
| summarize V = percentile(V, 50) by H, W
| union Grid
| summarize V = round(max(V) / 60.0, 1) by H, W"""
                    + tail,
                    [wb.fmt("Day", wb.TXT, width="6ch"), wb.fmt("^[0-9][0-9]$", wb.HEAT, width="5ch", palette="redBright", lo=0, hi=8)],
                    title="Median response time in hours by hour and weekday",
                    size=4,
                    time=90,
                    width=50,
                    filter_=False,
                ),
                wb.table(
                    "people load",
                    core
                    + """
Cases
| where Period == "Now" and isnotempty(Owned)
| extend L = datetime_utc_to_local(coalesce(FirstModifiedTime, CreatedTime), Zone)
| summarize Open = countif(Status != "Closed"), Closed = countif(Status == "Closed"), Hours = sum(Work) / 60.0, Kinds = dcount(Title), High = countif(Severity == "High"), ["Out of hours"] = countif(hourofday(L) !between (8 .. 17) or dayofweek(L) in (0d, 6d)) by Person = Owned
| order by Hours desc
| project Person, Open, Closed, Hours = round(Hours, 0), High, ["Incident types"] = Kinds, ["Out of hours"]
""",
                    [
                        wb.fmt("Person", wb.TXT, width="24ch"),
                        wb.fmt("Open", wb.BARUNDER, width="10ch", palette="orange", lo=0),
                        wb.fmt("Closed", wb.BARUNDER, width="12ch", palette="green", lo=0),
                        wb.fmt("Hours", wb.BAR, width="22ch", palette="blue", lo=0),
                        wb.fmt("High", wb.TXT, width="14ch"),
                        wb.fmt("Incident types", wb.TXT, width="16ch"),
                        wb.fmt("Out of hours", wb.HEAT, width="14ch", palette="orange", lo=0),
                    ],
                    labels={"Person": "Owner", "Hours": "Handling time (h)", "High": "High severity"},
                    title="Workload by owner",
                    size=1,
                    time=90,
                    filter_=False,
                    nodata="No assigned incidents in the selected period.",
                    nodata_style=4,
                ),
            ],
            visible=wb.when("Tab", "people"),
        )
    )

    b.add(
        wb.group(
            "time",
            [
                wb.table(
                    "time table",
                    core
                    + """
let All = toscalar(Cases | where Period == "Now" | summarize sum(Work));
Cases
| summarize Incidents = countif(Period == "Now"), Before = countif(Period == "Before"), Work = sumif(Work, Period == "Now"), Real = countif(Real and Period == "Now"), Closed = countif(Status == "Closed" and Period == "Now") by Title
| where Incidents > 0
| order by Work desc
| extend Share = 100.0 * Work / All, Running = 100.0 * row_cumsum(Work) / All
| take 25
| project Detection = Title, Hours = round(Work / 60.0, 0), Cost = round(Work / 60.0 * Rate, 0), Share = round(Share, 0), Running = round(Running, 0), Incidents, Before, Real, ["Minutes per incident"] = round(Work / max_of(Closed, 1), 0)
""",
                    [
                        wb.fmt("Detection", wb.TXT, width="42ch"),
                        wb.fmt("Hours", wb.BAR, width="20ch", palette="orange", lo=0),
                        wb.fmt("Cost", wb.TXT, width="12ch", unit=17),
                        wb.fmt("Share", wb.TXT, width="10ch", unit=1, decimals=0),
                        wb.fmt("Running", wb.TXT, width="15ch", unit=1, decimals=0),
                        wb.fmt("Incidents", wb.TXT, width="12ch"),
                        wb.fmt("Before", wb.TXT, width="10ch"),
                        wb.fmt("Real", wb.HEAT, width="14ch", palette="green", lo=0),
                        wb.fmt("Minutes per incident", wb.TXT),
                    ],
                    labels={"Hours": "Handling time (h)", "Cost": "Cost ({Currency})", "Running": "Cumulative", "Before": "Previous", "Real": "True positives"},
                    title="Handling time by detection",
                    size=0,
                    time=90,
                    excel=True,
                ),
            ],
            visible=wb.when("Tab", "time"),
        )
    )
    b.add(
        wb.group(
            "report",
            [
                wb.card(
                    "report text",
                    core
                    + TOTALS
                    + CHECKS
                    + """
let Text = toscalar(Checks | order by O asc | summarize strcat_array(make_list(strcat("- ", Check, ": ", Result, iff(isempty(Details), "", strcat(". ", Details)))), "\\n"));
let Top = toscalar(Cases | where Period == "Now" and Real | summarize N = count() by Title | top 5 by N desc | summarize strcat_array(make_list(strcat("- ", Title, ": ", N)), "\\n"));
print Report = strcat("Incident operations, ", Day(Start), " to ", Day(End), "\\n\\n", Text, "\\n\\nTrue positives by detection\\n", coalesce(Top, "- none"))
""",
                    style="editor",
                    title="Report text",
                    time=90,
                    size=0,
                ),
            ],
            visible=wb.when("Tab", "report"),
        )
    )
    return b
