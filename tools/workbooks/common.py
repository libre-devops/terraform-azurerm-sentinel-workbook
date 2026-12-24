"""What every workbook of the suite shares: its first lines of KQL, header, help and settings."""

import data
import wb

# Small functions the queries use to write times and lengths the way a person would say them.
WORDS = """
let Took = (d:timespan) { case(isnull(d), "", d < 1m, "< 1 min", d < 1h, strcat(toint(d / 1m), " min"), d < 1d, strcat(toint(d / 1h), " h", iff(d % 1h < 1m, "", strcat(" ", toint((d % 1h) / 1m), " min"))), strcat(toint(d / 1d), " d", iff(d % 1d < 1h, "", strcat(" ", toint((d % 1d) / 1h), " h")))) };
let Pad = (n:long) { substring(strcat("00", n), strlen(strcat("00", n)) - 3) };
let Thousands = (n:long) { case(n < 1000, tostring(n), n < 1000000, strcat(n / 1000, ",", Pad(n % 1000)), strcat(n / 1000000, ",", Pad(n / 1000 % 1000), ",", Pad(n % 1000))) };
let Clock = (t:datetime) { format_datetime(datetime_utc_to_local(t, Zone), "HH:mm") };
let Day = (t:datetime) { strcat(dynamic(["Sun","Mon","Tue","Wed","Thu","Fri","Sat"])[toint(dayofweek(datetime_utc_to_local(t, Zone)) / 1d)], " ", dayofmonth(datetime_utc_to_local(t, Zone)), " ", dynamic(["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"])[monthofyear(datetime_utc_to_local(t, Zone)) - 1]) };
let Some = (n:long, one:string, many:string) { strcat(n, " ", iff(n == 1, one, many)) };
let Both = (a:string, b:string) { case(isempty(a), b, isempty(b), a, strcat(a, ". ", b)) };
let OwnerOf = (o:dynamic) { coalesce(tostring(o.assignedTo), tostring(o.userPrincipalName), tostring(o.email)) };
"""

PRE = 'let Zone = "{TimeZone}";\n{Source}'

ZONES = [
    ("UTC", "UTC"),
    ("Europe/London", "London"),
    ("Europe/Dublin", "Dublin"),
    ("Europe/Paris", "Paris, Berlin, Madrid"),
    ("Europe/Helsinki", "Helsinki, Kyiv"),
    ("Asia/Dubai", "Dubai"),
    ("Asia/Kolkata", "India"),
    ("Asia/Singapore", "Singapore"),
    ("Asia/Tokyo", "Tokyo"),
    ("Australia/Sydney", "Sydney"),
    ("America/New_York", "New York"),
    ("America/Chicago", "Chicago"),
    ("America/Denver", "Denver"),
    ("America/Los_Angeles", "Los Angeles"),
    ("America/Sao_Paulo", "São Paulo"),
]

H, D = wb.HOUR, wb.DAY
SHIFT = [8 * H, 12 * H, D, 2 * D, 3 * D, 7 * D]
WEEKS = [D, 3 * D, 7 * D, 14 * D, 30 * D, 60 * D, 90 * D]
MONTHS = [7 * D, 14 * D, 30 * D, 60 * D, 90 * D]


def source_param(b, live, sample):
    return wb.p_criteria(b, "Source", [("Data", "==", "sample", sample)], live)


def live(tables, extra=""):
    return data.live(tables, WORDS + (extra or ""))


def sample(*fragments):
    return data.sample(WORDS, *fragments)


def header(b, title, asks, time, about, reads, live_kql, sample_kql, extra=(), multi=True, time_label="Time range", after=()):
    """Title, settings, the sample banner and the help panel.
    time: (default ms, choices). reads: (table, what it is used for, how to turn it on)."""
    ps = wb.workspace_params(b, multi=multi)
    ps.append(wb.p_time(b, "TimeRange", time_label, time[0], time[1]))
    ps.extend(extra)
    ps.append(wb.p_static(b, "TimeZone", "Time zone", ZONES, "UTC", kind=2, desc="Used for formatted times and hour-of-day calculations."))
    ps.append(
        wb.p_static(
            b,
            "Data",
            "Data",
            [("live", "Live"), ("sample", "Sample")],
            "live",
            is_global=True,
            desc="Live queries the workspace. Sample shows built-in data for an invented company.",
        )
    )
    ps.append(wb.p_static(b, "Help", "Help", [("off", "Off"), ("on", "On")], "off"))
    ps.append(source_param(b, live_kql, sample_kql))
    ps.extend(after)
    b.add(
        wb.text("title", f"# {title}\n{asks}"),
        wb.params("settings", ps, uses_workspace=True),
        wb.text(
            "sample banner",
            "**Sample data**: all names, devices and addresses are invented. Set **Data** to **Live** to query the workspace.",
            style="upsell",
            visible=wb.when("Data", "sample"),
        ),
        wb.group(
            "help",
            [
                wb.text("help text", about.strip()),
                sources(reads),
            ],
            visible=wb.when("Help", "on"),
            border=True,
        ),
    )


def sources(reads):
    parts = []
    for t, use, how in reads:
        parts.append(
            f'({t} | summarize Rows = count(), Newest = max(TimeGenerated) | extend Table = "{t}", ["Used for"] = "{use}", ["How to connect"] = "{how}")'
        )
    kql = (
        PRE
        + "\nunion isfuzzy=true\n    "
        + ",\n    ".join(parts)
        + (
            '\n| extend State = case(Rows == 0, "No data", Newest < T0 - 1d, "Stale", "Receiving")'
            '\n| project Table, State, Newest, ["Used for"], ["How to connect"]'
            "\n| order by State desc, Table asc"
        )
    )
    return wb.table(
        "sources",
        kql,
        [
            wb.icons("State", [("Receiving", "success"), ("Stale", "2"), ("No data", "disabled")], width="16ch"),
            wb.fmt("Table", wb.TXT, width="26ch"),
            wb.fmt("Newest", wb.DATE, width="22ch"),
            wb.fmt("Used for", wb.TXT, width="42ch"),
            wb.fmt("How to connect", wb.TXT),
        ],
        labels={"State": "Status", "Newest": "Last record"},
        title="Tables used, last 7 days",
        size=4,
        time=7,
        filter_=False,
    )


def summary(name, kql, title="Summary", width=None, margin="0 0 8px 0", details="Details", visible=None, size=3, time=90):
    """The checks at the top of a page. The query returns O (order), State, Check, Result and Details."""
    return wb.table(
        name,
        kql.rstrip() + "\n| order by O asc\n| project State, Check, Result, Details",
        [
            wb.icons("State", [("Critical", "4"), ("Warning", "2"), ("Healthy", "success")], default="info", width="13ch"),
            wb.fmt("Check", wb.TXT, width="27ch"),
            wb.fmt("Result", wb.TXT, width="44ch"),
            wb.fmt("Details", wb.TXT),
        ],
        labels={"State": "Status", "Details": details},
        title=title,
        size=size,
        time=time,
        filter_=False,
        width=width,
        margin=margin,
        visible=visible,
    )


def fields(name, kql, title, width=None, margin=None, visible=None, size=0):
    """A record's properties. The query returns O (order), Field and Value."""
    return wb.table(
        name,
        kql.rstrip() + "\n| where isnotempty(Value)\n| order by O asc\n| project Field, Value",
        [
            wb.fmt("Field", wb.TXT, width="20ch"),
            wb.fmt("Value", wb.TXT),
        ],
        title=title,
        size=size,
        time=90,
        filter_=False,
        width=width,
        margin=margin,
        visible=visible,
    )
