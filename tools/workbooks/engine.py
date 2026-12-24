"""Checks a workbook: its structure, and every query on Microsoft's public demo workspace.

The demo workspace is a real Log Analytics engine without Sentinel data, so Live shows that the
queries are valid and cope with missing tables. In Sample the first row of each list is picked,
the way a user would click it. The queries go to a public service: never put private data in them."""

import concurrent.futures as cf
import datetime as dt
import json
import re
import time
import urllib.error
import urllib.request

API = "https://api.loganalytics.io/v1/workspaces/DEMO_WORKSPACE/query"
EMPTY = "no rows in sample mode"
TOKEN = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?::([^{}\n]*))?\}")
WS = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo/providers/Microsoft.OperationalInsights/workspaces/log-demo"


def run(kql, days=None):
    """Column names, column types, rows and the error of one query."""
    body = {"query": kql}
    if days:
        body["timespan"] = f"P{days}D"
    req = urllib.request.Request(API, data=json.dumps(body).encode(), headers={"X-Api-Key": "DEMO_KEY", "Content-Type": "application/json"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=170) as r:
                t = json.load(r)["tables"][0]
            cols = [c["name"] for c in t["columns"]]
            return cols, [c["type"] for c in t["columns"]], t["rows"], None
        except urllib.error.HTTPError as e:
            raw = e.read().decode(errors="replace")
            if e.code in (429, 502, 503, 504) and attempt < 3:
                time.sleep(3 * (attempt + 1))
                continue
            try:
                m = json.loads(raw)["error"]
                while isinstance(m, dict) and m.get("innererror"):
                    m = m["innererror"]
                return None, None, None, json.dumps(m)[:700]
            except Exception:
                return None, None, None, raw[:700]
        except Exception as e:
            if attempt < 3:
                continue
            return None, None, None, repr(e)


def walk(items, trail=(), vis=()):
    for it in items:
        v = list(vis)
        if it.get("conditionalVisibility"):
            v.append(it["conditionalVisibility"])
        v.extend(it.get("conditionalVisibilities") or [])
        yield it, trail, v
        if it["type"] == 12:
            yield from walk(it["content"]["items"], trail + (it["name"],), v)


def params_of(book):
    for it, _, _ in walk(book["items"]):
        if it["type"] == 9:
            yield from it["content"]["parameters"]


def defined(book):
    names = {p["name"] for p in params_of(book)}
    for it, _, _ in walk(book["items"]):
        c = it.get("content", {})
        for e in c.get("exportedParameters") or []:
            names.add(e["parameterName"])
        for link in c.get("links") or []:
            if link.get("linkTarget") == "parameter":
                names.add(link["cellValue"])
        if c.get("timeBrushParameterName"):
            names.add(c["timeBrushParameterName"])
    return names


def lint(book, schema=None):
    bad = []
    if schema:
        import jsonschema

        for e in jsonschema.Draft7Validator(schema).iter_errors(book):
            bad.append(f"schema: {'/'.join(map(str, e.path))}: {e.message[:160]}")
    seen = {}
    for it, _trail, _ in walk(book["items"]):
        n = it.get("name")
        if not n:
            bad.append("an item has no name")
        if n in seen:
            bad.append(f"name used twice: {n}")
        seen[n] = 1
    names = defined(book)
    ids = [p["id"] for p in params_of(book)]
    if len(ids) != len(set(ids)):
        bad.append("parameter ids repeat")
    pn = [p["name"] for p in params_of(book)]
    for n in {x for x in pn if pn.count(x) > 1}:
        bad.append(f"parameter defined twice: {n}")
    for it, _, vis in walk(book["items"]):
        for v in vis:
            if v["parameterName"] not in names:
                bad.append(f"{it['name']}: shown by an unknown parameter {v['parameterName']}")
        blob = json.dumps(it.get("content", {}).get("query", "")) + json.dumps(it.get("content", {}).get("json", ""))
        for m in TOKEN.finditer(blob):
            if m.group(1) not in names and m.group(1) not in KQL_OK:
                bad.append(f"{it['name']}: uses an unknown parameter {{{m.group(1)}}}")
    used = json.dumps(book)
    for n in names:
        if (
            not re.search(r"\{" + re.escape(n) + r"[:}]", used)
            and used.count(f'"{n}"') < 2
            and not re.search(rf'"(leftOperand|resultVal|timeContextFromParameter|parameterName)": "{n}"', used)
        ):
            bad.append(f"parameter never used: {n}")
    return sorted(set(bad))


KQL_OK = {"0", "1"}


class Env:
    def __init__(self, book, mode, overrides=None, hours_ago=0):
        self.book, self.mode = book, mode
        self.values = {}
        self.over = overrides or {}
        self.now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours_ago)
        self.hours_ago = hours_ago
        self.errors = []
        self._load()
        self.values.update({k: v for k, v in self.over.items() if k not in self.values})

    def _load(self):
        for p in params_of(self.book):
            n = p["name"]
            if n in self.over:
                self.values[n] = self.over[n]
            elif n in ("Home", "Workspace"):
                self.values[n] = WS
            elif n == "Data":
                self.values[n] = self.mode
            elif p["type"] == 4:
                self.values[n] = ("time", p["value"]["durationMs"])
            elif p.get("criteriaData"):
                self.values[n] = self._criteria(p)
            elif p.get("queryType") in (1, 12):
                self.values[n] = ""
            elif p.get("query"):
                cols, _, rows, err = run(self.sub(p["query"]), 90)
                if err:
                    self.errors.append(f"parameter {n}: {err}")
                    self.values[n] = ""
                else:
                    if p.get("multiSelect"):
                        self.values[n] = ",".join("'" + str(r[0]).replace("'", "\\'") + "'" for r in rows)
                    else:
                        pick = [r for r in rows if "selected" in cols and r[cols.index("selected")]] or rows
                        self.values[n] = "" if not pick or pick[0][0] is None else str(pick[0][0])
            elif p.get("multiSelect") and p.get("jsonData"):
                opts = [o["value"] for o in json.loads(p["jsonData"])]
                val = p.get("value")
                chosen = opts if val in (["value::all"], "value::all") else val
                self.values[n] = (p.get("delimiter") or ",").join(f"{p.get('quote') or ''}{o}{p.get('quote') or ''}" for o in chosen)
            else:
                self.values[n] = p.get("value") if isinstance(p.get("value"), str) else ""

    def _criteria(self, p):
        for c in p["criteriaData"]:
            x = c["criteriaContext"]
            op = x["operator"]
            left = self.plain(self.values.get(x.get("leftOperand"), ""))
            right = x.get("rightVal", "")
            ok = {
                "Default": True,
                "is Empty": left == "",
                "isNotNull": left != "",
                "==": left == right,
                "!=": left != right,
                "startsWith": left.startswith(right or ""),
                "contains": (right or "") in left,
            }[op]
            if ok:
                if x["resultValType"] == "param":
                    return self.values.get(x["resultVal"], "")
                return x["resultVal"]
        return ""

    @staticmethod
    def plain(v):
        return v if isinstance(v, str) else ""

    def sub(self, s):
        def rep(m):
            n, f = m.group(1), m.group(2)
            if n not in self.values:
                return m.group(0)
            v = self.values[n]
            if isinstance(v, tuple):
                ms = v[1]
                start = self.now - dt.timedelta(milliseconds=ms)

                def iso(d):
                    return d.strftime("%Y-%m-%dT%H:%M:%S.000Z")

                return {
                    None: f"> ago({ms // 60000}m)",
                    "query": f"> ago({ms // 60000}m)",
                    "value": f"> ago({ms // 60000}m)",
                    "startISO": iso(start),
                    "endISO": iso(self.now),
                    "seconds": str(ms // 1000),
                    "label": "Last " + str(ms // 3600000) + " hours",
                    "grain": grain(ms),
                }.get(f, m.group(0))
            if f == "escapejson":
                return json.dumps(v)[1:-1]
            if f == "name":
                return v.rsplit("/", 1)[-1]
            if f == "base64":
                import base64

                return base64.b64encode(v.encode()).decode()
            return v

        s = TOKEN.sub(rep, s)
        # The sample company lives around T0: move it to see the page at another time of day or week.
        return s.replace("let T0 = bin(now(), 15m);", f"let T0 = bin(now() - {self.hours_ago}h, 15m);") if self.hours_ago else s

    def shown(self, vis):
        for v in vis:
            val = self.plain(self.values.get(v["parameterName"], ""))
            want = v.get("value", "") or ""
            if v["comparison"] == "isEqualTo" and val != want:
                return False
            if v["comparison"] == "isNotEqualTo" and val == want:
                return False
        return True


def grain(ms):
    h = ms / 3600000
    return "5m" if h <= 6 else "30m" if h <= 24 else "1h" if h <= 72 else "6h" if h <= 24 * 14 else "1d"


def wanted_columns(c):
    out = []
    for f in (c.get("gridSettings") or {}).get("formatters", []):
        out.append(("formatter", f["columnMatch"]))
        for s in (f.get("formatOptions", {}).get("compositeBarSettings") or {}).get("columnSettings", []):
            out.append(("bar part", s["columnName"]))
        if f.get("formatOptions", {}).get("linkColumn"):
            out.append(("link", f["formatOptions"]["linkColumn"]))
    for label in (c.get("gridSettings") or {}).get("labelSettings", []) or []:
        out.append(("label", label["columnId"]))
    for g in ((c.get("gridSettings") or {}).get("hierarchySettings") or {}).get("groupBy", []):
        out.append(("group by", g))
    t = c.get("tileSettings") or {}
    for k in ("titleContent", "leftContent", "subtitleContent", "secondaryContent", "rightContent"):
        if k in t:
            out.append((k, t[k]["columnMatch"]))
    if t.get("sortCriteriaField"):
        out.append(("tile order", t["sortCriteriaField"]))
    g = c.get("graphSettings") or {}
    for k in ("nodeIdField", "sourceIdField", "targetIdField", "edgeSize", "edgeLabel", "groupByField"):
        if g.get(k):
            out.append((k, g[k]))
    for k in ("topContent", "centerContent", "bottomContent", "hivesContent"):
        if (g.get(k) or {}).get("columnMatch"):
            out.append((k, g[k]["columnMatch"]))
    if (g.get("nodeSize") or {}).get("sizeField"):
        out.append(("node size", g["nodeSize"]["sizeField"]))
    if (g.get("colorSettings") or {}).get("nodeColorField"):
        out.append(("node colour", g["colorSettings"]["nodeColorField"]))
    m = c.get("mapSettings") or {}
    for k in ("latitude", "longitude", "sizeSettings", "legendMetric", "labelSettings"):
        if m.get(k):
            out.append((k, m[k]))
    ch = c.get("chartSettings") or {}
    if ch.get("xAxis"):
        out.append(("x axis", ch["xAxis"]))
    for y in ch.get("yAxis") or []:
        out.append(("y axis", y))
    if ch.get("group"):
        out.append(("series", ch["group"]))
    for e in c.get("exportedParameters") or []:
        out.append(("export", e["fieldName"]))
    return out


def check(book, mode, overrides=None, only=None, workers=6, hours_ago=0):
    env = Env(book, mode, overrides, hours_ago)
    report, results = list(env.errors), {}
    # a step shown only in the other mode is never queried by the page
    todo = [
        (it, vis)
        for it, _, vis in walk(book["items"])
        if it["type"] == 3 and it["content"]["queryType"] == 0 and env.shown([v for v in vis if v["parameterName"] == "Data"])
    ]
    # selections made by clicking the first row, in page order, before anything that depends on them
    waves = 0
    while todo and waves < 6:
        waves += 1
        ready, later = [], []
        for it, vis in todo:
            q = it["content"]["query"]
            waits = [m.group(1) for m in TOKEN.finditer(q) if m.group(1) in defined(book) and m.group(1) not in env.values]
            (later if waits else ready).append((it, vis))
        if not ready:
            break
        jobs = []
        with cf.ThreadPoolExecutor(workers) as pool:
            for it, _ in ready:
                if only and it["name"] not in only and not it["content"].get("exportedParameters"):
                    continue
                c = it["content"]
                t = c.get("timeContextFromParameter")
                ms = env.values.get(t, (None, c["timeContext"]["durationMs"]))[1] if t else c["timeContext"]["durationMs"]
                jobs.append((it, pool.submit(run, env.sub(c["query"]), max(1, round(ms / 86400000)))))
        for it, j in jobs:
            cols, _, rows, err = j.result()
            n = it["name"]
            results[n] = (cols, rows, err)
            if err:
                report.append(f"{n}: {err}")
                continue
            c = it["content"]
            for kind, col in wanted_columns(c):
                if col not in cols:
                    try:
                        hit = col.startswith("^") and any(re.search(col, x) for x in cols)
                    except re.error:
                        hit = False
                    if not hit:
                        report.append(f"{n}: {kind} column '{col}' is not in the result {cols}")
            if mode == "sample" and not rows:
                report.append(f"{n}: {EMPTY}")
            if c["visualization"] in ("tiles",) and len(rows) > 100:
                report.append(f"{n}: {len(rows)} tiles, more than the 100 shown")
            if len(rows) > 10000:
                report.append(f"{n}: {len(rows)} rows, more than a workbook reads")
            for e in c.get("exportedParameters") or []:
                if e["parameterName"] in env.over:
                    continue
                if rows and e["fieldName"] in cols and mode == "sample":
                    v = rows[0][cols.index(e["fieldName"])]
                    env.values[e["parameterName"]] = "" if v is None else str(v)
                else:
                    env.values.setdefault(e["parameterName"], e.get("defaultValue", ""))
        for p in params_of(book):
            if p.get("criteriaData") and p["name"] not in env.over:
                env.values[p["name"]] = env._criteria(p)
        todo = later
    for it, _ in todo:
        report.append(f"{it['name']}: never ran, it waits for a value nothing sets")
    return report, results, env


def pretty(cols, rows, limit=12, width=46):
    if cols is None:
        return "(error)"
    out = []
    data = [[("" if v is None else str(v)).replace("\n", " ⏎ ") for v in r] for r in rows[:limit]]
    w = [min(width, max([len(c)] + [len(r[i]) for r in data])) for i, c in enumerate(cols)]
    out.append(" | ".join(c[: w[i]].ljust(w[i]) for i, c in enumerate(cols)))
    for r in data:
        out.append(" | ".join(r[i][: w[i]].ljust(w[i]) for i in range(len(cols))))
    if len(rows) > limit:
        out.append(f"... {len(rows)} rows")
    return "\n".join(out)
