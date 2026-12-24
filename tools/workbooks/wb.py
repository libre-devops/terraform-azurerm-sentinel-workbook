"""A small library that writes Azure workbook JSON in the shape the portal itself exports."""

import json
import uuid

SCHEMA = "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json"
LAW = "microsoft.operationalinsights/workspaces"
NS = uuid.UUID("6f0c2d0e-6b55-5c3c-9a0a-3b1f5f6f7a10")
HOUR = 3600000
DAY = 24 * HOUR


class Book:
    def __init__(self, title):
        self.title = title
        self.items = []
        self._n = 0

    def uid(self, *parts):
        return str(uuid.uuid5(NS, "/".join([self.title, *map(str, parts)])))

    def add(self, *items):
        self.items.extend(items)
        return self

    def dump(self):
        return (
            json.dumps(
                {"version": "Notebook/1.0", "items": self.items, "isLocked": False, "$schema": SCHEMA},
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )


def when(param, value=None, op="isEqualTo"):
    d = {"parameterName": param, "comparison": op}
    if value is not None:
        d["value"] = value
    return d


def _vis(item, visible):
    if not visible:
        return item
    if isinstance(visible, dict):
        item["conditionalVisibility"] = visible
    elif len(visible) == 1:
        item["conditionalVisibility"] = visible[0]
    else:
        item["conditionalVisibilities"] = list(visible)
    return item


def _style(item, width=None, border=False, margin=None, padding=None, max_width=None):
    if width:
        item["customWidth"] = str(width)
    s = {}
    if margin:
        s["margin"] = margin
    if padding:
        s["padding"] = padding
    if max_width:
        s["maxWidth"] = str(max_width)
    if border:
        s["showBorder"] = True
    if s:
        item["styleSettings"] = s
    return item


def text(name, md, style=None, visible=None, **kw):
    c = {"json": md}
    if style:
        c["style"] = style
    return _style(_vis({"type": 1, "content": c, "name": name}, visible), **kw)


# ---------------------------------------------------------------- parameters


def _param(b, name, type_, label=None, desc=None, required=False, hidden=False, is_global=False, **extra):
    p = {"id": b.uid("param", name), "version": "KqlParameterItem/1.0", "name": name, "type": type_}
    if label:
        p["label"] = label
    if desc:
        p["description"] = desc
    if required:
        p["isRequired"] = True
    if is_global:
        p["isGlobal"] = True
    if hidden:
        p["isHiddenWhenLocked"] = True
    p.update(extra)
    return p


def p_time(b, name, label, default_ms, choices, desc=None):
    return _param(
        b,
        name,
        4,
        label,
        desc,
        required=True,
        is_global=True,
        typeSettings={"selectableValues": [{"durationMs": c} for c in choices], "allowCustom": True},
        value={"durationMs": default_ms},
    )


def p_text(b, name, label, value=None, desc=None, required=False, is_global=False, rules=None, hidden=False):
    extra = {}
    if rules:
        extra["typeSettings"] = {"paramValidationRules": rules}
    extra["value"] = value if value is not None else ""
    return _param(b, name, 1, label, desc, required=required, is_global=is_global, hidden=hidden, **extra)


def p_static(b, name, label, options, default, desc=None, kind=10, multi=False, hidden=False, quote=None, delimiter=None, is_global=False):
    """A fixed list: kind 10 is a radio group, kind 2 a drop-down."""
    extra = {}
    if multi:
        extra.update(multiSelect=True, quote="" if quote is None else quote, delimiter="," if delimiter is None else delimiter)
    extra["typeSettings"] = {"additionalResourceOptions": ["value::all"] if multi else [], "showDefault": False}
    extra["jsonData"] = json.dumps([{"value": v, "label": shown} for v, shown in options], ensure_ascii=False)
    extra["value"] = default
    return _param(b, name, kind, label, desc, required=True, hidden=hidden, is_global=is_global, **extra)


def p_criteria(b, name, cases, default, hidden=True):
    """A value worked out from other parameters, with no call to any service.
    cases: (parameter, operator, value, result); result may be ('param', name)."""
    data = []
    for left, op, right, result in cases:
        ctx = {"leftOperand": left, "operator": op}
        if op in ("is Empty", "isNotNull"):
            ctx["rightValType"] = "param"
        else:
            ctx.update(rightValType="static", rightVal=right)
        ctx.update(_result(result))
        data.append({"criteriaContext": ctx})
    data.append({"criteriaContext": {"operator": "Default", **_result(default)}})
    return _param(b, name, 1, hidden=hidden, required=True, criteriaData=data)


def _result(r):
    if isinstance(r, tuple):
        return {"resultValType": "param", "resultVal": r[1]}
    return {"resultValType": "static", "resultVal": r}


def p_arm(b, name, path, api_version, table_path=None, column=None):
    """A hidden value read from Azure Resource Manager when the page opens (read only)."""
    transformers = None
    if table_path:
        transformers = [{"type": "jsonpath", "settings": {"tablePath": table_path, "columns": [{"path": column, "columnid": name}] if column else []}}]
    q = {
        "version": "ARMEndpoint/1.0",
        "data": None,
        "headers": [],
        "method": "GET",
        "path": path,
        "urlParams": [{"key": "api-version", "value": api_version}],
        "batchDisabled": False,
        "transformers": transformers,
    }
    return _param(b, name, 1, hidden=True, query=json.dumps(q, separators=(",", ":")), timeContext={"durationMs": DAY}, queryType=12)


def workspace_params(b, multi=False):
    """The workspace this workbook is attached to, and a picker that starts on it."""
    home = _param(
        b,
        "Home",
        5,
        hidden=True,
        required=True,
        query="resources\n| where type =~ 'microsoft.operationalinsights/workspaces'\n| project id\n| take 1",
        crossComponentResources=["value::selected"],
        value="value::1",
        typeSettings={"resourceTypeFilter": {LAW: True}, "additionalResourceOptions": ["value::1"], "showDefault": False},
        queryType=1,
        resourceType="microsoft.resourcegraph/resources",
    )
    extra = {"multiSelect": True, "quote": "'", "delimiter": ","} if multi else {}
    ws = _param(
        b,
        "Workspace",
        5,
        "Workspaces" if multi else "Workspace",
        "Microsoft Sentinel workspaces you can read." if multi else "A Microsoft Sentinel workspace you can read.",
        required=True,
        is_global=True,
        **extra,
        query=(
            "resources\n"
            "| where type =~ 'microsoft.operationsmanagement/solutions' and name startswith 'SecurityInsights('\n"
            "| project id = tolower(tostring(properties.workspaceResourceId))\n"
            "| union (resources | where id =~ '{Home}' | project id = tolower(id))\n"
            "| distinct id\n"
            "| project value = id, label = tostring(split(id, '/')[8]), selected = id =~ '{Home}'\n"
            "| order by label asc"
        ),
        crossComponentResources=["value::all"],
        typeSettings={"resourceTypeFilter": {LAW: True}, "additionalResourceOptions": ["value::all"] if multi else [], "showDefault": False},
        queryType=1,
        resourceType="microsoft.resourcegraph/resources",
    )
    return [home, ws]


def p_graph(b, name, kql):
    """A hidden value read from Azure Resource Graph."""
    return _param(b, name, 1, hidden=True, query=kql, crossComponentResources=["value::all"], queryType=1, resourceType="microsoft.resourcegraph/resources")


def p_book(b, name, title):
    """The resource id of another saved workbook, found by its name on the same workspace. Empty when it is not there."""
    return _param(
        b,
        name,
        1,
        hidden=True,
        query=(
            "resources\n| where type =~ 'microsoft.insights/workbooks'\n"
            f"| where tostring(properties.displayName) == '{title}' and tostring(properties.sourceId) =~ '{{Home}}'\n"
            "| project id\n| take 1"
        ),
        crossComponentResources=["value::all"],
        queryType=1,
        resourceType="microsoft.resourcegraph/resources",
    )


def params(name, plist, style="pills", visible=None, uses_workspace=False, **kw):
    c = {"version": "KqlParameterItem/1.0"}
    if uses_workspace:
        c["crossComponentResources"] = ["{Workspace}"]
    c.update(parameters=plist, style=style, queryType=0, resourceType=LAW)
    return _style(_vis({"type": 9, "content": c, "name": name}, visible), **kw)


def p_query(b, name, label, kql, type_=2, multi=False, desc=None, default=None, hidden=False, time="TimeRange", required=True, is_global=False):
    extra = {}
    if multi:
        extra.update(multiSelect=True, quote="'", delimiter=",")
    extra.update(
        query=kql.strip(),
        crossComponentResources=["{Workspace}"],
        typeSettings={"additionalResourceOptions": ["value::all"] if multi else ["value::1"], "showDefault": False},
        queryType=0,
        resourceType=LAW,
    )
    if default is not None:
        extra["value"] = default
    extra.update(_time(time))
    return _param(b, name, type_, label, desc, required=required, hidden=hidden, is_global=is_global, **extra)


def _time(t):
    """A parameter's name, or days of history for a query that filters time itself."""
    if isinstance(t, int):
        return {"timeContext": {"durationMs": t * DAY}}
    return {"timeContext": {"durationMs": 0}, "timeContextFromParameter": t}


# ---------------------------------------------------------------- queries


def query(
    name,
    kql,
    viz,
    title=None,
    size=0,
    time="TimeRange",
    settings=None,
    export=None,
    nodata=None,
    nodata_style=None,
    visible=None,
    width=None,
    border=False,
    margin=None,
    excel=False,
    brush=None,
    padding=None,
    max_width=None,
    desc=None,
):
    c = {"version": "KqlItem/1.0", "query": kql.strip(), "size": size}
    if title:
        c["title"] = title
    if nodata:
        c["noDataMessage"] = nodata
        c["noDataMessageStyle"] = nodata_style or 5
    c.update(_time(time))
    if brush:
        c["timeBrushParameterName"] = brush
    if export:
        fields = export if isinstance(export, list) else [export]
        c["exportedParameters"] = [
            {"fieldName": f, "parameterName": p, "parameterType": 1, **({"defaultValue": d} if d is not None else {})} for f, p, d in fields
        ]
    if excel:
        c["showExportToExcel"] = True
    c.update(queryType=0, resourceType=LAW, crossComponentResources=["{Workspace}"], visualization=viz)
    c.update(settings or {})
    return _style(_vis({"type": 3, "content": c, "name": name}, visible), width=width, border=border, margin=margin, padding=padding, max_width=max_width)


def card(name, kql, style="markdown", **kw):
    kw.setdefault("size", 3)
    return query(name, kql, "card", settings={"textSettings": {"style": style}}, **kw)


# column formatters, by the number the portal gives them
AUTO, TXT, RIGHT, BAR, BARUNDER, HIDDEN, DATE, LINK, HEAT = 0, 1, 2, 3, 4, 5, 6, 7, 8
SPARKAREA, SPARKLINE, ICON, BIG, THRESH, SPARKBAR, COMPOSITE = 9, 10, 11, 12, 18, 21, 22


def fmt(
    col,
    formatter=AUTO,
    width=None,
    palette=None,
    lo=None,
    hi=None,
    unit=None,
    decimals=None,
    tip=None,
    empty=None,
    link=None,
    link_col=None,
    label=None,
    date=None,
    agg=None,
    style="decimal",
    group=True,
):
    f = {"columnMatch": col if col.startswith("^") or col.startswith("$") else f"^{col}$" if _plain(col) else col, "formatter": formatter}
    f["columnMatch"] = col
    o = {}
    if lo is not None:
        o["min"] = lo
    if hi is not None:
        o["max"] = hi
    if palette:
        o["palette"] = palette
    if link:
        o["linkTarget"] = link
        if label:
            o["linkLabel"] = label
        if link_col:
            o["linkColumn"] = link_col
        if link != "Url":
            o["linkIsContextBlade"] = True
    if agg:
        o["aggregation"] = agg
    if width:
        o["customColumnWidthSetting"] = width
    if o:
        f["formatOptions"] = o
    if unit is not None or decimals is not None or empty is not None:
        n = {"unit": 0 if unit is None else unit, "options": {"style": style}}
        if group:
            n["options"]["useGrouping"] = True
        if decimals is not None:
            n["options"]["maximumFractionDigits"] = decimals
        if empty is not None:
            n["emptyValCustomText"] = empty
        f["numberFormat"] = n
    if date:
        f["dateFormat"] = {"showUtcTime": None, "formatName": date}
    if tip:
        f["tooltipFormat"] = {"tooltip": tip}
    return f


def _plain(col):
    return col.replace(" ", "").isalnum()


def icons(col, cases, default="Blank", width=None, text="{0}{1}", tip=None):
    """Icon beside the text. cases: (value, icon) or (operator, value, icon)."""
    return _thresholds(col, "icons", cases, default, width, text, tip)


def colours(col, cases, default=None, width=None, text="{0}{1}", tip=None):
    return _thresholds(col, "colors", cases, default, width, text, tip)


def _thresholds(col, kind, cases, default, width, text, tip):
    grid = []
    for c in cases:
        op, val, rep = c if len(c) == 3 else ("==", c[0], c[1])
        grid.append({"operator": op, "thresholdValue": str(val), "representation": rep, "text": text})
    grid.append({"operator": "Default", "thresholdValue": None, "representation": default, "text": text})
    o = {"thresholdsOptions": kind, "thresholdsGrid": grid}
    if width:
        o["customColumnWidthSetting"] = width
    f = {"columnMatch": col, "formatter": THRESH, "formatOptions": o}
    if tip:
        f["tooltipFormat"] = {"tooltip": tip}
    return f


SEVERITY = [("High", "Sev0"), ("Medium", "Sev1"), ("Low", "Sev2"), ("Informational", "Sev3")]


def severity(col="Severity", width="13ch"):
    return icons(col, SEVERITY, default="Blank", width=width)


def composite(col, parts, label="", width=None):
    o = {"compositeBarSettings": {"labelText": label, "columnSettings": [{"columnName": n, "color": c} for n, c in parts]}}
    if width:
        o["customColumnWidthSetting"] = width
    return {"columnMatch": col, "formatter": COMPOSITE, "formatOptions": o}


def grid(formatters, labels=None, rows=250, filter_=True, sort=None, group_by=None, expand=False):
    g = {"formatters": formatters, "rowLimit": rows}
    if filter_:
        g["filter"] = True
    if group_by:
        g["hierarchySettings"] = {"treeType": 1, "groupBy": group_by, "expandTopLevel": expand}
    if sort:
        g["sortBy"] = [{"itemKey": sort[0], "sortOrder": sort[1]}]
    if labels:
        g["labelSettings"] = [{"columnId": k, "label": v} for k, v in labels.items()]
    d = {"gridSettings": g}
    if sort:
        d["sortBy"] = [{"itemKey": sort[0], "sortOrder": sort[1]}]
    return d


def table(name, kql, formatters, labels=None, rows=250, filter_=True, sort=None, group_by=None, expand=False, **kw):
    return query(name, kql, "table", settings=grid(formatters, labels, rows, filter_, sort, group_by, expand), **kw)


def tiles(
    name,
    kql,
    title="Title",
    value="Value",
    sub="Note",
    trend=None,
    tile_size="auto",
    palette="auto",
    value_fmt=None,
    left=None,
    border=False,
    export=None,
    trend_palette="blue",
    **kw,
):
    """Number tiles: one row per tile."""
    s = {
        "titleContent": {"columnMatch": title, "formatter": TXT},
        "leftContent": left or value_fmt or fmt(value, BIG, palette=palette, unit=17, decimals=1),
        "showBorder": border,
        "size": tile_size,
    }
    if sub:
        s["subtitleContent"] = {"columnMatch": sub, "formatter": TXT}
    if trend:
        s["secondaryContent"] = fmt(trend, SPARKAREA, palette=trend_palette, lo=0)
    s["sortCriteriaField"] = "Order"
    s["sortOrderField"] = 1
    return query(name, kql, "tiles", settings={"tileSettings": s}, export=export, **kw)


def chart(name, kql, viz, series=None, x=None, y=None, legend=True, group=None, other=None, unit=None, ylabel=None, xlabel=None, points=False, **kw):
    c = {}
    if x:
        c["xAxis"] = x
    if y:
        c["yAxis"] = y if isinstance(y, list) else [y]
    if group:
        c["group"] = group
        if other is not None:
            c["createOtherGroup"] = other
    if legend:
        c["showLegend"] = True
    if points:
        c["showDataPoints"] = True
    if series:
        c["seriesLabelSettings"] = [{"seriesName": s[0], **({"label": s[2]} if len(s) > 2 else {}), "color": s[1]} for s in series]
    if unit is not None or ylabel:
        ys = {"numberFormatSettings": {"unit": unit or 0, "options": {"style": "decimal", "useGrouping": True}}}
        if ylabel:
            ys["label"] = ylabel
        c["ySettings"] = ys
    if xlabel:
        c["xSettings"] = {"label": xlabel}
    return query(name, kql, viz, settings={"chartSettings": c}, **kw)


def graph(
    name,
    kql,
    node_id="Id",
    source="Source",
    target="Target",
    top="Kind",
    centre="Name",
    bottom=None,
    colour=None,
    colour_kind="field",
    cases=None,
    edge_size=None,
    edge_label=None,
    node_size=None,
    static=70,
    orientation=3,
    toggles=True,
    tip=None,
    **kw,
):
    g = {"type": 0, "topContent": {"columnMatch": top, "formatter": TXT}, "centerContent": {"columnMatch": centre, "formatter": TXT}}
    if tip:
        g["centerContent"]["tooltipFormat"] = {"tooltip": tip}
    if bottom:
        g["bottomContent"] = {"columnMatch": bottom, "formatter": TXT}
    g.update(nodeIdField=node_id, sourceIdField=source, targetIdField=target, graphOrientation=orientation, showOrientationToggles=toggles)
    if edge_size:
        g["edgeSize"] = edge_size
    if edge_label:
        g["edgeLabel"] = edge_label
    g["nodeSize"] = {"sizeField": node_size, "minSize": 50, "maxSize": 110} if node_size else None
    g["staticNodeSize"] = static
    g["colorSettings"] = _node_colours(colour, colour_kind, cases)
    g["hivesMargin"] = 5
    return query(name, kql, "graph", settings={"graphSettings": g}, **kw)


def _node_colours(colour, kind, cases):
    if not colour:
        return None
    if kind == "categorical":
        return {"nodeColorField": colour, "type": 1, "colorPalette": "default"}
    if kind == "field":
        return {"nodeColorField": colour, "type": 4}
    return {
        "nodeColorField": colour,
        "type": 3,
        "thresholdsGrid": [{"operator": "==", "thresholdValue": v, "representation": c} for v, c in cases]
        + [{"operator": "Default", "thresholdValue": None, "representation": "gray"}],
    }


def honeycomb(name, kql, node_id="Id", centre="Name", top=None, bottom=None, colour="State", cases=None, group=None, static=75, tip=None, node_size=None, **kw):
    g = {
        "type": 2,
        "topContent": {"columnMatch": top, "formatter": TXT} if top else {"formatter": TXT},
        "centerContent": {"columnMatch": centre, "formatter": TXT},
    }
    if tip:
        g["centerContent"]["tooltipFormat"] = {"tooltip": tip}
    if bottom:
        g["bottomContent"] = {"columnMatch": bottom, "formatter": TXT}
    if group:
        g["hivesContent"] = {"columnMatch": group, "formatter": TXT}
    g.update(nodeIdField=node_id, graphOrientation=3, showOrientationToggles=False)
    g["nodeSize"] = {"sizeField": node_size, "minSize": 60, "maxSize": 120} if node_size else None
    g["staticNodeSize"] = static
    g["colorSettings"] = _node_colours(colour, "thresholds", cases)
    if group:
        g["groupByField"] = group
    g["hivesMargin"] = 6
    return query(name, kql, "graph", settings={"graphSettings": g}, **kw)


def world_map(name, kql, place="Country", size_by="Count", colour_by="Rate", palette="greenRed", lo=0, hi=50, **kw):
    """Circles on a map, one per country code: size for one number, colour for another."""
    m = {
        "locInfo": "CountryRegion",
        "locInfoColumn": place,
        "sizeSettings": size_by,
        "sizeAggregation": "Sum",
        "minSize": 8,
        "maxSize": 60,
        "defaultSize": 12,
        "labelSettings": place,
        "legendMetric": size_by,
        "legendAggregation": "Sum",
        "itemColorSettings": {
            "nodeColorField": colour_by,
            "colorAggregation": "Sum",
            "type": "heatmap",
            "heatmapPalette": palette,
            "heatmapMin": lo,
            "heatmapMax": hi,
        },
        "numberFormatSettings": {"unit": 17, "options": {"style": "decimal", "useGrouping": True}},
    }
    return query(name, kql, "map", settings={"mapSettings": m}, **kw)


# ---------------------------------------------------------------- groups, tabs, links


def group(name, items, title=None, visible=None, expandable=False, expanded=False, load=None, button=None, border=False, width=None, margin=None, padding=None):
    c = {"version": "NotebookGroup/1.0", "groupType": "editable"}
    if title:
        c["title"] = title
    if expandable:
        c.update(expandable=True, expanded=expanded)
    if load:
        c["loadType"] = load
        if button:
            c["loadButtonText"] = button
    c["items"] = items
    return _style(_vis({"type": 12, "content": c, "name": name}, visible), width=width, border=border, margin=margin, padding=padding)


def tabs(b, name, param, labels, visible=None):
    links = [
        {"id": b.uid("tab", name, v), "cellValue": param, "linkTarget": "parameter", "linkLabel": shown, "subTarget": v, "style": "link"} for v, shown in labels
    ]
    return _vis({"type": 11, "content": {"version": "LinkItem/1.0", "style": "tabs", "links": links}, "name": name}, visible)


def links(b, name, entries, style="nav", visible=None, **kw):
    out = []
    for i, e in enumerate(entries):
        out.append({"id": b.uid("link", name, i), **e})
    return _style(_vis({"type": 11, "content": {"version": "LinkItem/1.0", "style": style, "links": out}, "name": name}, visible), **kw)


def set_param(param, value, label, style="link", pre=None):
    d = {"cellValue": param, "linkTarget": "parameter", "linkLabel": label, "subTarget": value, "style": style}
    if pre:
        d["preText"] = pre
    return d


def open_book(id_param, label, pass_params, style="primary"):
    """Open another workbook of the suite, handing it values. pass_params: (name there, parameter here)."""
    return {
        "cellValue": "{" + id_param + "}",
        "linkTarget": "WorkbookTemplate",
        "linkLabel": label,
        "style": style,
        "linkIsContextBlade": True,
        "workbookContext": {
            "componentIdSource": "workbook",
            "resourceIdsSource": "workbook",
            "templateIdSource": "parameter",
            "templateId": id_param,
            "typeSource": "static",
            "type": "sentinel",
            "gallerySource": "workbook",
            "locationSource": "default",
            "viewerMode": True,
            "passSpecificParams": True,
            "templateParameters": [{"name": n, "source": "parameter", "value": v} for n, v in pass_params],
        },
    }


def arm_action(label, path, method, body, title, description, run, api_version, action=None, style="secondary"):
    return {
        "linkTarget": "ArmAction",
        "linkLabel": label,
        "style": style,
        "linkIsContextBlade": True,
        "armActionContext": {
            "path": path,
            "headers": [],
            "params": [{"key": "api-version", "value": api_version}],
            "body": body,
            "httpMethod": method,
            "title": title,
            "description": description,
            "actionName": action or label,
            "runLabel": run,
        },
    }
