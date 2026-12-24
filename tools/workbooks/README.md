# Workbook builder

Writes the workbooks in [`files/catalog`](../../files/catalog). A workbook is a large JSON document
with KQL inside, so each one is a Python module here and the JSON is generated. It needs
[uv](https://docs.astral.sh/uv/), and `just` from the root of the repository.

| Command | Does |
| --- | --- |
| `just workbooks [key ...]` | Writes `files/catalog/<key>.json`, all of them without a key |
| `just workbooks-check` | Checks that the files are up to date and valid. CI runs it |
| `just workbooks-run [key ...]` | Runs every query of the page on sample data and checks the columns it uses |
| `just workbooks-run [key ...] --data live` | The same on the Live setting |

`workbooks-run` sends the queries to Microsoft's public demo workspace (`DEMO_WORKSPACE`), a real Log
Analytics engine without Sentinel data. On sample data every table and chart has to return rows. On
live data it shows that the queries are valid and cope with tables that are missing. Do not put data
of your own in a query you run this way.

The script takes more options than the recipes pass on well:

```shell
uv run tools/workbooks/workbooks.py run detection-activity --step "overlap table" --show
```

- `--step "<name>" --show` prints the rows of one step.
- `--set Name=value` sets a parameter. The values it uses otherwise are in `cases.json`.
- `--hours-ago 8` shows the sample company eight hours earlier. The sample data follows the clock, so
  try a few times of the day and week after changing it.

## Files

| File | Contents |
| --- | --- |
| `books/` | One module per workbook. `shift_handover.py` builds `shift-handover.json` |
| `wb.py` | Functions that return workbook items: parameters, tables, tiles, charts, graphs, links |
| `common.py` | The header, settings, help panel and summary table that every workbook has |
| `data.py` | What each query starts with: empty stand-ins for tables on Live, the invented company on Sample |
| `feeds.py`, `sightings.py` | Queries that several workbooks share |
| `catalogue.py` | Analytics rules from the content hub and ATT&CK technique names, as of December 2026 |
| `tables.json` | Column types of the Defender tables, from the demo workspace |
| `engine.py`, `workbooks.py` | The checks and the command line |

## Add a workbook

1. Add `books/<key with underscores>.py` with a `build()` that returns a `wb.Book`, and start it with
   `header()` from `common.py`.
2. Add the key and display name to `suite_display_names` in `main.tf`, and the key to the table in the
   root `HEADER.md`.
3. If the page has rows to click, add the values to pick to `cases.json`.
4. Run `just workbooks`, `just workbooks-run <key>`, `just workbooks-run <key> --data live` and
   `just test`.

Sample data uses `example.com` names and addresses from the ranges reserved for documentation and
testing. Keep it that way.
