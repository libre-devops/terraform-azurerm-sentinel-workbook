# /// script
# requires-python = ">=3.10"
# dependencies = ["jsonschema==4.25.1"]
# ///
"""Builds and tests the workbooks in files/catalog. Each comes from the module of the same name in books/."""

import argparse
import concurrent.futures as cf
import importlib
import json
import pathlib
import pkgutil
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
CATALOG = HERE.parent.parent / "files" / "catalog"
sys.path.insert(0, str(HERE))

import books  # noqa: E402
import engine  # noqa: E402

KEYS = sorted(m.name.replace("_", "-") for m in pkgutil.iter_modules(books.__path__))
# The module's sample_data_enabled replaces this text, so each workbook has to hold it exactly once.
DATA_SWITCH = '"value": "live"'


def source(key):
    return importlib.import_module("books." + key.replace("-", "_")).build().dump()


def build(args):
    for key in args.key or KEYS:
        text = source(key)
        (CATALOG / f"{key}.json").write_text(text, encoding="utf-8")
        print(f"{key}: {len(text) // 1024} KB")
    return 0


def check(args):
    schema = json.loads((HERE / "schema" / "workbook.json").read_text(encoding="utf-8"))
    bad = [f"{p.name}: no module in books/ builds it" for p in sorted(CATALOG.glob("*.json")) if p.stem not in KEYS]
    for key in KEYS:
        text, file = source(key), CATALOG / f"{key}.json"
        found = engine.lint(json.loads(text), schema)
        if not file.exists() or file.read_text(encoding="utf-8") != text:
            found.append("files/catalog is out of date, run: just workbooks")
        if text.count(DATA_SWITCH) != 1:
            found.append(f"{DATA_SWITCH} has to be in it exactly once")
        bad += [f"{key}: {f}" for f in found]
    print(*bad, sep="\n") if bad else print(f"{len(KEYS)} workbooks: valid and up to date")
    return 1 if bad else 0


def run(args):
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    chosen = dict(x.split("=", 1) for x in args.set)

    def one(key):
        began, book, case = time.time(), json.loads(source(key)), cases.get(key, {})
        picks = case.get("sample", [{}])
        if args.data == "live":
            picks = [{**picks[0], **case.get("live", {})}]
        runs = [engine.check(book, args.data, {**p, **chosen}, args.step or None, hours_ago=args.hours_ago) for p in picks]
        # A step may be empty for one pick, not for all of them.
        empty = set.intersection(*({r for r in report if r.endswith(engine.EMPTY)} for report, _, _ in runs))
        report = sorted(empty) + [r for report, _, _ in runs for r in report if not r.endswith(engine.EMPTY)]
        return key, report, {n: r for _, results, _ in reversed(runs) for n, r in results.items()}, time.time() - began

    failed = 0
    with cf.ThreadPoolExecutor(4) as pool:
        for key, report, results, took in pool.map(one, args.key or KEYS):
            failed += bool(report)
            print(f"{key}: {len(results)} queries on {args.data} data, {took:.0f} s, " + (f"{len(report)} problems" if report else "no problems"))
            print(*(f"  - {r}" for r in report), sep="\n", end="\n" if report else "")
            for name, (cols, rows, error) in results.items():
                if args.show and (not args.step or name in args.step):
                    print(f"\n### {name}: {error or str(len(rows)) + ' rows'}\n{'' if error else engine.pretty(cols, rows)}\n")
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    keys = {"nargs": "*", "choices": [*KEYS, []], "metavar": "key", "help": "workbooks to use, all of them when none is given"}
    p = commands.add_parser("build", help="write files/catalog/<key>.json")
    p.add_argument("key", **keys)
    p.set_defaults(call=build)
    p = commands.add_parser("check", help="check the committed files: up to date with the source, and valid")
    p.set_defaults(call=check)
    p = commands.add_parser("run", help="run every query on Microsoft's public demo workspace")
    p.add_argument("key", **keys)
    p.add_argument("--data", choices=["sample", "live"], default="sample", help="the page's Data setting")
    p.add_argument("--set", action="append", default=[], metavar="Name=value", help="a parameter's value, instead of the one in cases.json")
    p.add_argument("--step", action="append", default=[], metavar="name", help="only this step, by its name in the workbook")
    p.add_argument("--hours-ago", type=float, default=0, metavar="n", help="sample data as it was n hours ago: it depends on the time of day and week")
    p.add_argument("--show", action="store_true", help="print the rows as well")
    p.set_defaults(call=run)
    args = parser.parse_args()
    return args.call(args)


if __name__ == "__main__":
    sys.exit(main())
