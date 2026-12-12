"""Command-line interface for the Agent Trust conformance suite."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from agent_trust.conformance.runner import (
    FixtureError,
    SuiteResult,
    iter_case_ids,
    load_fixtures,
    run_suite,
)

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


def default_fixtures() -> Path:
    """Find the fixture directory in a source tree or an installed wheel."""

    env = os.environ.get("AGENT_TRUST_FIXTURES")
    if env:
        return Path(env)

    cwd_candidate = Path.cwd() / "spec" / "fixtures"
    if (cwd_candidate / "keys.json").exists():
        return cwd_candidate

    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "spec" / "fixtures"
        if (candidate / "keys.json").exists():
            return candidate

    packaged = here.parent / "fixtures"
    if (packaged / "keys.json").exists():
        return packaged

    raise FixtureError("cannot find spec/fixtures; pass --fixtures or set AGENT_TRUST_FIXTURES")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-trust-conformance",
        description="Run the Agent Trust conformance fixtures.",
    )
    parser.add_argument("--version", action="version", version="agent-trust-conformance 0.1.0")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run every fixture case")
    run.add_argument("--fixtures", type=Path, default=None, help="fixture directory")
    run.add_argument("--case", action="append", default=None, help="glob of case ids to run")
    run.add_argument("--json", action="store_true", help="emit a JSON summary")
    run.add_argument("--fail-fast", action="store_true", help="stop at the first failure")
    run.add_argument("--quiet", action="store_true", help="print only the summary")

    list_cmd = sub.add_parser("list", help="list fixture case ids")
    list_cmd.add_argument("--fixtures", type=Path, default=None, help="fixture directory")
    list_cmd.add_argument("--json", action="store_true", help="emit JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        fixtures_path = args.fixtures or default_fixtures()
        fixtures = load_fixtures(fixtures_path)
    except FixtureError as exc:
        print(f"agent-trust-conformance: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if args.command == "list":
        return _list(fixtures, args.json)

    result = run_suite(fixtures, case_globs=args.case, fail_fast=args.fail_fast)
    if args.json:
        print(json.dumps(_summary(result), indent=2, sort_keys=True))
    else:
        _print_result(result, quiet=args.quiet, fail_fast=args.fail_fast)
    return EXIT_OK if result.ok else EXIT_FAILED


def _list(fixtures, as_json: bool) -> int:
    rows = [{"id": case_id, "kind": kind} for case_id, kind in iter_case_ids(fixtures)]
    if as_json:
        print(json.dumps({"suite": fixtures.suite, "cases": rows}, indent=2, sort_keys=True))
    else:
        print(f"{fixtures.suite}: {len(rows)} cases")
        for row in rows:
            print(f"  {row['kind']:<24} {row['id']}")
    return EXIT_OK


def _summary(result: SuiteResult) -> dict:
    return {
        "suite": result.suite,
        "passed": result.passed,
        "failed": result.failed,
        "ok": result.ok,
        "cases": [
            {
                "id": case.case_id,
                "kind": case.kind,
                "passed": case.passed,
                "expected": case.expected,
                "actual": case.actual,
                "error": case.error,
            }
            for case in result.cases
        ],
    }


def _print_result(result: SuiteResult, *, quiet: bool, fail_fast: bool) -> None:
    print(f"agent-trust-conformance  suite {result.suite}")
    for case in result.cases:
        if not quiet:
            status = "PASS" if case.passed else "FAIL"
            print(f"  {status}  {case.case_id}")
        if not case.passed:
            print(f"        kind:     {case.kind}")
            print(f"        expected: {case.expected!r}")
            print(f"        actual:   {case.actual!r}")
            if case.error:
                print(f"        error:    {case.error}")
            if fail_fast:
                break
    print(f"{result.passed} passed, {result.failed} failed, {len(result.cases)} total")
