from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_trust.conformance import cli
from agent_trust.conformance.runner import FixtureError, load_fixtures, run_suite

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "spec" / "fixtures"
PACKAGE_FIXTURES = ROOT / "src" / "agent_trust" / "conformance" / "fixtures"


def test_loads_every_fixture():
    fixtures = load_fixtures(FIXTURES)
    assert fixtures.suite == "agent-trust/v0.1"
    assert set(fixtures.keys) == {
        "issuer",
        "registry",
        "instance",
        "gate",
        "connect",
        "attest",
        "attacker",
        "other_instance",
    }
    assert len(fixtures.cases) >= 100


def test_packaged_fixtures_run():
    result = run_suite(load_fixtures(PACKAGE_FIXTURES))
    assert result.ok, [case for case in result.cases if not case.passed]


def test_every_case_passes():
    result = run_suite(load_fixtures(FIXTURES))
    assert result.ok, [case for case in result.cases if not case.passed]
    assert result.failed == 0
    assert result.passed == len(result.cases)


def test_case_glob():
    result = run_suite(load_fixtures(FIXTURES), case_globs=["snapshot/*"])
    assert result.cases
    assert all(case.case_id.startswith("snapshot/") for case in result.cases)
    assert result.ok


def test_cli_run():
    assert cli.main(["run", "--quiet"]) == 0


def test_cli_list(capsys):
    assert cli.main(["list"]) == 0
    output = capsys.readouterr().out
    assert "agent-trust/v0.1" in output
    assert "credential/valid" in output


def test_cli_json(capsys):
    assert cli.main(["run", "--quiet", "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["ok"] is True
    assert document["failed"] == 0


def test_cli_missing_fixture_directory(tmp_path):
    assert cli.main(["run", "--fixtures", str(tmp_path)]) == 2


def test_duplicate_case_id(tmp_path):
    (tmp_path / "keys.json").write_text(
        json.dumps({"suite": "agent-trust/v0.1", "keys": {}}),
        encoding="utf-8",
    )
    case = {
        "id": "duplicate",
        "kind": "canonical.encode",
        "value": {},
        "expected": "{}",
    }
    (tmp_path / "cases.json").write_text(
        json.dumps({"suite": "agent-trust/v0.1", "cases": [case, case]}),
        encoding="utf-8",
    )
    with pytest.raises(FixtureError):
        load_fixtures(tmp_path)


def test_failing_case_is_reported(tmp_path):
    (tmp_path / "keys.json").write_text(
        json.dumps({"suite": "agent-trust/v0.1", "keys": {}}),
        encoding="utf-8",
    )
    (tmp_path / "cases.json").write_text(
        json.dumps(
            {
                "suite": "agent-trust/v0.1",
                "cases": [
                    {
                        "id": "bad/expected",
                        "kind": "canonical.encode",
                        "value": {"b": 1, "a": 2},
                        "expected": '{"b":1,"a":2}',
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result = run_suite(load_fixtures(tmp_path))
    assert not result.ok
    assert result.failed == 1
    assert result.cases[0].actual == '{"a":2,"b":1}'


def test_fail_fast_stops_after_first_failure(tmp_path):
    (tmp_path / "keys.json").write_text(
        json.dumps({"suite": "agent-trust/v0.1", "keys": {}}),
        encoding="utf-8",
    )
    (tmp_path / "cases.json").write_text(
        json.dumps(
            {
                "suite": "agent-trust/v0.1",
                "cases": [
                    {
                        "id": "bad/one",
                        "kind": "canonical.encode",
                        "value": {"b": 1, "a": 2},
                        "expected": '{"b":1,"a":2}',
                    },
                    {
                        "id": "bad/two",
                        "kind": "canonical.encode",
                        "value": {"d": 1, "c": 2},
                        "expected": '{"d":1,"c":2}',
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    result = run_suite(load_fixtures(tmp_path), fail_fast=True)
    assert result.failed == 1
    assert len(result.cases) == 1


def test_unknown_kind_is_reported(tmp_path):
    (tmp_path / "keys.json").write_text(
        json.dumps({"suite": "agent-trust/v0.1", "keys": {}}),
        encoding="utf-8",
    )
    (tmp_path / "cases.json").write_text(
        json.dumps(
            {
                "suite": "agent-trust/v0.1",
                "cases": [{"id": "bad/kind", "kind": "does.not.exist", "expected": True}],
            }
        ),
        encoding="utf-8",
    )
    result = run_suite(load_fixtures(tmp_path))
    assert not result.ok
    assert "unknown case kind" in (result.cases[0].error or "")
