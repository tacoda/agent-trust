from __future__ import annotations

import ast
import json
import tomllib
from pathlib import Path

import signet
import signet_conformance

ROOT = Path(__file__).resolve().parents[2]
CORE_SRC = ROOT / "packages" / "signet-core" / "src" / "signet"
CONFORMANCE_SRC = ROOT / "packages" / "signet-conformance" / "src" / "signet_conformance"

FORBIDDEN_CORE_IMPORTS = {
    "asyncio",
    "http",
    "httpx",
    "os",
    "requests",
    "socket",
    "sqlite3",
    "subprocess",
    "time",
    "urllib",
}


def imports_of(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module)
    return modules


def top_level(module: str) -> str:
    return module.split(".", 1)[0]


def test_versions():
    assert signet.__version__ == "0.1.0"
    assert signet_conformance.__version__ == "0.1.0"
    assert signet.SPEC_VERSION == "signet/v0.1"

    core = tomllib.loads((ROOT / "packages" / "signet-core" / "pyproject.toml").read_text())
    conformance = tomllib.loads(
        (ROOT / "packages" / "signet-conformance" / "pyproject.toml").read_text()
    )
    assert core["project"]["version"] == signet.__version__
    assert conformance["project"]["version"] == signet_conformance.__version__


def test_core_has_no_io_or_clock_imports():
    for path in CORE_SRC.glob("*.py"):
        imported = {top_level(module) for module in imports_of(path)}
        forbidden = imported & FORBIDDEN_CORE_IMPORTS
        assert not forbidden, f"{path.name} imports {sorted(forbidden)}"


def test_core_does_not_import_products():
    for path in CORE_SRC.glob("*.py"):
        imported = {top_level(module) for module in imports_of(path)}
        assert "signet_conformance" not in imported
        assert not any(name.startswith("signet_") and name != "signet" for name in imported)


def test_conformance_only_imports_core_and_stdlib():
    allowed_third_party = {"signet", "signet_conformance"}
    stdlib = {
        "__future__",
        "argparse",
        "collections",
        "dataclasses",
        "fnmatch",
        "json",
        "os",
        "pathlib",
        "sys",
        "typing",
    }
    for path in CONFORMANCE_SRC.glob("*.py"):
        imported = {top_level(module) for module in imports_of(path)}
        unexpected = imported - allowed_third_party - stdlib
        assert not unexpected, f"{path.name} imports {sorted(unexpected)}"


def test_core_dependencies_are_minimal():
    core = tomllib.loads((ROOT / "packages" / "signet-core" / "pyproject.toml").read_text())
    names = {
        dependency.split(">=")[0].split("==")[0] for dependency in core["project"]["dependencies"]
    }
    assert names == {"cryptography", "pydantic"}
    conformance = tomllib.loads(
        (ROOT / "packages" / "signet-conformance" / "pyproject.toml").read_text()
    )
    names = {dependency.split(">=")[0] for dependency in conformance["project"]["dependencies"]}
    assert names == {"signet-core"}


def test_package_layout():
    assert (ROOT / "spec" / "README.md").exists()
    assert (ROOT / "decisions").exists()
    assert (ROOT / "LICENSE").exists()
    assert (ROOT / "README.md").exists()
    assert (CORE_SRC / "py.typed").exists()
    assert (CONFORMANCE_SRC / "py.typed").exists()
    assert len(list((ROOT / "spec" / "schemas").glob("*.json"))) >= 10


def test_packaged_fixtures_match_spec():
    spec_dir = ROOT / "spec" / "fixtures"
    package_dir = (
        ROOT / "packages" / "signet-conformance" / "src" / "signet_conformance" / "fixtures"
    )
    spec = {path.name: path.read_bytes() for path in spec_dir.iterdir() if path.is_file()}
    packaged = {path.name: path.read_bytes() for path in package_dir.iterdir() if path.is_file()}
    assert spec == packaged


def test_fixture_suite_matches_profile():
    keys = json.loads((ROOT / "spec" / "fixtures" / "keys.json").read_text(encoding="utf-8"))
    assert keys["suite"] == signet.SPEC_VERSION


def test_fixture_case_ids_are_unique():
    ids: list[str] = []
    for path in (ROOT / "spec" / "fixtures").glob("*.json"):
        if path.name == "keys.json":
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        ids.extend(case["id"] for case in document["cases"])
    assert len(ids) == len(set(ids))


def test_license_is_apache():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in text
    assert "Version 2.0" in text
