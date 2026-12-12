from __future__ import annotations

import ast
import json
import tomllib
from pathlib import Path

import signet_agent
import signet_attest
import signet_authority
import signet_cli
import signet_connect
import signet_evidence
import signet_gate
import signet_registry

import signet
import signet_conformance

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = ROOT / "packages"
CORE_SRC = PACKAGES / "signet-core" / "src" / "signet"
REGISTRY_SRC = PACKAGES / "signet-registry" / "src" / "signet_registry"
AUTHORITY_SRC = PACKAGES / "signet-authority" / "src" / "signet_authority"
AGENT_SRC = PACKAGES / "signet-agent" / "src" / "signet_agent"
GATE_SRC = PACKAGES / "signet-gate" / "src" / "signet_gate"
EVIDENCE_SRC = PACKAGES / "signet-evidence" / "src" / "signet_evidence"
ATTEST_SRC = PACKAGES / "signet-attest" / "src" / "signet_attest"
CONNECT_SRC = PACKAGES / "signet-connect" / "src" / "signet_connect"
CLI_SRC = PACKAGES / "signet-cli" / "src" / "signet_cli"
CONFORMANCE_SRC = PACKAGES / "signet-conformance" / "src" / "signet_conformance"

PRODUCTS = {
    "signet_registry": REGISTRY_SRC,
    "signet_authority": AUTHORITY_SRC,
    "signet_agent": AGENT_SRC,
    "signet_gate": GATE_SRC,
    "signet_evidence": EVIDENCE_SRC,
    "signet_attest": ATTEST_SRC,
    "signet_connect": CONNECT_SRC,
}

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

FORBIDDEN_PRODUCT_CLOCK_IMPORTS = {"time", "datetime"}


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


def pyproject(name: str) -> dict:
    return tomllib.loads((PACKAGES / name / "pyproject.toml").read_text())


def dependency_names(document: dict) -> set[str]:
    return {
        dependency.split(">=")[0].split("==")[0].strip()
        for dependency in document["project"].get("dependencies", [])
    }


def test_versions():
    assert signet.__version__ == "0.1.0"
    assert signet_conformance.__version__ == "0.1.0"
    assert signet_registry.__version__ == "0.1.0"
    assert signet_authority.__version__ == "0.1.0"
    assert signet_agent.__version__ == "0.1.0"
    assert signet_gate.__version__ == "0.1.0"
    assert signet_evidence.__version__ == "0.1.0"
    assert signet_attest.__version__ == "0.1.0"
    assert signet_connect.__version__ == "0.1.0"
    assert signet_cli.__version__ == "0.1.0"
    assert signet.SPEC_VERSION == "signet/v0.1"

    assert pyproject("signet-core")["project"]["version"] == signet.__version__
    assert pyproject("signet-conformance")["project"]["version"] == signet_conformance.__version__
    assert pyproject("signet-registry")["project"]["version"] == signet_registry.__version__
    assert pyproject("signet-authority")["project"]["version"] == signet_authority.__version__
    assert pyproject("signet-agent")["project"]["version"] == signet_agent.__version__
    assert pyproject("signet-gate")["project"]["version"] == signet_gate.__version__
    assert pyproject("signet-evidence")["project"]["version"] == signet_evidence.__version__
    assert pyproject("signet-cli")["project"]["version"] == signet_cli.__version__


def test_core_has_no_io_or_clock_imports():
    for path in CORE_SRC.glob("*.py"):
        imported = {top_level(module) for module in imports_of(path)}
        forbidden = imported & FORBIDDEN_CORE_IMPORTS
        assert not forbidden, f"{path.name} imports {sorted(forbidden)}"


def test_products_have_no_clock_imports():
    for source in PRODUCTS.values():
        for path in source.glob("*.py"):
            imported = {top_level(module) for module in imports_of(path)}
            forbidden = imported & FORBIDDEN_PRODUCT_CLOCK_IMPORTS
            assert not forbidden, f"{path.name} imports {sorted(forbidden)}"


def test_core_does_not_import_products():
    for path in CORE_SRC.glob("*.py"):
        imported = {top_level(module) for module in imports_of(path)}
        assert "signet_conformance" not in imported
        assert not any(name.startswith("signet_") and name != "signet" for name in imported)


def test_products_do_not_import_each_other():
    for name, source in PRODUCTS.items():
        other_products = set(PRODUCTS) - {name}
        for path in source.glob("*.py"):
            imported = {top_level(module) for module in imports_of(path)}
            unexpected = imported & other_products
            assert not unexpected, f"{path.name} imports {sorted(unexpected)}"


def test_cli_imports_products():
    imported = set()
    for path in CLI_SRC.glob("*.py"):
        imported |= {top_level(module) for module in imports_of(path)}
    assert {
        "signet_registry",
        "signet_authority",
        "signet_agent",
        "signet_gate",
        "signet_evidence",
        "signet_attest",
        "signet_connect",
    } <= imported
    assert "signet_conformance" not in imported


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
    assert dependency_names(pyproject("signet-core")) == {"cryptography", "pydantic"}


def test_phase1_dependencies():
    assert dependency_names(pyproject("signet-registry")) == {"signet-core"}
    assert dependency_names(pyproject("signet-authority")) == {"signet-core"}
    assert dependency_names(pyproject("signet-agent")) == {"signet-core"}
    assert dependency_names(pyproject("signet-gate")) == {"signet-core"}
    assert dependency_names(pyproject("signet-evidence")) == {"signet-core"}
    assert dependency_names(pyproject("signet-attest")) == {"signet-core"}
    assert dependency_names(pyproject("signet-connect")) == {"signet-core"}
    assert dependency_names(pyproject("signet-cli")) == {
        "signet-core",
        "signet-registry",
        "signet-authority",
        "signet-agent",
        "signet-gate",
        "signet-evidence",
        "signet-attest",
        "signet-connect",
    }
    assert dependency_names(pyproject("signet-conformance")) == {"signet-core"}


def test_root_workspace_dependencies():
    root = tomllib.loads((ROOT / "pyproject.toml").read_text())
    names = dependency_names(root)
    assert names == {
        "signet-core",
        "signet-registry",
        "signet-authority",
        "signet-agent",
        "signet-gate",
        "signet-evidence",
        "signet-attest",
        "signet-connect",
        "signet-cli",
        "signet-conformance",
    }
    assert root["tool"]["uv"]["workspace"]["members"] == ["packages/*"]


def test_cli_entry_point():
    document = pyproject("signet-cli")
    assert document["project"]["scripts"]["signet"] == "signet_cli.cli:main"


def test_package_layout():
    assert (ROOT / "spec" / "README.md").exists()
    assert (ROOT / "decisions").exists()
    assert (ROOT / "LICENSE").exists()
    assert (ROOT / "README.md").exists()
    for name in (
        "signet-core",
        "signet-registry",
        "signet-authority",
        "signet-agent",
        "signet-gate",
        "signet-evidence",
        "signet-attest",
        "signet-connect",
        "signet-cli",
        "signet-conformance",
    ):
        package = PACKAGES / name
        assert (package / "pyproject.toml").exists()
        assert (package / "README.md").exists()
        assert (package / "LICENSE").exists()
        assert (package / "pyproject.toml").read_text().find("hatchling") != -1
    assert (CORE_SRC / "py.typed").exists()
    assert (REGISTRY_SRC / "py.typed").exists()
    assert (AUTHORITY_SRC / "py.typed").exists()
    assert (AGENT_SRC / "py.typed").exists()
    assert (GATE_SRC / "py.typed").exists()
    assert (EVIDENCE_SRC / "py.typed").exists()
    assert (ATTEST_SRC / "py.typed").exists()
    assert (CONNECT_SRC / "py.typed").exists()
    assert (CLI_SRC / "py.typed").exists()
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
