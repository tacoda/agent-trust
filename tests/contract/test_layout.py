from __future__ import annotations

import ast
import json
import tomllib
from pathlib import Path

import agent_trust

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "agent_trust"
CORE_SRC = SRC / "core"
CONFORMANCE_FIXTURES = SRC / "conformance" / "fixtures"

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

RUNTIME_COMPONENTS = {
    "registry",
    "authority",
    "agent",
    "gate",
    "evidence",
    "attest",
    "connect",
}
FORBIDDEN_RUNTIME_CLOCK_IMPORTS = {"time", "datetime"}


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


def pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text())


def test_versions():
    assert agent_trust.__version__ == "0.1.0"
    assert agent_trust.SPEC_VERSION == "agent-trust/v0.1"
    document = pyproject()
    assert document["project"]["name"] == "agent-trust"
    assert document["project"]["version"] == agent_trust.__version__


def test_single_distribution():
    assert not (ROOT / "packages").exists()
    document = pyproject()
    assert "workspace" not in document.get("tool", {}).get("uv", {})
    scripts = document["project"]["scripts"]
    assert scripts["agent-trust"] == "agent_trust.cli.cli:main"
    assert scripts["agent-trust-conformance"] == "agent_trust.conformance.cli:main"


def test_core_is_pure():
    for path in CORE_SRC.glob("*.py"):
        imported = {top_level(module) for module in imports_of(path)}
        forbidden = imported & FORBIDDEN_CORE_IMPORTS
        assert not forbidden, f"{path.name} imports {sorted(forbidden)}"


def test_core_does_not_import_runtime_components():
    for path in CORE_SRC.glob("*.py"):
        for module in imports_of(path):
            if module.startswith("agent_trust."):
                assert module.startswith("agent_trust.core"), f"{path.name} imports {module}"


def test_runtime_components_do_not_import_each_other():
    for component in RUNTIME_COMPONENTS:
        source = SRC / component
        for path in source.glob("*.py"):
            for module in imports_of(path):
                if not module.startswith("agent_trust."):
                    continue
                own = module == f"agent_trust.{component}" or module.startswith(
                    f"agent_trust.{component}."
                )
                core = module == "agent_trust.core" or module.startswith("agent_trust.core.")
                assert own or core, f"{path} imports {module}"
                assert not any(
                    module == f"agent_trust.{other}" or module.startswith(f"agent_trust.{other}.")
                    for other in RUNTIME_COMPONENTS - {component}
                ), f"{path} imports another component: {module}"


def test_runtime_components_have_no_clock_imports():
    for component in RUNTIME_COMPONENTS:
        source = SRC / component
        for path in source.glob("*.py"):
            imported = {top_level(module) for module in imports_of(path)}
            forbidden = imported & FORBIDDEN_RUNTIME_CLOCK_IMPORTS
            assert not forbidden, f"{path} imports {sorted(forbidden)}"


def test_cli_and_conformance_compose_the_suite():
    imported = set()
    for path in (SRC / "cli").glob("*.py"):
        imported |= {top_level(module) for module in imports_of(path)}
    for path in (SRC / "conformance").glob("*.py"):
        imported |= {top_level(module) for module in imports_of(path)}
    assert "agent_trust" in imported


def test_algorithms_are_ml_dsa_only():
    from agent_trust import crypto

    assert frozenset({"ML-DSA-65", "ML-DSA-87"}) == crypto.PQ_ALGS
    assert frozenset({"Ed25519"}) == crypto.LEGACY_VERIFICATION_ALGS
    assert not hasattr(crypto, "RSA_PSS_SHA256")
    assert crypto.generate_keypair().alg == "ML-DSA-65"
    assert crypto.generate_keypair("ML-DSA-87").alg == "ML-DSA-87"


def test_crypto_dependency_floor():
    dependencies = pyproject()["project"]["dependencies"]
    assert any(item.startswith("cryptography>=51") for item in dependencies)


def test_package_layout():
    assert (ROOT / "spec" / "README.md").exists()
    assert (ROOT / "docs" / "aaif").exists()
    assert (ROOT / "decisions").exists()
    assert (ROOT / "LICENSE").exists()
    assert (ROOT / "README.md").exists()
    assert (SRC / "py.typed").exists()
    assert (CORE_SRC / "py.typed").exists()
    assert len(list((ROOT / "spec" / "schemas").glob("*.json"))) >= 10


def test_packaged_fixtures_match_spec():
    spec_dir = ROOT / "spec" / "fixtures"
    spec = {path.name: path.read_bytes() for path in spec_dir.iterdir() if path.is_file()}
    packaged = {
        path.name: path.read_bytes() for path in CONFORMANCE_FIXTURES.iterdir() if path.is_file()
    }
    assert spec == packaged


def test_fixture_suite_matches_profile():
    keys = json.loads((ROOT / "spec" / "fixtures" / "keys.json").read_text(encoding="utf-8"))
    assert keys["suite"] == agent_trust.SPEC_VERSION


def test_fixture_case_ids_are_unique():
    ids: list[str] = []
    for path in (ROOT / "spec" / "fixtures").glob("*.json"):
        if path.name == "keys.json":
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        ids.extend(case["id"] for case in document["cases"])
    assert len(ids) == len(set(ids))


def test_no_old_name_in_normative_artifacts():
    for path in [
        *SRC.rglob("*.py"),
        *((ROOT / "spec").rglob("*.md")),
        *((ROOT / "spec").rglob("*.json")),
        ROOT / "README.md",
    ]:
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert "signet" not in text.lower(), f"old name remains in {path}"
        assert "agentid" not in text.lower(), f"old AgentID name remains in {path}"


def test_license_is_apache():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in text
    assert "Version 2.0" in text
