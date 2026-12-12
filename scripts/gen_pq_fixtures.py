"""Generate the ML-DSA conformance fixtures.

ML-DSA signing is randomized, so the signatures in ``spec/fixtures/pq.json`` are
a fixed snapshot. Re-running this script changes them. The verifier side is
deterministic.
"""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

from agentid import crypto

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "spec" / "fixtures"
PACKAGE_FIXTURES = ROOT / "src" / "agentid" / "conformance" / "fixtures"
SUITE = "agentid/v0.1"
PAYLOAD_TYPE = "agentid.test.payload.v1"
PAYLOAD = {"type": PAYLOAD_TYPE, "value": 65}


def write_document(name: str, cases: list[dict]) -> None:
    path = FIXTURES / name
    path.write_text(
        json.dumps(
            {"suite": SUITE, "cases": cases},
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"wrote {path.relative_to(ROOT)} ({len(cases)} cases)")


def case(case_id: str, **fields) -> dict:
    return {"id": case_id, "kind": "envelope.verify", **fields}


def main() -> None:
    Ed25519 = crypto.keypair_from_seed(bytes(range(32)), "Ed25519")
    ML65 = crypto.keypair_from_seed(bytes(range(32, 64)), "ML-DSA-65")
    ML87 = crypto.keypair_from_seed(bytes(range(64, 96)), "ML-DSA-87")

    def signed(pair: crypto.KeyPair, payload: dict = PAYLOAD) -> dict:
        return crypto.sign(payload, PAYLOAD_TYPE, pair)

    ml65 = signed(ML65)
    ml87 = signed(ML87)
    ed25519 = signed(Ed25519)

    tampered = copy.deepcopy(ml65)
    tampered["payload"]["value"] = 66

    alg_swap = copy.deepcopy(ml65)
    alg_swap["sig"]["alg"] = "ML-DSA-87"

    cases = [
        case(
            "envelope/ml-dsa-65-valid",
            envelope=ml65,
            payload_type=PAYLOAD_TYPE,
            trust_keys=[ML65.public_text],
            required_algs=["ML-DSA-65"],
            expected={"ok": True},
        ),
        case(
            "envelope/ml-dsa-87-valid",
            envelope=ml87,
            payload_type=PAYLOAD_TYPE,
            trust_keys=[ML87.public_text],
            required_algs=["ML-DSA-87"],
            expected={"ok": True},
        ),
        case(
            "envelope/ml-dsa-65-tampered",
            envelope=tampered,
            payload_type=PAYLOAD_TYPE,
            trust_keys=[ML65.public_text],
            required_algs=["ML-DSA-65"],
            expected={"error": "signature_invalid"},
        ),
        case(
            "envelope/ml-dsa-65-wrong-policy",
            envelope=ml65,
            payload_type=PAYLOAD_TYPE,
            trust_keys=[ML65.public_text],
            required_algs=["ML-DSA-87"],
            expected={"error": "algorithm_not_allowed"},
        ),
        case(
            "envelope/ml-dsa-65-algorithm-swap",
            envelope=alg_swap,
            payload_type=PAYLOAD_TYPE,
            trust_keys=[ML65.public_text],
            required_algs=["ML-DSA-65"],
            expected={"error": "algorithm_not_allowed"},
        ),
        case(
            "envelope/ed25519-rejected-by-pq-policy",
            envelope=ed25519,
            payload_type=PAYLOAD_TYPE,
            trust_keys=[Ed25519.public_text],
            required_algs=["ML-DSA-65"],
            expected={"error": "algorithm_not_allowed"},
        ),
        case(
            "envelope/ml-dsa-65-untrusted-key",
            envelope=ml65,
            payload_type=PAYLOAD_TYPE,
            trust_keys=[ML87.public_text],
            required_algs=["ML-DSA-65"],
            expected={"error": "untrusted_key"},
        ),
    ]
    write_document("pq.json", cases)
    PACKAGE_FIXTURES.mkdir(parents=True, exist_ok=True)
    shutil.copy2(FIXTURES / "pq.json", PACKAGE_FIXTURES / "pq.json")
    print("synced pq.json to packaged fixtures")


if __name__ == "__main__":
    main()
