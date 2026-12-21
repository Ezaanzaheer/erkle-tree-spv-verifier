from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path
from typing import Any

from src.merkle_tree import MerkleProof, MerkleTree, ProofStep, verify_proof
from src.transaction import Transaction


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_bundle(txs: list[Transaction], tx_id: str, block_height: int = 0) -> dict[str, Any]:
    tree = MerkleTree(txs)
    proof: MerkleProof = tree.get_proof_by_tx_id(tx_id)

    body = {
        "schema": "spv-audit-bundle/v1",
        "algo": proof.algo,
        "proof_version": proof.version,
        "block_height": block_height,
        "leaf_index": proof.leaf_index,
        "leaf_count": proof.leaf_count,
        "merkle_root": proof.root,
        "tx_id": tx_id,
        "leaf_hash": proof.leaf_hash,
        "steps": [
            {"sibling_hash": s.sibling_hash, "position": s.position}
            for s in proof.steps
        ],
    }
    digest = hashlib.sha256(_canonical_bytes(body)).hexdigest()
    body["bundle_sha256"] = digest
    return body


def verify_bundle(bundle: dict[str, Any]) -> tuple[bool, str]:
    if bundle.get("schema") != "spv-audit-bundle/v1":
        return False, "unsupported_schema"
    if bundle.get("algo") != "SHA-256":
        return False, "unsupported_algo"

    claimed_digest = bundle.get("bundle_sha256")
    if not isinstance(claimed_digest, str):
        return False, "missing_bundle_digest"

    body = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    actual_digest = hashlib.sha256(_canonical_bytes(body)).hexdigest()
    if actual_digest != claimed_digest:
        return False, "bundle_digest_mismatch"

    try:
        steps = tuple(
            ProofStep(sibling_hash=item["sibling_hash"], position=item["position"])
            for item in bundle["steps"]
        )
        proof = MerkleProof(
            leaf_index=int(bundle["leaf_index"]),
            leaf_count=int(bundle["leaf_count"]),
            leaf_hash=bundle["leaf_hash"],
            root=bundle["merkle_root"],
            steps=steps,
            version=bundle.get("proof_version", "1.0"),
            algo=bundle.get("algo", "SHA-256"),
        )
    except Exception:
        return False, "malformed_proof_steps"

    params = list(inspect.signature(verify_proof).parameters.keys())
    if len(params) >= 2 and "root" in params[1]:
        valid = verify_proof(proof, bundle["merkle_root"])
    else:
        valid = verify_proof(proof)

    if not valid:
        return False, "merkle_proof_invalid"

    return True, "ok"


def write_bundle(path: str | Path, bundle: dict[str, Any]) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    tmp.replace(out)
    return out
