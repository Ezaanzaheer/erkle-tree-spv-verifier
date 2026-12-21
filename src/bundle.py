from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

from src.merkle_tree import MerkleProof, MerkleTree, ProofStep, verify_proof
from src.transaction import Transaction


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _step_to_dict(step: Any) -> dict[str, Any]:
    if isinstance(step, dict):
        return dict(step)
    if dataclasses.is_dataclass(step):
        return dataclasses.asdict(step)
    raise ValueError("Unsupported proof step type")


def _step_from_dict(item: dict[str, Any]) -> ProofStep:
    fields = {f.name for f in dataclasses.fields(ProofStep)}
    filtered = {k: v for k, v in item.items() if k in fields}
    return ProofStep(**filtered)


def build_bundle(txs: list[Transaction], tx_id: str, block_height: int = 0) -> dict[str, Any]:
    tree = MerkleTree(txs)
    proof: MerkleProof = tree.get_proof_by_tx_id(tx_id)
    proof_dict = dataclasses.asdict(proof) if dataclasses.is_dataclass(proof) else {}

    leaf_hash = proof_dict.get("leaf_hash") or getattr(proof, "leaf_hash")
    root = proof_dict.get("root") or proof_dict.get("merkle_root") or getattr(proof, "root", None)
    raw_steps = proof_dict.get("steps") or proof_dict.get("proof") or getattr(proof, "steps", ())

    body = {
        "schema": "spv-audit-bundle/v1",
        "algo": "SHA-256",
        "block_height": block_height,
        "merkle_root": root,
        "tx_id": tx_id,
        "leaf_hash": leaf_hash,
        "proof_meta": {k: v for k, v in proof_dict.items() if k not in ("steps", "proof", "root", "merkle_root", "leaf_hash")},
        "steps": [_step_to_dict(s) for s in raw_steps],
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
        steps = [_step_from_dict(item) for item in bundle["steps"]]
        meta = dict(bundle.get("proof_meta") or {})
        proof_fields = {f.name for f in dataclasses.fields(MerkleProof)}
        kwargs: dict[str, Any] = {k: v for k, v in meta.items() if k in proof_fields}
        if "leaf_hash" in proof_fields:
            kwargs["leaf_hash"] = bundle["leaf_hash"]
        if "root" in proof_fields:
            kwargs["root"] = bundle["merkle_root"]
        if "merkle_root" in proof_fields:
            kwargs["merkle_root"] = bundle["merkle_root"]
        if "steps" in proof_fields:
            kwargs["steps"] = steps
        proof = MerkleProof(**kwargs)
    except Exception:
        return False, "malformed_proof_steps"

    if not verify_proof(proof, bundle["merkle_root"]):
        return False, "merkle_proof_invalid"

    return True, "ok"


def write_bundle(path: str | Path, bundle: dict[str, Any]) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    tmp.replace(out)
    return out
