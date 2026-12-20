"""ASCII Merkle Tree and SPV inclusion proof visualizer for terminal demos."""

from __future__ import annotations

from collections.abc import Sequence

from src.exceptions import ValidationError
from src.merkle_tree import MerkleProof, MerkleTree, verify_proof

MAX_VISUALIZE_LEAVES: int = 64


def render_merkle_tree(
    tree: MerkleTree,
    *,
    proof: MerkleProof | None = None,
    labels: Sequence[str] | None = None,
    hash_chars: int = 12,
) -> str:
    """Render a MerkleTree (and optional SPV proof path) as clean ASCII text."""
    if not isinstance(tree, MerkleTree):
        raise ValidationError("tree must be a MerkleTree instance.")
    if tree.leaf_count > MAX_VISUALIZE_LEAVES:
        raise ValidationError(
            f"Tree has {tree.leaf_count} leaves; visualizer supports up to {MAX_VISUALIZE_LEAVES}."
        )
    if isinstance(hash_chars, bool) or not isinstance(hash_chars, int) or not (4 <= hash_chars <= 64):
        raise ValidationError("hash_chars must be an integer between 4 and 64.")

    if labels is not None:
        if isinstance(labels, (str, bytes)) or len(labels) != tree.leaf_count:
            raise ValidationError("labels must match tree.leaf_count.")

    target_by_level: dict[int, int] = {}
    sibling_by_level: dict[int, tuple[int, str]] = {}

    if proof is not None:
        if not isinstance(proof, MerkleProof):
            raise ValidationError("proof must be a MerkleProof instance.")
        if proof.leaf_count != tree.leaf_count or proof.root != tree.root:
            raise ValidationError("proof does not match the provided MerkleTree.")

        cur_idx = proof.leaf_index
        for level_idx, level in enumerate(tree.levels[:-1]):
            target_by_level[level_idx] = cur_idx
            if cur_idx % 2 == 0:
                sib_idx = cur_idx + 1 if cur_idx + 1 < len(level) else cur_idx
                sibling_by_level[level_idx] = (sib_idx, "R")
            else:
                sibling_by_level[level_idx] = (cur_idx - 1, "L")
            cur_idx //= 2
        target_by_level[len(tree.levels) - 1] = 0

    lines: list[str] = [
        f"Merkle Tree Visualization (leaves={tree.leaf_count}, depth={tree.depth}, algo={tree.algo})",
        "=" * 74,
    ]

    levels = tree.levels
    top_idx = len(levels) - 1

    for level_idx in range(top_idx, -1, -1):
        level = levels[level_idx]
        if level_idx == top_idx:
            title = f"Level {level_idx} (ROOT)"
        elif level_idx == 0:
            title = f"Level {level_idx} (LEAVES - 0x00)"
        else:
            title = f"Level {level_idx} (INTERNAL - 0x01)"
        lines.append(title)

        for node_idx, digest in enumerate(level):
            branch = "`--" if node_idx == len(level) - 1 else "|--"
            short_hash = digest[:hash_chars] + ("..." if hash_chars < 64 else "")
            tags: list[str] = []

            if level_idx == top_idx:
                tags.append("ROOT")
            elif level_idx in target_by_level and target_by_level[level_idx] == node_idx:
                tags.append("TARGET" if level_idx == 0 else "PATH")

            if level_idx in sibling_by_level:
                sib_idx, side = sibling_by_level[level_idx]
                if sib_idx == node_idx:
                    if target_by_level.get(level_idx) == node_idx:
                        tags.append("SELF-DUP SIBLING")
                    else:
                        tags.append(f"SIBLING-{side}")

            if level_idx < top_idx and len(level) % 2 == 1 and node_idx == len(level) - 1:
                tags.append("odd->dup")

            label_text = f" ({labels[node_idx]})" if (level_idx == 0 and labels is not None) else ""
            tag_text = f"  <-- {', '.join(tags)}" if tags else ""
            lines.append(f"  {branch} [{node_idx}] {short_hash}{label_text}{tag_text}")

    if proof is not None:
        verified = verify_proof(proof, tree.root)
        lines.append("-" * 74)
        lines.append(
            f"SPV Inclusion Proof: leaf_index={proof.leaf_index}, "
            f"steps={len(proof.steps)}, status={'PASS' if verified else 'FAIL'}"
        )
        for step_num, step in enumerate(proof.steps, start=1):
            lines.append(
                f"  Step {step_num}: pair with {step.position.upper():<5} sibling "
                f"{step.sibling_hash[:hash_chars]}..."
            )

    return "\n".join(lines)
