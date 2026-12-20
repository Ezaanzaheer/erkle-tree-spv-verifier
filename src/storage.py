"""Hardened, atomic, and DoS-bounded JSON persistence anchored to a base directory."""

from __future__ import annotations

import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

from src.blockchain import Blockchain
from src.constants import MAX_FILE_SIZE_BYTES, MAX_JSON_DEPTH
from src.exceptions import PersistenceError, ValidationError
from src.hashing import canonical_json_bytes
from src.merkle_tree import MerkleProof

DEFAULT_DATA_DIR: Path = Path(__file__).resolve().parent.parent / "data"
_DEFAULT_SUFFIXES: frozenset[str] = frozenset({".json"})
_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object dict while rejecting duplicate keys."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise PersistenceError(f"Duplicate JSON key detected: {key!r}.")
        obj[key] = value
    return obj


def _reject_json_constant(value: str) -> Any:
    """Reject non-standard JSON constants (NaN, Infinity, -Infinity)."""
    raise PersistenceError(f"Disallowed non-standard JSON constant: {value!r}.")


def _validate_json_depth(obj: Any, current_depth: int = 0) -> None:
    """Reject excessively nested JSON structures loaded from disk."""
    if current_depth > MAX_JSON_DEPTH:
        raise PersistenceError(f"JSON nesting depth exceeds limit of {MAX_JSON_DEPTH}.")
    if isinstance(obj, dict):
        for value in obj.values():
            _validate_json_depth(value, current_depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _validate_json_depth(item, current_depth + 1)


def _validate_relative_parts(parts: tuple[str, ...]) -> None:
    """Reject traversal segments, alternate data streams, and Windows reserved names."""
    for part in parts:
        if part == "..":
            raise PersistenceError("Path traversal ('..') is not allowed.")
        if ":" in part:
            raise PersistenceError("Colon characters are not allowed in relative path parts.")
        if part != part.rstrip(" ."):
            raise PersistenceError(f"Invalid trailing space or dot in path segment {part!r}.")
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise PersistenceError(f"Reserved Windows device name is not allowed: {part!r}.")


def resolve_safe_path(
    filename: str | Path,
    base_dir: Path | str = DEFAULT_DATA_DIR,
    *,
    allowed_suffixes: frozenset[str] = _DEFAULT_SUFFIXES,
    must_exist: bool = False,
) -> Path:
    """Resolve a target file path strictly inside base_dir without symlinks or traversal."""
    if not isinstance(filename, (str, Path)):
        raise PersistenceError("filename must be a string or Path.")
    raw_name = str(filename)
    if not raw_name or not raw_name.strip() or "\x00" in raw_name:
        raise PersistenceError("filename must be a non-empty string without null bytes.")

    try:
        base_resolved = Path(base_dir).resolve(strict=False)
        input_path = Path(raw_name)
    except (OSError, ValueError) as exc:
        raise PersistenceError(f"Invalid path: {exc}") from exc

    if input_path.is_absolute():
        _validate_relative_parts(input_path.parts[1:])
        try:
            rel = input_path.relative_to(base_resolved)
        except ValueError as exc:
            raise PersistenceError("Absolute path escapes allowed base directory.") from exc
    else:
        _validate_relative_parts(input_path.parts)
        rel = input_path

    if not rel.parts or rel == Path("."):
        raise PersistenceError("Target path must refer to a file inside base directory.")

    cursor = base_resolved
    for part in rel.parts:
        cursor = cursor / part
        try:
            if cursor.is_symlink():
                raise PersistenceError(f"Symlink path component is not allowed: {part!r}.")
        except OSError as exc:
            raise PersistenceError(f"Unable to inspect path component {part!r}: {exc}") from exc

    try:
        resolved = cursor.resolve(strict=False)
    except (OSError, ValueError) as exc:
        raise PersistenceError(f"Unable to resolve target path: {exc}") from exc

    if not resolved.is_relative_to(base_resolved) or resolved == base_resolved:
        raise PersistenceError("Resolved path escapes allowed base directory.")

    normalized_suffixes = {s.lower() for s in allowed_suffixes}
    if resolved.suffix.lower() not in normalized_suffixes:
        raise PersistenceError(
            f"Unsupported file extension {resolved.suffix!r}; allowed: {sorted(normalized_suffixes)}."
        )

    if must_exist:
        if not resolved.exists():
            raise PersistenceError(f"File not found: {resolved.name!r}.")
        if not resolved.is_file():
            raise PersistenceError(f"Target path is not a regular file: {resolved.name!r}.")
    elif resolved.exists() and resolved.is_dir():
        raise PersistenceError(f"Target path points to a directory: {resolved.name!r}.")

    return resolved


def save_json_atomic(
    data: Any,
    filename: str | Path,
    *,
    base_dir: Path | str = DEFAULT_DATA_DIR,
    pretty: bool = True,
    max_bytes: int = MAX_FILE_SIZE_BYTES,
) -> Path:
    """Validate and atomically write JSON data to a safe path inside base_dir."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not (1 <= max_bytes <= MAX_FILE_SIZE_BYTES):
        raise ValidationError(f"max_bytes must be an integer between 1 and {MAX_FILE_SIZE_BYTES}.")

    target = resolve_safe_path(filename, base_dir=base_dir, must_exist=False)
    canonical = canonical_json_bytes(data)

    if pretty:
        payload = (
            json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        ).encode("utf-8")
    else:
        payload = canonical

    if len(payload) > max_bytes:
        raise PersistenceError(
            f"Serialized payload ({len(payload)} bytes) exceeds limit of {max_bytes} bytes."
        )

    tmp_path: Path | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_tmp = tempfile.mkstemp(
            dir=target.parent,
            prefix=".tmp_",
            suffix=target.suffix,
        )
        tmp_path = Path(raw_tmp)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    except OSError as exc:
        raise PersistenceError(f"Failed to write file {target.name!r}: {exc}") from exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    return target


def load_json_safe(
    filename: str | Path,
    *,
    base_dir: Path | str = DEFAULT_DATA_DIR,
    max_bytes: int = MAX_FILE_SIZE_BYTES,
) -> Any:
    """Read and parse a JSON file safely with strict size, depth, key, and constant checks."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not (1 <= max_bytes <= MAX_FILE_SIZE_BYTES):
        raise ValidationError(f"max_bytes must be an integer between 1 and {MAX_FILE_SIZE_BYTES}.")

    target = resolve_safe_path(filename, base_dir=base_dir, must_exist=True)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise PersistenceError(f"Target is not a regular file: {target.name!r}.")
            if st.st_size > max_bytes:
                raise PersistenceError(
                    f"File size ({st.st_size} bytes) exceeds limit of {max_bytes} bytes."
                )
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        raise PersistenceError(f"Failed to read file {target.name!r}: {exc}") from exc

    if len(raw) > max_bytes:
        raise PersistenceError(f"File grew beyond limit of {max_bytes} bytes during read.")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PersistenceError(f"File {target.name!r} is not valid UTF-8: {exc}") from exc

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise PersistenceError("JSON nesting depth exceeded parser recursion limits.") from exc
    except json.JSONDecodeError as exc:
        raise PersistenceError(f"Invalid JSON in {target.name!r}: {exc}") from exc

    _validate_json_depth(parsed)
    return parsed


def save_blockchain(
    chain: Blockchain,
    filename: str | Path,
    *,
    base_dir: Path | str = DEFAULT_DATA_DIR,
) -> Path:
    """Persist a Blockchain snapshot atomically as JSON."""
    if not isinstance(chain, Blockchain):
        raise ValidationError("chain must be a Blockchain instance.")
    return save_json_atomic(chain.to_dict(), filename, base_dir=base_dir, pretty=True)


def load_blockchain(
    filename: str | Path,
    *,
    base_dir: Path | str = DEFAULT_DATA_DIR,
    verify: bool = True,
    check_pow: bool = True,
) -> Blockchain:
    """Load a Blockchain snapshot (raises PersistenceError, ValidationError, or IntegrityError)."""
    data = load_json_safe(filename, base_dir=base_dir)
    return Blockchain.from_dict(data, verify=verify, check_pow=check_pow)


def save_proof(
    proof: MerkleProof,
    filename: str | Path,
    *,
    base_dir: Path | str = DEFAULT_DATA_DIR,
) -> Path:
    """Persist a MerkleProof snapshot atomically as JSON."""
    if not isinstance(proof, MerkleProof):
        raise ValidationError("proof must be a MerkleProof instance.")
    return save_json_atomic(proof.to_dict(), filename, base_dir=base_dir, pretty=True)


def load_proof(
    filename: str | Path,
    *,
    base_dir: Path | str = DEFAULT_DATA_DIR,
) -> MerkleProof:
    """Load and strictly validate a MerkleProof JSON file."""
    data = load_json_safe(filename, base_dir=base_dir)
    return MerkleProof.from_dict(data)