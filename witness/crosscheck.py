"""Cross-implementation verification: two implementations must agree.

The governance-suite pattern: TypeScript seals, Python verifies,
digests identical. Witness OS performs the cross-check itself instead
of reading someone else's report of it. A digest is recomputed from
the artifact bytes at check time — never trusted from a report.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict


def digest_file(path: str | Path) -> str:
    """SHA-256 of a file's bytes, recomputed at check time."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compare_digests(a: str, b: str) -> bool:
    return a == b


def verify_cross_check(path_a: str | Path, path_b: str | Path) -> Dict[str, object]:
    """Recompute both digests and compare. Returns observed values."""
    digest_a = digest_file(path_a)
    digest_b = digest_file(path_b)
    return {
        "digests_match": compare_digests(digest_a, digest_b),
        "digest_a": digest_a,
        "digest_b": digest_b,
    }
