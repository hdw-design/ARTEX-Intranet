"""Small, dependency-free, deliberately *loose* version comparison helpers.

Used only for correlating fingerprints/ranges into candidates. A match here is
not proof that a target is vulnerable: backported fixes, vendor builds and
Nmap version guesses all cause false positives. The matcher records confidence
and reasons so later stages can verify.
"""
from __future__ import annotations

import re
from typing import Iterable

_TOKEN_RE = re.compile(r"\d+|[a-zA-Z]+")


def version_key(value: str | None) -> tuple[tuple[int, object], ...] | None:
    if value is None:
        return None
    s = str(value).strip().lower()
    if not s or s in {"*", "-", "?"}:
        return None
    tokens = _TOKEN_RE.findall(s)
    if not tokens:
        return None
    key: list[tuple[int, object]] = []
    for tok in tokens:
        if tok.isdigit():
            key.append((0, int(tok)))
        else:
            key.append((1, tok))
    # Trailing numeric zero parts are insignificant for common dotted versions.
    while len(key) > 1 and key[-1] == (0, 0):
        key.pop()
    return tuple(key)


def compare_versions(left: str | None, right: str | None) -> int | None:
    """Return -1/0/1 when both parse, else None."""
    a, b = version_key(left), version_key(right)
    if a is None or b is None:
        return None
    return (a > b) - (a < b)


def version_in_cpe_range(version: str | None, fixed_version: str | None,
                         start_incl: str | None = None, start_excl: str | None = None,
                         end_incl: str | None = None, end_excl: str | None = None) -> bool:
    if not version:
        return False
    has_bounds = any(x not in (None, "") for x in (start_incl, start_excl, end_incl, end_excl))
    fixed = None if fixed_version in (None, "", "*", "-") else fixed_version
    if fixed is not None and not has_bounds:
        return compare_versions(version, fixed) == 0
    if start_incl:
        c = compare_versions(version, start_incl)
        if c is None or c < 0:
            return False
    if start_excl:
        c = compare_versions(version, start_excl)
        if c is None or c <= 0:
            return False
    if end_incl:
        c = compare_versions(version, end_incl)
        if c is None or c > 0:
            return False
    if end_excl:
        c = compare_versions(version, end_excl)
        if c is None or c >= 0:
            return False
    if has_bounds:
        return True
    # Wildcard version and no bounds: product-wide claim. Treat as compatible
    # only on the product match, with lower confidence in the caller.
    return fixed is None


def cpe23_fields(criteria: str) -> dict[str, str] | None:
    """Parse cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other."""
    if not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:"):
        return None
    # Split on ':' (NVD cpeMatch values use escaped '\\:' inside components,
    # rare for vendor/product names).
    parts = re.split(r"(?<!\\):", criteria)
    if len(parts) < 13:
        return None
    names = ["prefix", "cpe_version", "part", "vendor", "product", "version", "update_ver",
             "edition", "language", "sw_edition", "target_sw", "target_hw", "other"]
    return dict(zip(names, parts[:13], strict=False))


def normalize_cpe22_uri(uri: str) -> str | None:
    """Convert legacy cpe:/a:vendor:product:version to a synthetic 2.3-like dict source."""
    if not isinstance(uri, str) or not uri.startswith("cpe:/"):
        return None
    body = uri[len("cpe:/"):]
    parts = body.split(":")
    if len(parts) < 3:
        return None
    padded = parts + ["*"] * (11 - len(parts))
    return "cpe:2.3:" + ":".join(padded[:11])


def canonical_cpe(criteria: str | None) -> str | None:
    if not criteria:
        return None
    if criteria.startswith("cpe:/"):
        return normalize_cpe22_uri(criteria)
    return criteria if criteria.startswith("cpe:2.3:") else None


def slug(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"[^a-z0-9]+", "_", str(value).strip().lower()).strip("_")
