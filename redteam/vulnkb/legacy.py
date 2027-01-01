#!/usr/bin/env python3
"""Legacy / old-system fingerprint and EOL enrichment for VulnKB matching.

This module is a helper inside the existing ``vulnkb`` package (not a new standalone module):
it loads the curated ``fingerprint_rules.json`` and ``eol_catalog.json``,
guesses the product/version of a normalized Nmap service from the fields the
existing scan-node already collects, looks up end-of-life status and computes
a heuristic ``legacy_score`` used to prioritise old systems.

Everything here is a *hypothesis* (app_guess / eol_status) derived from
banners, titles, headers and CPEs. It must never be presented as a confirmed
vulnerability; Nuclei / evidence steps still validate it.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from version_utils import canonical_cpe, cpe23_fields

DEFAULT_RULES = Path(__file__).resolve().parent / "fingerprint_rules.json"
DEFAULT_EOL = Path(__file__).resolve().parent / "eol_catalog.json"

SENSITIVE_CATEGORIES = {"finance_erp", "oa", "hr", "crm", "file_share"}
HIGH_SEVERITIES = {"critical", "high"}


def load_fingerprint_rules(path: Path | None = None) -> list[dict[str, Any]]:
    p = Path(path) if path else DEFAULT_RULES
    data = json.loads(p.read_text(encoding="utf-8"))
    rules = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(rules, list):
        raise ValueError(f"invalid fingerprint rules file: {p}")
    return [r for r in rules if isinstance(r, dict) and r.get("id") and r.get("product")]


def load_eol_catalog(path: Path | None = None) -> dict[str, Any]:
    p = Path(path) if path else DEFAULT_EOL
    data = json.loads(p.read_text(encoding="utf-8"))
    products = data.get("products") if isinstance(data, dict) else None
    if not isinstance(products, dict):
        raise ValueError(f"invalid eol catalog file: {p}")
    return products


def _script_outputs(service: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    scripts = service.get("scripts")
    if isinstance(scripts, dict):
        for k, v in scripts.items():
            if isinstance(v, str):
                out[str(k)] = v
            else:
                try:
                    out[str(k)] = json.dumps(v, ensure_ascii=False)
                except Exception:
                    out[str(k)] = str(v)
    elif isinstance(scripts, list):
        for item in scripts:
            if not isinstance(item, dict):
                continue
            sid = item.get("id")
            if sid is None:
                continue
            out[str(sid)] = str(item.get("output") or "")
    return out


def _service_texts(service: dict[str, Any]) -> dict[str, str]:
    outs = _script_outputs(service)
    title = outs.get("http-title", "")
    header_parts = [outs.get(k, "") for k in ("http-headers", "http-server-header") if outs.get(k)]
    banner_parts = [outs.get("banner", "")]
    # Keep unknown NSE outputs in the banner-ish text so product version strings
    # that only appear in an unfamiliar script still get a chance to match.
    for k, v in outs.items():
        if k not in {"http-title", "http-headers", "http-server-header", "banner"} and v:
            banner_parts.append(v)
    return {
        "title": title.lower(),
        "header": "\n".join(header_parts).lower(),
        "banner": "\n".join(banner_parts).lower(),
        "raw_title": title,
        "raw_header": "\n".join(header_parts),
        "raw_banner": "\n".join(banner_parts),
    }


def _cpe_products(service: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    raw = service.get("cpes")
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return out
    for item in raw:
        cpe = canonical_cpe(item)
        if not cpe:
            continue
        fields = cpe23_fields(cpe)
        if fields and fields.get("product"):
            out.add(str(fields["product"]).lower())
    return out


def _clean_version(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    # Nmap versions sometimes carry a parenthesised OS/distro note.
    return s.split()[0].strip("(),;") or None


def detect_app(service: dict[str, Any], rules: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Return (app_guess, rule) for one normalized open service, or (None, None)."""
    if str(service.get("state", "open")).lower() != "open":
        return None, None
    product_l = str(service.get("product") or "").lower()
    service_l = str(service.get("service") or "").lower()
    texts = _service_texts(service)
    cpe_products = _cpe_products(service)
    full_text = "\n".join([
        product_l, str(service.get("version") or "").lower(),
        texts["title"], texts["header"], texts["banner"],
    ])

    best: tuple[tuple[int, int], dict[str, Any], dict[str, Any], list[str]] | None = None
    for idx, rule in enumerate(rules):
        evidence: list[str] = []
        score = 0

        kws = [str(k).lower() for k in (rule.get("product_keywords") or []) if str(k)]
        if product_l and any(k in product_l for k in kws):
            score = max(score, 4)
            evidence.append("nmap-product")

        cpes = [str(k).lower() for k in (rule.get("cpe_products") or []) if str(k)]
        if cpe_products and any(c in cpe_products for c in cpes):
            score = max(score, 5)
            evidence.append("nmap-cpe")

        svc_names = [str(k).lower() for k in (rule.get("service_names") or []) if str(k)]
        if service_l and service_l in svc_names:
            score = max(score, 3)
            evidence.append("nmap-service")

        header_kws = [str(k).lower() for k in (rule.get("header_any") or []) if str(k)]
        if texts["header"] and any(k in texts["header"] for k in header_kws):
            score = max(score, 3)
            evidence.append("http-header")

        title_kws = [str(k).lower() for k in (rule.get("title_any") or []) if str(k)]
        if texts["title"] and any(k in texts["title"] for k in title_kws):
            score = max(score, 2)
            evidence.append("http-title")

        banner_kws = [str(k).lower() for k in (rule.get("banner_any") or []) if str(k)]
        if texts["banner"] and any(k in texts["banner"] for k in banner_kws):
            score = max(score, 1)
            evidence.append("banner")

        if not evidence:
            continue
        key = (score, -idx)
        if best is None or key > best[0]:
            best = (key, rule, {}, evidence)

    if best is None:
        return None, None
    _, rule, _, evidence = best

    version: str | None = None
    version_source = ""
    if ("nmap-cpe" in evidence or "nmap-product" in evidence) and service.get("version"):
        version = _clean_version(service.get("version"))
        if version:
            version_source = "nmap"
    if not version:
        for pattern in rule.get("version_regex") or []:
            try:
                m = re.search(str(pattern), full_text, re.IGNORECASE)
            except re.error:
                continue
            if m and m.groups():
                cand = _clean_version(m.group(1))
                if cand:
                    version = cand
                    version_source = "regex"
                    break

    if "nmap-cpe" in evidence:
        confidence = "high"
    elif any(e in evidence for e in ("nmap-product", "nmap-service", "http-header")):
        confidence = "medium"
    else:
        confidence = "low"

    app = {
        "product": rule["product"],
        "vendor": rule.get("vendor", ""),
        "category": rule.get("category", "other"),
        "rule_id": rule["id"],
        "matched_by": evidence,
        "confidence": confidence,
        "version": version,
        "version_source": version_source,
    }
    return app, rule


def _num_parts(value: str) -> list[int]:
    return [int(x) for x in re.findall(r"\d+", str(value))]


def _eol_value_status(value: Any, today_iso: str) -> tuple[str, str | None]:
    if value is True:
        return "eol", None
    if value is False:
        return "supported", None
    if value is None:
        return "unknown", None
    s = str(value).strip()
    m = re.match(r"^(\d{4}-\d{2}-\d{2})", s)
    if not m:
        return "unknown", None
    d = m.group(1)
    return ("eol" if d <= today_iso else "supported"), d


def lookup_eol(app: dict[str, Any] | None, rule: dict[str, Any] | None,
               products: dict[str, Any], today: str | None = None) -> dict[str, Any]:
    """Look up EOL status for the guessed app version. Returns a dict always."""
    unknown = {"product_id": None, "product_name": None, "cycle": None,
               "eol_date": None, "status": "unknown", "source": None}
    if not app or not rule:
        return unknown
    pid = rule.get("eol_product")
    if not pid:
        return unknown
    product = products.get(pid)
    if not isinstance(product, dict):
        return {**unknown, "product_id": pid}
    version = app.get("version")
    if not version:
        return {**unknown, "product_id": pid, "product_name": product.get("name")}
    vparts = _num_parts(version)
    if not vparts:
        return {**unknown, "product_id": pid, "product_name": product.get("name")}
    min_parts = int(rule.get("eol_min_cycle_parts") or 1)
    today_iso = today or datetime.now(timezone.utc).date().isoformat()
    matches: list[tuple[int, dict[str, Any], str, str | None]] = []
    for cycle_entry in product.get("cycles") or []:
        if not isinstance(cycle_entry, dict):
            continue
        cycle = str(cycle_entry.get("cycle") or "")
        base = re.split(r"[-_ ]", cycle)[0]
        cparts = _num_parts(base)
        if not cparts or len(cparts) < min_parts or len(cparts) > len(vparts):
            continue
        if vparts[: len(cparts)] != cparts:
            continue
        status, date = _eol_value_status(cycle_entry.get("eol"), today_iso)
        matches.append((len(cparts), cycle_entry, status, date))
    if not matches:
        return {**unknown, "product_id": pid, "product_name": product.get("name")}
    # Longest numeric prefix wins. On ties prefer an EOL/dated entry over False
    # (conservative), then the most recent date.
    def rank(m: tuple[int, dict[str, Any], str, str | None]) -> tuple[int, str, int]:
        length, _entry, status, date = m
        return (length, "1" if status == "eol" else "0", date or "")
    length, entry, status, date = max(matches, key=rank)
    return {
        "product_id": pid,
        "product_name": product.get("name"),
        "cycle": str(entry.get("cycle")),
        "eol_date": date,
        "status": status,
        "source": product.get("url") or "endoflife.date",
    }


def resolve_templates(conn: sqlite3.Connection, ids: list[str]) -> list[dict[str, Any]]:
    tids = []
    for tid in ids or []:
        if tid and str(tid) not in tids:
            tids.append(str(tid))
    if not tids:
        return []
    placeholders = ",".join("?" for _ in tids)
    rows = conn.execute(
        f"""SELECT template_id,name,severity,auto_tier,signed,execution_lane,risky_tags_json
            FROM template_entry WHERE template_id IN ({placeholders})""",
        tuple(tids),
    ).fetchall()
    out: list[dict[str, Any]] = []
    sev_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}
    for r in rows:
        try:
            risky = json.loads(r[6]) if r[6] else []
        except Exception:
            risky = []
        out.append({
            "template_id": r[0], "name": r[1], "severity": r[2], "auto_tier": r[3],
            "signed": bool(r[4]), "execution_lane": r[5], "risky_tags": risky,
        })
    out.sort(key=lambda x: (-sev_rank.get(str(x.get("severity", "unknown")).lower(), 0), x["template_id"]))
    return out


def score_legacy(rule: dict[str, Any] | None, app: dict[str, Any] | None,
                 eol: dict[str, Any], matches: list[dict[str, Any]]) -> tuple[int, list[str]]:
    if not rule or not app:
        return 0, []
    score = 0
    reasons: list[str] = []
    if eol.get("status") == "eol":
        score += 3
        reasons.append("eol")
    high = False
    for m in matches or []:
        for t in m.get("nuclei_templates") or []:
            if str(t.get("severity", "")).lower() in HIGH_SEVERITIES:
                high = True
                break
        if high:
            break
    if high:
        score += 3
        reasons.append("high_severity_cve_candidate")
    if rule.get("login_surface"):
        score += 2
        reasons.append("login_surface")
    category = str(rule.get("category") or "")
    if category in SENSITIVE_CATEGORIES:
        score += 2
        reasons.append("sensitive_category:" + category)
    if rule.get("legacy_component") and app.get("version"):
        score += 1
        reasons.append("legacy_component")
    if rule.get("admin_interface"):
        score += 1
        reasons.append("admin_interface")
    return score, reasons


def enrich_service(service: dict[str, Any], conn: sqlite3.Connection,
                   rules: list[dict[str, Any]], products: dict[str, Any],
                   matches: list[dict[str, Any]], today: str | None = None) -> dict[str, Any] | None:
    app, rule = detect_app(service, rules)
    if not app or not rule:
        return None
    eol = lookup_eol(app, rule, products, today)
    templates = resolve_templates(conn, rule.get("template_ids") or [])
    score, reasons = score_legacy(rule, app, eol, matches)
    legacy_info = {
        "app_guess": app["product"],
        "app_rule_id": app["rule_id"],
        "app_category": app["category"],
        "app_vendor": app.get("vendor", ""),
        "app_confidence": app["confidence"],
        "app_matched_by": app.get("matched_by") or [],
        "version_guess": app.get("version"),
        "eol_status": eol.get("status", "unknown"),
        "eol_date": eol.get("eol_date"),
        "eol_cycle": eol.get("cycle"),
        "eol_product": eol.get("product_id"),
        "legacy_score": score,
        "legacy_reasons": reasons,
    }
    return {
        "app": app,
        "eol": eol,
        "legacy": legacy_info,
        "templates": templates,
    }
